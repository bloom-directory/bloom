use crate::browser::PrivateTab;
use anyhow::{Context, Result, bail};
use bloom_checkout_api::PreparationReason;
use bloom_signer_api::CheckoutFacts;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug)]
pub(crate) struct BeforeSubmit;

impl std::fmt::Display for BeforeSubmit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Payment was not submitted")
    }
}

impl std::error::Error for BeforeSubmit {}

#[derive(Debug)]
pub(crate) struct BeforeFill;
impl std::fmt::Display for BeforeFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Payment fields were not filled")
    }
}
impl std::error::Error for BeforeFill {}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct CardInput {
    number: String,
    expiry_month: u8,
    expiry_year: u16,
    name: String,
    cvc: String,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Field {
    pub kind: String,
    pub index: usize,
}

#[derive(Clone)]
pub(crate) struct Frame {
    pub session: String,
    pub world: i64,
    pub origin: String,
    pub fields: Vec<Field>,
    owners: Vec<(String, String)>,
    /// Origins of the frames around this one, nearest first, the page last.
    ancestors: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct Discovery {
    pub facts: CheckoutFacts,
    pub frames: Vec<Frame>,
    pub main_world: i64,
    pub facts_session: String,
    pay_label: Option<String>,
}

/// Whether a frame may take card or saved values: any HTTPS frame on the
/// approved checkout page (plus localhost in tests with `fixture` enabled).
pub(crate) fn frame_chain_reviewed(
    frame_origin: &str,
    ancestors: &[String],
    top_origin: &str,
    fixture: bool,
) -> bool {
    let allowed = |origin: &str| provider_hosts_card_fields(origin, top_origin, fixture);
    allowed(frame_origin)
        && ancestors.last().map(String::as_str) == Some(top_origin)
        && ancestors.iter().all(|a| a == top_origin || allowed(a))
}

pub(crate) fn provider_hosts_card_fields(
    frame_origin: &str,
    _top_origin: &str,
    fixture: bool,
) -> bool {
    url::Url::parse(frame_origin).is_ok_and(|u| {
        if u.scheme() == "https" && u.host_str().is_some() {
            return true;
        }
        #[cfg(test)]
        if fixture && matches!(u.host_str(), Some("localhost" | "127.0.0.1")) {
            return true;
        }
        #[cfg(not(test))]
        let _ = fixture;
        false
    })
}

/// JPEG of the merchant's checkout page for the approval page, captured before
/// any card field is filled. None when it cannot fit in 1 MiB.
pub(crate) async fn order_preview_session(cdp: &crate::cdp::Cdp, session: &str) -> Option<String> {
    use base64::Engine;
    let (metrics, filled) = tokio::join!(
        cdp.call(Some(session), "Page.getLayoutMetrics", json!({})),
        cdp.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression":include_str!("filled-region.js"),"returnByValue":true}),
        ),
    );
    let metrics = metrics.ok()?;
    let width = metrics["cssContentSize"]["width"].as_f64()?.min(1280.0);
    let height = metrics["cssContentSize"]["height"].as_f64()?;
    let filled = filled
        .ok()
        .map(|r| r["result"]["value"].clone())
        .filter(|r| r["height"].as_f64().is_some_and(|h| h > 0.0));
    let (y, height) = match &filled {
        Some(region) => {
            let top = (region["top"].as_f64()? - 80.0).max(0.0);
            let bottom = (region["top"].as_f64()? + region["height"].as_f64()? + 80.0).min(height);
            ((bottom - 3000.0).max(top), (bottom - top).min(3000.0))
        }
        None => (0.0, height.min(3000.0)),
    };
    for (quality, scale) in [(70, 1.0), (45, 0.6)] {
        let shot = cdp
            .call(
                Some(session),
                "Page.captureScreenshot",
                json!({
                    "format":"jpeg","quality":quality,"captureBeyondViewport":true,
                    "clip":{"x":0,"y":y,"width":width,"height":height,"scale":scale}
                }),
            )
            .await
            .ok()?;
        let jpeg = base64::engine::general_purpose::STANDARD
            .decode(shot["data"].as_str()?)
            .ok()?;
        if jpeg.len() <= 1 << 20 {
            return Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jpeg));
        }
    }
    None
}

/// Labels and values of every filled field on the merchant page, except
/// card and password fields, for the human's review page only.
pub(crate) async fn order_fields_session(cdp: &crate::cdp::Cdp, session: &str) -> Value {
    let fields = cdp
        .call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression":crate::scripts::prepare(include_str!("order-fields.js")),"returnByValue":true}),
        )
        .await
        .ok()
        .map(|r| r["result"]["value"].clone());
    fields
        .and_then(|r| r.as_array().cloned())
        .map_or_else(|| json!([]), Value::Array)
}

/// Page scripts checkout evaluates in its own browser.
pub(crate) enum Script<'a> {
    PayButton {
        pay_label: Option<&'a str>,
    },
    Fields,
    Submit,
    Valid,
    Fill {
        origin: &'a str,
        index: usize,
        value: &'a str,
    },
}

impl Script<'_> {
    /// Zeroizing, because a fill expression carries a card value.
    fn expression(&self) -> Result<zeroize::Zeroizing<String>> {
        Ok(zeroize::Zeroizing::new(match self {
            Script::PayButton { pay_label } => crate::scripts::prepare(include_str!("facts.js"))
                .replace("BLOOM_PAY_LABEL", &serde_json::to_string(pay_label)?),
            Script::Fields => crate::scripts::prepare(include_str!("fields.js")),
            Script::Submit => include_str!("submit.js").into(),
            Script::Valid => format!("({})()", include_str!("payment-valid.js").trim()),
            Script::Fill {
                origin,
                index,
                value,
            } => {
                let encoded_value = zeroize::Zeroizing::new(serde_json::to_string(value)?);
                format!(
                    "({})({},{index},{})",
                    include_str!("payment-fill.js").trim(),
                    serde_json::to_string(origin)?,
                    encoded_value.as_str()
                )
            }
        }))
    }
}

/// Run a page script in the payment document, in checkout's browser `world`.
pub(crate) async fn run(
    tab: &PrivateTab,
    session: &str,
    world: i64,
    script: Script<'_>,
) -> Result<Value> {
    let expression = script.expression()?;
    let response = tab
        .cdp
        .evaluate_in_world(session, world, &expression)
        .await?;
    if response.get("exceptionDetails").is_some() {
        bail!("Payment document changed");
    }
    Ok(response["result"]["value"].clone())
}

async fn evaluate(
    tab: &PrivateTab,
    session: &str,
    world: i64,
    expression: String,
) -> Result<Value> {
    let response = tab
        .cdp
        .call(
            Some(session),
            "Runtime.evaluate",
            json!({
                "contextId":world,"expression":expression,"returnByValue":true,"awaitPromise":true
            }),
        )
        .await?;
    if response.get("exceptionDetails").is_some() {
        bail!("Payment document changed");
    }
    Ok(response["result"]["value"].clone())
}

async fn check_frame_owners(tab: &PrivateTab, owners: &[(String, String)]) -> Result<()> {
    for (session, object) in owners {
        let response = tab
            .cdp
            .call(
                Some(session),
                "Runtime.callFunctionOn",
                json!({
                    "objectId": object,
                    "returnByValue": true,
                    "functionDeclaration": "function(){if(!this.isConnected || !this.getClientRects().length)return false;for(let n=this;n;n=n.parentElement){const s=getComputedStyle(n);if(s.visibility!=='visible'||s.display==='none'||Number(s.opacity)===0)return false;}return true;}"
                }),
            )
            .await?;
        if response["result"]["value"] != true {
            bail!("Receiving iframe is hidden or replaced");
        }
    }
    Ok(())
}

impl Discovery {
    pub async fn read(tab: &PrivateTab) -> Result<Self> {
        Self::read_with(tab, false, &Default::default()).await
    }

    #[cfg(test)]
    pub async fn read_site(tab: &PrivateTab) -> Result<Self> {
        Self::read_with(tab, true, &Default::default()).await
    }

    /// `words.pay_label` optionally names the pay button on the page.
    pub async fn read_with(
        tab: &PrivateTab,
        site: bool,
        words: &bloom_checkout_api::PageWords,
    ) -> Result<Self> {
        let mut last_error = None;
        for _ in 0..3 {
            match Self::read_once(tab, site, words.pay_label.as_deref()).await {
                Ok(discovery) => return Ok(discovery),
                Err(error) => last_error = Some(error),
            }
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        Err(last_error.unwrap())
    }

    async fn read_once(tab: &PrivateTab, site: bool, pay_label: Option<&str>) -> Result<Self> {
        let mut frames = Vec::new();
        let mut top_origin = None;
        let mut pay_target: Option<(String, i64)> = None;
        let mut pay_ambiguous = false;
        let contexts = tab.cdp.contexts(&tab.session, "bloom-payment").await?;
        for (position, context) in contexts.iter().enumerate() {
            let url = &context.url;
            let origin = url::Url::parse(url)?.origin().ascii_serialization();
            let session = context.session.clone();
            let world = context.world;
            if position == 0 {
                top_origin = Some(origin.clone());
            }
            if position == 0
                || (origin == "https://js.stripe.com"
                    && url::Url::parse(url)?.path() == "/v3/embedded-checkout-inner.html")
            {
                let result = run(tab, &session, world, Script::PayButton { pay_label }).await?;
                if result["pay_found"] == true {
                    pay_target = Some((session.clone(), world));
                } else if result["ambiguous"] == true {
                    pay_ambiguous = true;
                }
            }
            if site {
                continue;
            }
            let fields = run(tab, &session, world, Script::Fields).await?;
            let fields: Vec<Field> = serde_json::from_value(fields)
                .with_context(|| format!("Ambiguous payment fields in {origin}"))?;
            if !fields.is_empty() {
                let mut owners = Vec::new();
                let mut ancestors = Vec::new();
                let mut child = context;
                while let Some(parent_id) = &child.parent_id {
                    let parent = contexts
                        .iter()
                        .find(|c| &c.frame_id == parent_id)
                        .context("Unbound payment frame parent")?;
                    let owner = tab
                        .cdp
                        .call(
                            Some(&parent.session),
                            "DOM.getFrameOwner",
                            json!({"frameId":child.frame_id}),
                        )
                        .await?;
                    let node = tab
                        .cdp
                        .call(
                            Some(&parent.session),
                            "DOM.resolveNode",
                            json!({"backendNodeId":owner["backendNodeId"],"executionContextId":parent.world}),
                        )
                        .await?;
                    let object = node["object"]["objectId"]
                        .as_str()
                        .context("Unbound receiving iframe")?
                        .to_owned();
                    owners.push((parent.session.clone(), object));
                    ancestors.push(url::Url::parse(&parent.url)?.origin().ascii_serialization());
                    child = parent;
                }
                check_frame_owners(tab, &owners).await?;
                frames.push(Frame {
                    session,
                    world,
                    origin,
                    fields,
                    owners,
                    ancestors,
                });
            }
        }
        let origin = top_origin.context("Missing merchant origin")?;
        if site && pay_target.is_none() {
            let reason = if pay_ambiguous {
                PreparationReason::PaymentActionAmbiguous
            } else {
                PreparationReason::FactsUnreadable
            };
            return Err(anyhow::Error::new(reason).context("Pay button requires human review"));
        }
        let (facts_session, main_world) = match pay_target {
            Some(target) => target,
            None => {
                let top = contexts.first().context("Missing checkout page")?;
                (top.session.clone(), top.world)
            }
        };
        #[cfg(test)]
        let fixture = tab.fixture_payment_hosts;
        #[cfg(not(test))]
        let fixture = false;
        if frames.iter().any(|frame| {
            frame
                .fields
                .iter()
                .any(|field| field.kind != "name" || frame.origin != origin)
                && !(if frame.ancestors.is_empty() {
                    provider_hosts_card_fields(&frame.origin, &origin, fixture)
                } else {
                    frame_chain_reviewed(&frame.origin, &frame.ancestors, &origin, fixture)
                })
        }) {
            return Err(
                anyhow::Error::new(PreparationReason::ReceivingOriginUnreviewed)
                    .context("Card fields must be hosted over HTTPS"),
            );
        }
        let mut payment_frame_origins: Vec<String> =
            frames.iter().map(|f| f.origin.clone()).collect();
        payment_frame_origins.sort();
        payment_frame_origins.dedup();
        let facts = CheckoutFacts {
            origin,
            payment_frame_origins,
            total_minor: None,
            currency: None,
            installments: None,
            recurring: false,
            renewal_minor: None,
            renewal_period: None,
            renewal_starts_on: None,
        };
        facts.validate().map_err(|_| {
            anyhow::Error::new(PreparationReason::FactsUnreadable)
                .context("Checkout page must be HTTPS")
        })?;
        let count = |kind: &str| {
            frames
                .iter()
                .flat_map(|f| &f.fields)
                .filter(|f| f.kind == kind)
                .count()
        };
        // Flexible card fields: require a single card number and at most one of
        // each optional field (supports optional CVC/name and multi-step forms).
        if !site
            && (count("number") != 1
                || count("cvc") > 1
                || count("name") > 1
                || count("expiry") > 1
                || count("month") > 1
                || count("year") > 1
                || (count("expiry") == 1 && (count("month") > 0 || count("year") > 0)))
        {
            eprintln!(
                "payment fields need review: number={},cvc={},name={},expiry={},month={},year={}",
                count("number"),
                count("cvc"),
                count("name"),
                count("expiry"),
                count("month"),
                count("year")
            );
            return Err(anyhow::Error::new(PreparationReason::FieldsUnsupported)
                .context("Payment fields require human review"));
        }
        Ok(Self {
            facts,
            frames,
            main_world,
            facts_session,
            pay_label: pay_label.map(str::to_owned),
        })
    }

    /// Checks that the top-page origin and payment frame owner chains have not changed.
    async fn recheck_facts(&self, tab: &PrivateTab) -> Result<()> {
        let target = tab
            .cdp
            .call(None, "Target.getTargetInfo", json!({"targetId":tab.target}))
            .await?;
        let url = target["targetInfo"]["url"]
            .as_str()
            .context("Payment tab disappeared")?
            .to_owned();
        if url::Url::parse(&url)?.origin().ascii_serialization() != self.facts.origin {
            bail!("Payment tab origin changed");
        }
        for frame in &self.frames {
            check_frame_owners(tab, &frame.owners).await?;
            let current = run(tab, &frame.session, frame.world, Script::Valid).await?;
            if current["origin"] != frame.origin {
                bail!("Payment frame origin changed");
            }
        }
        Ok(())
    }

    pub async fn recheck(&self, tab: &PrivateTab) -> Result<()> {
        self.recheck_facts(tab).await?;
        for frame in &self.frames {
            let current = run(tab, &frame.session, frame.world, Script::Valid).await?;
            if current["origin"] != frame.origin || current["valid"] != true {
                bail!("Payment targets changed");
            }
        }
        Ok(())
    }

    /// Each completed insertion is tracked; a failed insertion may already have disclosed.
    pub async fn fill(
        &self,
        tab: &PrivateTab,
        card: &CardInput,
        filled: &mut Vec<String>,
    ) -> Result<()> {
        self.recheck(tab).await.context(BeforeFill)?;
        for frame in &self.frames {
            for field in &frame.fields {
                let value = zeroize::Zeroizing::new(match field.kind.as_str() {
                    "number" => card.number.clone(),
                    "cvc" => card.cvc.clone(),
                    "name" => card.name.clone(),
                    "expiry" => format!("{:02}/{:02}", card.expiry_month, card.expiry_year % 100),
                    "month" => format!("{:02}", card.expiry_month),
                    "year" => card.expiry_year.to_string(),
                    _ => bail!("Unknown payment field"),
                });
                let script = Script::Fill {
                    origin: &frame.origin,
                    index: field.index,
                    value: value.as_str(),
                };
                run(tab, &frame.session, frame.world, script).await?;
                filled.push(field.kind.clone());
            }
        }
        Ok(())
    }

    /// True only when the pay control was clicked. False is a known local
    /// validation stop or missing pay button, not an ambiguous payment attempt.
    pub async fn submit(&self, tab: &PrivateTab) -> Result<bool> {
        self.recheck_facts(tab).await.context(BeforeSubmit)?;
        let response = match run(tab, &self.facts_session, self.main_world, Script::Submit).await {
            Ok(response) => response,
            Err(_) => return Ok(false),
        };
        if response["click_point"] == true
            && let (Some(x), Some(y)) = (response["x"].as_f64(), response["y"].as_f64())
        {
            tab.cdp
                .call(
                    Some(&self.facts_session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mouseMoved","x":x,"y":y}),
                )
                .await?;
            if self
                .is_submit_point(tab, x, y)
                .await
                .context(BeforeSubmit)?
                != Some(true)
            {
                return Err(BeforeSubmit.into());
            }
            tab.cdp
                .call(
                    Some(&self.facts_session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mousePressed","x":x,"y":y,"button":"left","buttons":1,"clickCount":1}),
                )
                .await?;
            tab.cdp
                .call(
                    Some(&self.facts_session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mouseReleased","x":x,"y":y,"button":"left","buttons":0,"clickCount":1}),
                )
                .await?;
            return Ok(true);
        }
        response
            .as_bool()
            .context("Payment submission result unavailable")
    }

    async fn ensure_pay_button_connected(&self, tab: &PrivateTab) -> Result<bool> {
        let connected = evaluate(
            tab,
            &self.facts_session,
            self.main_world,
            "(()=>!!globalThis.__bloomPayButton?.isConnected)()".into(),
        )
        .await?;
        if connected == true {
            return Ok(true);
        }
        let _ = run(
            tab,
            &self.facts_session,
            self.main_world,
            Script::PayButton {
                pay_label: self.pay_label.as_deref(),
            },
        )
        .await;
        let reconnected = evaluate(
            tab,
            &self.facts_session,
            self.main_world,
            "(()=>!!globalThis.__bloomPayButton?.isConnected)()".into(),
        )
        .await?;
        Ok(reconnected == true)
    }

    pub async fn is_submit_point(&self, tab: &PrivateTab, x: f64, y: f64) -> Result<Option<bool>> {
        if !self.ensure_pay_button_connected(tab).await? {
            return Ok(None);
        }
        let result = evaluate(
            tab,
            &self.facts_session,
            self.main_world,
            format!(
                "(()=>{{const n=document.elementFromPoint({x},{y});return !!n&&(n===globalThis.__bloomPayButton||globalThis.__bloomPayButton?.contains(n));}})()"
            ),
        )
        .await?;
        Ok(Some(result == true))
    }

    pub async fn is_submit_focused(&self, tab: &PrivateTab) -> Result<Option<bool>> {
        if !self.ensure_pay_button_connected(tab).await? {
            return Ok(None);
        }
        let result = evaluate(
            tab,
            &self.facts_session,
            self.main_world,
            "(()=>{const pay=globalThis.__bloomPayButton,n=document.activeElement;if(!n)return false;if(n===pay||pay?.contains(n))return true;const form=pay?.form||pay?.closest?.('form');if(!form||n.form!==form||n.tagName!=='INPUT')return false;if(['button','checkbox','file','hidden','image','radio','range','reset','submit'].includes(n.type))return false;const isSubmit=e=>e.type==='submit'||(e.tagName==='INPUT'&&e.type==='image');const root=form.getRootNode?.()||document;const submits=[...root.querySelectorAll('button,input')].filter(e=>e.form===form&&isSubmit(e));if(submits.length)return !submits[0].disabled&&submits[0]===pay;const textInputs=[...form.elements].filter(e=>e.tagName==='INPUT'&&!['button','checkbox','file','hidden','image','radio','range','reset','submit'].includes(e.type));return textInputs.length===1;})()".into(),
        )
        .await?;
        Ok(Some(result == true))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::browser::{BrowseRequest, Browser};
    use axum::{Router, response::Html, routing::get};
    use std::sync::Arc;

    pub(crate) async fn fixture(html: String) -> (String, tokio::task::JoinHandle<()>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                .unwrap();
        let config = axum_server::tls_rustls::RustlsConfig::from_pem(
            certificate.cert.pem().into_bytes(),
            certificate.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route(
            "/",
            get(move || {
                let html = html.clone();
                async move { Html(html) }
            }),
        );
        let task = tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, config)
                .unwrap()
                .serve(app.into_make_service())
                .await
                .unwrap();
        });
        (format!("https://localhost:{port}/"), task)
    }

    async fn browser() -> Arc<Browser> {
        let root = tempfile::tempdir().unwrap().keep();
        Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap()
    }

    #[test]
    fn https_frames_are_allowed_and_http_frames_are_rejected() {
        assert!(provider_hosts_card_fields(
            "https://pay.example",
            "https://shop.example",
            false
        ));
        assert!(!provider_hosts_card_fields(
            "http://pay.example",
            "https://shop.example",
            false
        ));
        assert!(frame_chain_reviewed(
            "https://pay.example",
            &["https://shop.example".into()],
            "https://shop.example",
            false
        ));
        assert!(!frame_chain_reviewed(
            "https://pay.example",
            &["http://evil.example".into(), "https://shop.example".into()],
            "https://shop.example",
            false
        ));
    }

    #[tokio::test]
    async fn flexible_card_fields_and_submit_work_without_dom_total_scraping() {
        // Card number + expiry only (no CVC, non-English total, no pay word).
        let html = "<!doctype html><h1>Shop</h1><p>合計 ¥500</p>\
            <input autocomplete='cc-number'><input autocomplete='cc-exp'>\
            <button onclick=\"document.body.innerHTML='Order confirmed'\">注文を確定する</button>";
        let (url, server) = fixture(html.into()).await;
        let browser = browser().await;
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let tab = browser.handoff().await.unwrap();
        let words = bloom_checkout_api::PageWords {
            pay_label: Some("注文を確定する".into()),
        };
        let discovery = Discovery::read_with(&tab, false, &words).await.unwrap();
        assert_eq!(discovery.facts.total_minor, None);
        assert_eq!(discovery.frames.len(), 1);
        assert_eq!(discovery.frames[0].fields.len(), 2);

        let card = CardInput {
            number: "4242424242424242".into(),
            expiry_month: 12,
            expiry_year: 2029,
            name: "Ada Lovelace".into(),
            cvc: "123".into(),
        };
        let mut filled = Vec::new();
        discovery.fill(&tab, &card, &mut filled).await.unwrap();
        assert_eq!(filled, vec!["number", "expiry"]);
        assert!(discovery.submit(&tab).await.unwrap());
        browser.return_control().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn site_mode_requires_a_pay_button() {
        let html = "<!doctype html><h1>Shop</h1><p>No pay button here</p>";
        let (url, server) = fixture(html.into()).await;
        let browser = browser().await;
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let tab = browser.handoff().await.unwrap();
        let err = Discovery::read_site(&tab).await.err().unwrap();
        assert_eq!(
            err.downcast_ref::<PreparationReason>(),
            Some(&PreparationReason::FactsUnreadable)
        );
        browser.return_control().await.unwrap();
        server.abort();
    }
}
