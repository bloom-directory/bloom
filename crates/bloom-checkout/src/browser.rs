use crate::cdp::{Cdp, OversizedReply};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Mutex;

pub use bloom_checkout_api::BrowseRequest;

#[derive(Clone)]
struct ElementRef {
    session: String,
    world: i64,
    index: usize,
}

struct Tab {
    /// Shopping runs in a disposable browser context, never the profile's
    /// default one, so a finished checkout discards its cookies and storage.
    context: String,
    target: String,
    session: String,
    refs: Vec<ElementRef>,
    generation: u64,
    journey: u64,
}

pub struct Browser {
    cdp: Arc<Cdp>,
    tab: Mutex<Tab>,
    revoked: AtomicBool,
    unusable: AtomicBool,
    private_data_used: AtomicBool,
    /// True once a human take-over kept cookies/storage, so 1-Click pay buttons
    /// on signed-in shops are guarded against accidental agent clicks.
    signed_in: AtomicBool,
    #[cfg(test)]
    fixture_payment_hosts: bool,
}

/// Private checkout access exists only after the public API has drained.
#[derive(Clone)]
pub(crate) struct PrivateTab {
    pub cdp: Arc<Cdp>,
    pub session: String,
    pub target: String,
    /// Local fixture merchants count as payment providers (tests only).
    #[cfg(test)]
    pub fixture_payment_hosts: bool,
}

impl Browser {
    pub(crate) fn remember_private_data_use(&self) {
        self.private_data_used.store(true, Ordering::SeqCst);
    }

    pub(crate) fn has_private_data(&self) -> bool {
        self.private_data_used.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn set_signed_in(&self, signed_in: bool) {
        self.signed_in.store(signed_in, Ordering::SeqCst);
    }

    pub fn needs_restart(&self) -> bool {
        self.unusable.load(Ordering::SeqCst) || self.cdp.exited()
    }

    pub async fn launch(
        executable: &Path,
        profile: &Path,
        test_flags: &[String],
    ) -> Result<Arc<Self>> {
        Self::launch_on(executable, profile, test_flags, &[]).await
    }

    /// `display` holds the X display variables for a headed browser.
    pub async fn launch_on(
        executable: &Path,
        profile: &Path,
        test_flags: &[String],
        display: &[(&str, std::ffi::OsString)],
    ) -> Result<Arc<Self>> {
        // Fixture merchants listen on loopback in tests and developer Triads.
        Self::launch_with_egress(
            executable,
            profile,
            test_flags,
            crate::egress::policy(cfg!(any(test, feature = "triad-dev-harness"))),
            display,
        )
        .await
    }

    pub(crate) async fn launch_with_egress(
        executable: &Path,
        profile: &Path,
        test_flags: &[String],
        egress: crate::egress::Policy,
        display: &[(&str, std::ffi::OsString)],
    ) -> Result<Arc<Self>> {
        if profile.exists() {
            let metadata = std::fs::symlink_metadata(profile)?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                bail!("Checkout profile must be a private directory owned by this process");
            }
        } else {
            std::fs::create_dir(profile)?;
            std::fs::set_permissions(profile, std::fs::Permissions::from_mode(0o700))?;
        }
        let preferences = profile.join("Default");
        if !preferences.exists() {
            std::fs::create_dir(&preferences)?;
        }
        // Chrome respects these preferences alongside the launch flags.
        let path = preferences.join("Preferences");
        let mut prefs: Value = if path.exists() {
            serde_json::from_slice(&std::fs::read(&path)?)?
        } else {
            json!({})
        };
        prefs["autofill"] = json!({"credit_card_enabled":false,"profile_enabled":false});
        prefs["credentials_enable_service"] = json!(false);
        prefs["profile"]["password_manager_enabled"] = json!(false);
        std::fs::write(path, serde_json::to_vec(&prefs)?)?;
        // Tests accept card fields served by local fixture merchants.
        #[cfg(test)]
        let fixture_payment_hosts = test_flags
            .iter()
            .any(|f| f == "--ignore-certificate-errors");
        let mut flags = crate::egress::chromium_flags(crate::egress::start(egress).await?);
        flags.extend_from_slice(test_flags);
        let cdp = Cdp::launch(executable, profile, &flags, display)?;
        let tab = new_tab(&cdp, None, 1).await?;
        Ok(Arc::new(Self {
            cdp,
            tab: Mutex::new(tab),
            #[cfg(test)]
            fixture_payment_hosts,
            revoked: AtomicBool::new(false),
            unusable: AtomicBool::new(false),
            private_data_used: AtomicBool::new(false),
            signed_in: AtomicBool::new(false),
        }))
    }

    pub async fn browse(&self, request: BrowseRequest) -> Result<Value> {
        self.browse_page(request).await
    }

    async fn browse_page(&self, mut request: BrowseRequest) -> Result<Value> {
        self.available()?;
        let mut tab = self.tab.lock().await;
        self.available()?;
        self.recover_closed_tab(&mut tab).await?;
        if let BrowseRequest::Open { url } = &mut request {
            let parsed = shopping_url(url)?;
            *url = parsed.to_string();
            // An explicit open starts a new public journey.
            tab.journey += 1;
            tab.refs.clear();
            tab.generation += 1;
        }
        match request {
            BrowseRequest::Open { url } => {
                let prev_loader = self.current_loader_id(&tab).await;
                // Chromium aborts a navigation when the computer's network
                // changes (Wi-Fi, VPN, a container starting): try again.
                let mut reply = json!({});
                for _ in 0..3 {
                    reply = self
                        .cdp
                        .call(Some(&tab.session), "Page.navigate", json!({"url":url}))
                        .await?;
                    if reply["errorText"] != "net::ERR_NETWORK_CHANGED" {
                        break;
                    }
                    eprintln!("checkout open: the network changed, trying again");
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
                // Let the new document become interactive with content (or
                // complete), for two seconds at most, without waiting on
                // slow third-party pixels/ads. Checking against `prev_loader`
                // handles server and client redirects whose loaderId differs
                // from the initial navigate reply.
                let limit = if cfg!(test) { 30_000 } else { 1_500 };
                let _ = tokio::time::timeout(std::time::Duration::from_millis(limit), async {
                    let loaded = json!({
                        "expression": "document.readyState === 'complete' || (document.readyState === 'interactive' && Boolean(document.body?.querySelector('a[href],button,input,select,textarea,h1,main,form')))",
                        "returnByValue": true
                    });
                    loop {
                        let cur = self.current_loader_id(&tab).await;
                        let navigated = match (&prev_loader, &cur) {
                            (Some(prev), Some(now)) => now != prev,
                            _ => cur.as_deref() == reply["loaderId"].as_str(),
                        };
                        if navigated
                            && self
                                .cdp
                                .call(Some(&tab.session), "Runtime.evaluate", loaded.clone())
                                .await
                                .is_ok_and(|reply| reply["result"]["value"] == true)
                        {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                })
                .await;
                tab.refs.clear();
                tab.generation += 1;
                self.wait_for_settled_snapshot(&mut tab, None, false, "opened")
                    .await
            }
            BrowseRequest::Snapshot => self.capture_snapshot(&mut tab).await,
            BrowseRequest::Back => {
                let prev_loader = self.current_loader_id(&tab).await;
                let history = self
                    .cdp
                    .call(Some(&tab.session), "Page.getNavigationHistory", json!({}))
                    .await?;
                let index = history["currentIndex"].as_u64().unwrap_or(0);
                if index > 0 {
                    self.cdp
                        .call(
                            Some(&tab.session),
                            "Page.navigateToHistoryEntry",
                            json!({"entryId":history["entries"][index as usize-1]["id"]}),
                        )
                        .await?;
                }
                tab.refs.clear();
                tab.generation += 1;
                self.wait_for_settled_snapshot(&mut tab, prev_loader.as_deref(), true, "navigated")
                    .await
            }
            BrowseRequest::Click { element_ref } => {
                self.act(&mut tab, &element_ref, "click", "", false).await
            }
            BrowseRequest::Type {
                element_ref,
                text,
                submit,
            } => {
                self.act(&mut tab, &element_ref, "type", &text, submit)
                    .await
            }
            BrowseRequest::Select { element_ref, value } => {
                self.act(&mut tab, &element_ref, "select", &value, false)
                    .await
            }
            BrowseRequest::Press { key } => {
                let prev_loader = self.current_loader_id(&tab).await;
                self.dispatch_key(&tab, &key).await?;
                tab.generation += 1;
                self.wait_for_settled_snapshot(&mut tab, prev_loader.as_deref(), false, "acted")
                    .await
            }
            BrowseRequest::Scroll { direction } => {
                let js = match direction.as_str() {
                    "down" => "window.scrollBy(0, Math.round(window.innerHeight * 0.8))",
                    "up" => "window.scrollBy(0, -Math.round(window.innerHeight * 0.8))",
                    "top" => "window.scrollTo(0, 0)",
                    "bottom" => {
                        "window.scrollTo(0, document.body ? document.body.scrollHeight : 0)"
                    }
                    _ => bail!("Scroll direction must be down, up, top, or bottom"),
                };
                self.cdp
                    .call(
                        Some(&tab.session),
                        "Runtime.evaluate",
                        json!({"expression": js, "returnByValue": true}),
                    )
                    .await?;
                tab.generation += 1;
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                self.wait_for_settled_snapshot(&mut tab, None, false, "scrolled")
                    .await
            }
        }
    }

    async fn current_loader_id(&self, tab: &Tab) -> Option<String> {
        self.cdp
            .call(Some(&tab.session), "Page.getFrameTree", json!({}))
            .await
            .ok()
            .and_then(|tree| {
                tree["frameTree"]["frame"]["loaderId"]
                    .as_str()
                    .map(str::to_string)
            })
    }

    async fn dispatch_key(&self, tab: &Tab, key: &str) -> Result<()> {
        let (code, key_code, text) = match key {
            "Enter" => ("Enter", 13, "\r"),
            "Escape" => ("Escape", 27, ""),
            "Tab" => ("Tab", 9, ""),
            "ArrowDown" => ("ArrowDown", 40, ""),
            "ArrowUp" => ("ArrowUp", 38, ""),
            "Backspace" => ("Backspace", 8, ""),
            "PageDown" => ("PageDown", 34, ""),
            "PageUp" => ("PageUp", 33, ""),
            _ => bail!(
                "Unsupported key; use Enter, Escape, Tab, ArrowDown, ArrowUp, Backspace, PageDown, or PageUp"
            ),
        };
        if key == "Enter" && self.signed_in.load(Ordering::SeqCst) {
            let guard_js = format!(
                "(() => {{ const el = document.activeElement; \
                if (!el || el === document.body || el === document.documentElement) return false; \
                const submitBtn = el.form?.querySelector('button:not([type=button]):not([type=reset]),input[type=submit]'); \
                const words = [el, submitBtn].filter(Boolean).map(n => (n.innerText || n.value || n.getAttribute?.('aria-label') || '').replace(/\\s+/g,' ').trim()); \
                const pay = {}; \
                return words.some(w => pay.test(w)); }})()",
                crate::scripts::prepare("BLOOM_PAY_WORDS")
            );
            let contexts = self
                .cdp
                .contexts(&tab.session, "bloom-shopping")
                .await
                .unwrap_or_default();
            for frame in contexts {
                if self
                    .cdp
                    .call(
                        Some(&frame.session),
                        "Runtime.evaluate",
                        json!({"contextId": frame.world, "expression": guard_js, "returnByValue": true}),
                    )
                    .await
                    .is_ok_and(|r| r["result"]["value"] == true)
                {
                    bail!("payment requires approval");
                }
            }
        }
        for kind in ["keyDown", "keyUp"] {
            self.cdp
                .call(
                    Some(&tab.session),
                    "Input.dispatchKeyEvent",
                    json!({
                        "type": kind,
                        "key": key,
                        "code": code,
                        "windowsVirtualKeyCode": key_code,
                        "text": if kind == "keyDown" { text } else { "" },
                    }),
                )
                .await?;
        }
        Ok(())
    }

    async fn wait_for_settled_snapshot(
        &self,
        tab: &mut Tab,
        prev_loader_id: Option<&str>,
        expect_nav: bool,
        fallback_state: &str,
    ) -> Result<Value> {
        if let Some(prev) = prev_loader_id {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            let limit = if cfg!(test) { 30 } else { 2 };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(limit), async {
                let loaded = json!({
                    "expression": "document.readyState === 'complete' || (document.readyState === 'interactive' && Boolean(document.body?.querySelector('a[href],button,input,select,textarea,h1,main,form')))",
                    "returnByValue": true
                });
                loop {
                    let cur = self.current_loader_id(tab).await;
                    let ready = self
                        .cdp
                        .call(Some(&tab.session), "Runtime.evaluate", loaded.clone())
                        .await
                        .is_ok_and(|r| r["result"]["value"] == true);
                    if ready && cur.as_deref() != Some(prev) {
                        break;
                    }
                    if !expect_nav && ready && cur.as_deref() == Some(prev) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            })
            .await;
        }
        let mut last = None;
        let attempts = if cfg!(test) { 4 } else { 15 };
        for attempt in 0..attempts {
            if let Ok(snap) = self.capture_snapshot(tab).await {
                let has_els = snap["elements"]
                    .as_array()
                    .is_some_and(|els| !els.is_empty());
                let text_len = snap["text"].as_str().map_or(0, |t| t.trim().len());
                let has_block = snap.get("blocked_reason").is_some();
                if has_els
                    || has_block
                    || (cfg!(test) && text_len > 0)
                    || (attempt >= 8 && text_len >= 120)
                {
                    return Ok(snap);
                }
                last = Some(snap);
            }
            if attempt + 1 < attempts {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        Ok(last.unwrap_or_else(|| json!({"state": fallback_state})))
    }

    pub(crate) async fn shopping_scope(&self) -> Result<(String, String)> {
        let tab = self.tab.lock().await;
        Ok((journey_context(&tab), self.origin(&tab).await?))
    }

    pub(crate) async fn order_details_for_session(&self, session: &str) -> (Option<String>, Value) {
        if self.has_private_data() {
            return (None, json!([]));
        }
        let (fields, preview) = tokio::join!(
            crate::discovery::order_fields_session(&self.cdp, session),
            crate::discovery::order_preview_session(&self.cdp, session),
        );
        (preview, fields)
    }

    async fn origin(&self, tab: &Tab) -> Result<String> {
        let info = self
            .cdp
            .call(None, "Target.getTargetInfo", json!({"targetId":tab.target}))
            .await?;
        let url = url::Url::parse(info["targetInfo"]["url"].as_str().unwrap_or(""))?;
        Ok(url.origin().ascii_serialization())
    }

    async fn capture_snapshot(&self, tab: &mut Tab) -> Result<Value> {
        // Booking sites may create the tab after the click has returned.
        self.follow_popup(tab).await?;
        tab.generation += 1;
        tab.refs.clear();
        let contexts = self.cdp.contexts(&tab.session, "bloom-shopping").await?;
        let mut elements = Vec::new();
        let mut text = String::new();
        let mut url = String::new();
        let mut blocked_reason: Option<String> = None;
        let snapshot_expr = crate::scripts::prepare(include_str!("snapshot.js"));
        let frame_futs = contexts.into_iter().enumerate().map(|(position, frame)| {
            let expr = snapshot_expr.clone();
            async move {
                let parsed = url::Url::parse(&frame.url)?;
                if !matches!(parsed.scheme(), "http" | "https") && frame.url != "about:blank" {
                    if position == 0 {
                        if parsed.scheme() == "chrome-error" {
                            bail!("The site returned a browser error or blocked automated access");
                        }
                        bail!("Only ordinary shopping documents can be observed");
                    }
                    return Ok(None);
                }
                let (result, root_ax) = if position == 0 {
                    let ax_timeout = if cfg!(test) {
                        std::time::Duration::from_secs(10)
                    } else {
                        std::time::Duration::from_millis(300)
                    };
                    let (r, ax) = tokio::join!(
                        self.cdp.call(
                            Some(&frame.session),
                            "Runtime.evaluate",
                            json!({
                                "contextId": frame.world,
                                "returnByValue": true,
                                "expression": expr
                            }),
                        ),
                        tokio::time::timeout(
                            ax_timeout,
                            self.cdp.call(
                                Some(&frame.session),
                                "Accessibility.getFullAXTree",
                                json!({"frameId": frame.frame_id}),
                            ),
                        ),
                    );
                    (r, Some(ax))
                } else {
                    let r = self
                        .cdp
                        .call(
                            Some(&frame.session),
                            "Runtime.evaluate",
                            json!({
                                "contextId": frame.world,
                                "returnByValue": true,
                                "expression": expr
                            }),
                        )
                        .await;
                    (r, None)
                };
                let result = result?;
                if result.get("exceptionDetails").is_some() {
                    bail!("Shopping document changed; request a new snapshot");
                }
                let snapshot = result["result"]["value"].clone();
                let large_page = snapshot["large_page"] == true;
                let skip_child_ax = position > 0
                    && snapshot["elements"]
                        .as_array()
                        .is_none_or(|els| els.is_empty())
                    && snapshot["blocked_reason"].is_null();
                let outline = if large_page || skip_child_ax {
                    None
                } else if let Some(ax_outcome) = root_ax {
                    match ax_outcome {
                        Ok(Ok(tree)) => Some(accessibility_text(&tree)?),
                        Ok(Err(error)) if error.is::<OversizedReply>() => {
                            eprintln!("checkout accessibility outline exceeded the reply limit");
                            None
                        }
                        Ok(Err(error)) => return Err(error),
                        Err(_) => None,
                    }
                } else {
                    match self
                        .cdp
                        .call(
                            Some(&frame.session),
                            "Accessibility.getFullAXTree",
                            json!({"frameId": frame.frame_id}),
                        )
                        .await
                    {
                        Ok(tree) => Some(accessibility_text(&tree)?),
                        Err(error) if error.is::<OversizedReply>() => {
                            eprintln!("checkout accessibility outline exceeded the reply limit");
                            None
                        }
                        Err(error) => return Err(error),
                    }
                };
                Ok::<
                    Option<(
                        usize,
                        crate::cdp::FrameContext,
                        url::Url,
                        Value,
                        Option<String>,
                    )>,
                    anyhow::Error,
                >(Some((position, frame, parsed, snapshot, outline)))
            }
        });
        for frame_result in crate::cdp::join_all(frame_futs).await {
            let Some((position, frame, parsed, snapshot, outline)) = frame_result? else {
                continue;
            };
            if position == 0 {
                url = snapshot["url"].as_str().unwrap_or("").into();
                blocked_reason = snapshot["blocked_reason"].as_str().map(str::to_string);
            } else if blocked_reason.is_none() {
                blocked_reason = snapshot["blocked_reason"].as_str().map(str::to_string);
            }
            let projected = snapshot["elements"]
                .as_array()
                .context("Missing shopping elements")?;
            let limit = if position == 0 { 300 } else { 20 };
            if let Some(outline) = outline {
                text.push_str(&outline);
            } else if snapshot["large_page"] == true {
                text.push_str("Large page: text is limited to the listed controls.\n");
                for element in projected.iter().take(limit) {
                    if let Some(label) = element["label"].as_str() {
                        text.push_str(label);
                        text.push('\n');
                    }
                    if let Some(context) = element["context"].as_str() {
                        text.push_str(context);
                        text.push('\n');
                    }
                }
            }
            text.push('\n');
            for (index, element) in projected.iter().enumerate() {
                if index >= limit || elements.len() >= 400 {
                    break;
                }
                let mut element = element.clone();
                element["ref"] = json!(format!("{}:{}", tab.generation, tab.refs.len()));
                element["frame_origin"] = json!(parsed.origin().ascii_serialization());
                tab.refs.push(ElementRef {
                    session: frame.session.clone(),
                    world: frame.world,
                    index,
                });
                elements.push(element);
            }
        }
        let mut snapshot = json!({"url": url, "text": text, "elements": elements});
        if let Some(reason) = blocked_reason {
            snapshot["blocked_reason"] = json!(reason);
        }
        if let Some(text) = snapshot["text"].as_str() {
            let cut: String = text.chars().take(30000).collect();
            snapshot["text"] = json!(cut);
        }
        if let Some(elements) = snapshot["elements"].as_array_mut() {
            for element in elements.iter_mut().filter_map(Value::as_object_mut) {
                for field in ["label", "value"] {
                    if let Some(text) = element.get(field).and_then(Value::as_str) {
                        let cut: String = text.chars().take(200).collect();
                        element.insert(field.into(), json!(cut));
                    }
                }
            }
        }
        fit_snapshot(&mut snapshot, SNAPSHOT_BYTES);
        Ok(snapshot)
    }

    async fn act(
        &self,
        tab: &mut Tab,
        reference: &str,
        kind: &str,
        value: &str,
        submit: bool,
    ) -> Result<Value> {
        let prev_loader = if kind == "click" || submit {
            self.current_loader_id(tab).await
        } else {
            None
        };
        let (generation, index) = reference
            .split_once(':')
            .context("Invalid element reference")?;
        if generation.parse::<u64>()? != tab.generation {
            bail!("Stale element reference; request a new snapshot");
        }
        let index = index.parse::<usize>()?;
        if value.len() > 8192 {
            bail!("Input exceeds limit");
        }
        let binding = tab
            .refs
            .get(index)
            .context("Stale element reference; request a new snapshot")?
            .clone();
        let index = binding.index;
        let world = binding.world;
        let guard_pay = self.signed_in.load(Ordering::SeqCst);
        let expression = format!(
            "({})({index},{},{},{guard_pay})",
            crate::scripts::prepare(include_str!("act.js")),
            serde_json::to_string(kind)?,
            serde_json::to_string(value)?
        );
        let response = self
            .cdp
            .call(
                Some(&binding.session),
                "Runtime.evaluate",
                json!({"contextId":world,"expression":expression,"returnByValue":true,"userGesture":true}),
            )
            .await?;
        if let Some(details) = response.get("exceptionDetails") {
            let description = details["exception"]["description"].as_str().unwrap_or("");
            let text = details["text"].as_str().unwrap_or("");
            let reason = if description.is_empty() {
                text
            } else {
                description
            };
            if reason.lines().next() == Some("Error: wrong field") {
                bail!(
                    "Choose an input for typing or a select for selection; request a new snapshot"
                );
            }
            if reason.lines().next() == Some("Error: option unavailable") {
                bail!("Choose an available option value from a new snapshot");
            }
            if reason
                .lines()
                .next()
                .unwrap_or("")
                .contains("payment requires approval")
            {
                bail!("payment requires approval");
            }
            bail!("Shopping document changed; request a new snapshot");
        }
        if response["result"]["value"]["state"] == "click_point"
            && let (Some(x), Some(y)) = (
                response["result"]["value"]["x"].as_f64(),
                response["result"]["value"]["y"].as_f64(),
            )
        {
            self.cdp
                .call(
                    Some(&tab.session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mouseMoved","x":x,"y":y}),
                )
                .await?;
            let point_arg = serde_json::to_string(&json!({"x": x, "y": y}).to_string())?;
            let guard_expr = format!(
                "({})({index},\"guard_click\",{point_arg},{guard_pay})",
                crate::scripts::prepare(include_str!("act.js"))
            );
            // Re-run payment and hit-target guard right before mousePressed in
            // case layout shifted or hover mutated the element under (x, y).
            let pre_guard = self
                .cdp
                .call(
                    Some(&binding.session),
                    "Runtime.evaluate",
                    json!({"contextId":world,"expression":guard_expr,"returnByValue":true}),
                )
                .await?;
            if let Some(details) = pre_guard.get("exceptionDetails") {
                return Err(click_guard_error(details));
            }
            self.cdp
                .call(
                    Some(&tab.session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mousePressed","x":x,"y":y,"button":"left","buttons":1,"clickCount":1}),
                )
                .await?;
            // Re-run payment and hit-target guard after mousePressed in case
            // mousedown mutated or shifted a payment button under (x, y).
            let guard_resp = self
                .cdp
                .call(
                    Some(&binding.session),
                    "Runtime.evaluate",
                    json!({"contextId":world,"expression":guard_expr,"returnByValue":true}),
                )
                .await?;
            if let Some(details) = guard_resp.get("exceptionDetails") {
                let _ = self
                    .cdp
                    .call(
                        Some(&tab.session),
                        "Input.dispatchMouseEvent",
                        json!({"type":"mouseReleased","x":0,"y":0,"button":"left","buttons":0,"clickCount":1}),
                    )
                    .await;
                return Err(click_guard_error(details));
            }
            self.cdp
                .call(
                    Some(&tab.session),
                    "Input.dispatchMouseEvent",
                    json!({"type":"mouseReleased","x":x,"y":y,"button":"left","buttons":0,"clickCount":1}),
                )
                .await?;
        }
        let expect_nav = response["result"]["value"]["navigating"] == true;
        // Every action invalidates refs, including same-document replacement.
        tab.generation += 1;
        if submit {
            self.dispatch_key(tab, "Enter").await?;
        }
        if kind == "click" {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            if let Err(error) = self.follow_popup(tab).await {
                eprintln!("checkout did not follow a popup after a click: {error:#}");
            }
        }
        self.wait_for_settled_snapshot(tab, prev_loader.as_deref(), expect_nav, "acted")
            .await
    }

    async fn follow_popup(&self, tab: &mut Tab) -> Result<()> {
        let targets = self.cdp.call(None, "Target.getTargets", json!({})).await?;
        let pages = targets["targetInfos"]
            .as_array()
            .context("Missing browser targets")?;
        let children = pages
            .iter()
            .filter(|page| page["type"] == "page" && page["openerId"] == tab.target)
            .collect::<Vec<_>>();
        let child = match children.as_slice() {
            [] => return Ok(()),
            [child] => child,
            _ => bail!("Multiple shopping pages opened; choose the page in private control"),
        };
        let url = child["url"].as_str().context("Missing popup URL")?;
        // Chromium reports an empty URL while a newly opened page initializes.
        // Snapshot independently checks its eventual document URL.
        if !matches!(url, "" | "about:blank")
            && !matches!(url::Url::parse(url)?.scheme(), "http" | "https")
        {
            bail!("Only ordinary HTTP(S) shopping popups are supported");
        }
        let target = child["targetId"].as_str().context("Missing popup target")?;
        let journey = tab.journey;
        match attach_tab(
            &self.cdp,
            tab.context.clone(),
            target.to_owned(),
            tab.generation + 1,
        )
        .await
        {
            Ok(popup) => {
                *tab = popup;
                tab.journey = journey;
                Ok(())
            }
            // A download (such as a PDF link) or a self-closing popup can
            // disappear while attaching. Keep shopping on the current page.
            Err(_) if !self.target_exists(target).await => {
                eprintln!("checkout ignored a popup that closed while opening");
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn target_exists(&self, target: &str) -> bool {
        self.cdp
            .call(None, "Target.getTargetInfo", json!({"targetId":target}))
            .await
            .is_ok()
    }

    /// A followed popup can close itself later. Continue on the one page left
    /// in this browsing context, or a blank tab there, so the journey and its
    /// cookies survive and later requests do not fail forever.
    async fn recover_closed_tab(&self, tab: &mut Tab) -> Result<()> {
        if self.target_exists(&tab.target).await {
            return Ok(());
        }
        let targets = self.cdp.call(None, "Target.getTargets", json!({})).await?;
        let pages = targets["targetInfos"]
            .as_array()
            .context("Missing browser targets")?
            .iter()
            .filter(|page| page["type"] == "page" && page["browserContextId"] == tab.context)
            .filter_map(|page| page["targetId"].as_str())
            .collect::<Vec<_>>();
        let (context, generation, journey) = (tab.context.clone(), tab.generation + 1, tab.journey);
        let survivor = match pages.as_slice() {
            [page] => {
                match attach_tab(&self.cdp, context.clone(), (*page).to_owned(), generation).await {
                    Ok(survivor) => Some(survivor),
                    // The last page can close while attaching; open a blank one.
                    Err(_) if !self.target_exists(page).await => None,
                    Err(error) => return Err(error),
                }
            }
            _ => None,
        };
        *tab = match survivor {
            Some(survivor) => survivor,
            None => new_tab(&self.cdp, Some(context), generation).await?,
        };
        tab.journey = journey;
        eprintln!("checkout recovered shopping after its page closed");
        Ok(())
    }

    fn available(&self) -> Result<()> {
        if self.unusable.load(Ordering::SeqCst) {
            bail!("Checkout browser is restarting; check request status before another payment");
        }
        if self.revoked.load(Ordering::SeqCst) {
            bail!("Checkout has private control; shopping is paused");
        }
        Ok(())
    }

    pub(crate) async fn handoff(&self) -> Result<PrivateTab> {
        self.available()?;
        if self.revoked.swap(true, Ordering::SeqCst) {
            bail!("Checkout is already private");
        }
        let mut tab = self.tab.lock().await; // Drain the one in-flight command.
        tab.refs.clear();
        tab.generation += 1;
        Ok(PrivateTab {
            cdp: self.cdp.clone(),
            session: tab.session.clone(),
            target: tab.target.clone(),
            #[cfg(test)]
            fixture_payment_hosts: self.fixture_payment_hosts,
        })
    }

    #[cfg(test)]
    pub(crate) async fn lose_shopping_context(&self) {
        self.tab.lock().await.context = "missing-context".into();
    }

    /// Discards the checkout's browsing context, including cookies and storage
    /// the merchant kept, so shopping never reopens a private session and may
    /// return to the booking site.
    pub(crate) async fn return_control(&self) -> Result<()> {
        self.reset_shopping(false).await.inspect_err(|_| {
            self.unusable.store(true, Ordering::SeqCst);
        })
    }

    /// Closes every private page but keeps the context's cookies and storage,
    /// so the person stays signed in to the sites they used. Refused once saved
    /// traveler values were filled: a merchant may store and redisplay them.
    pub(crate) async fn return_control_signed_in(&self) -> Result<()> {
        if self.has_private_data() {
            bail!("Private card or saved details were used here; this session cannot be kept");
        }
        self.reset_shopping(true).await.inspect_err(|_| {
            self.unusable.store(true, Ordering::SeqCst);
        })
    }

    async fn reset_shopping(&self, keep_session: bool) -> Result<()> {
        let mut tab = self.tab.lock().await;
        // A headed browser quits when its last window closes, so open the
        // replacement page before closing the private ones.
        let fresh = new_tab(
            &self.cdp,
            keep_session.then(|| tab.context.clone()),
            tab.generation + 1,
        )
        .await?;
        if !keep_session
            && let Err(error) = self
                .cdp
                .call(
                    None,
                    "Target.disposeBrowserContext",
                    json!({"browserContextId":tab.context}),
                )
                .await
        {
            // A previous attempt may have disposed it already. Retry only when
            // the replacement is the sole context left.
            let contexts = self
                .cdp
                .call(None, "Target.getBrowserContexts", json!({}))
                .await?;
            if contexts["browserContextIds"]
                .as_array()
                .is_none_or(|ids| ids.iter().any(|id| *id != json!(fresh.context)))
            {
                return Err(error);
            }
        }
        // The entire browser belongs to checkout, including script-opened popups.
        // closeTarget acknowledges a request, not destruction. Keep shopping
        // revoked until every private page has disappeared, including popups
        // created while the initial pages were closing.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let targets = self.cdp.call(None, "Target.getTargets", json!({})).await?;
            let pages = targets["targetInfos"]
                .as_array()
                .context("Missing browser targets")?
                .iter()
                .filter(|target| target["type"] == "page" && target["targetId"] != fresh.target)
                .collect::<Vec<_>>();
            if pages.is_empty() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Private pages did not close; shopping remains revoked");
            }
            for target in pages {
                self.cdp
                    .call(
                        None,
                        "Target.closeTarget",
                        json!({"targetId":target["targetId"]}),
                    )
                    .await?;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let journey = tab.journey + 1;
        *tab = fresh;
        tab.journey = journey;
        self.private_data_used.store(false, Ordering::SeqCst);
        self.signed_in.store(keep_session, Ordering::SeqCst);
        self.revoked.store(false, Ordering::SeqCst);
        Ok(())
    }
}

async fn new_tab(cdp: &Cdp, context: Option<String>, generation: u64) -> Result<Tab> {
    let context = match context {
        Some(context) => context,
        None => cdp
            .call(None, "Target.createBrowserContext", json!({}))
            .await?["browserContextId"]
            .as_str()
            .context("Missing browser context")?
            .to_owned(),
    };
    let created = cdp
        .call(
            None,
            "Target.createTarget",
            json!({"url":"about:blank","browserContextId":context}),
        )
        .await?;
    let target = created["targetId"]
        .as_str()
        .context("Missing tab")?
        .to_owned();
    attach_tab(cdp, context, target, generation).await
}

async fn attach_tab(cdp: &Cdp, context: String, target: String, generation: u64) -> Result<Tab> {
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
        )
        .await?;
    let session = attached["sessionId"]
        .as_str()
        .context("Missing browser session")?
        .to_owned();
    cdp.call(Some(&session), "Page.enable", json!({})).await?;
    cdp.call(Some(&session), "Network.enable", json!({}))
        .await?;
    let _ = cdp
        .call(
            Some(&session),
            "Network.setBlockedURLs",
            json!({
                "urls": [
                    "*.mp4", "*.webm", "*.mov", "*.woff", "*.woff2", "*.ttf",
                    "*doubleclick.net*", "*googlesyndication.com*",
                    "*google-analytics.com*", "*googletagmanager.com*",
                    "*connect.facebook.net*", "*analytics.tiktok.com*",
                    "*hotjar.com*", "*clarity.ms*", "*cdn.segment.com*",
                    "*browser-intake-datadoghq.com*", "*fullstory.com*",
                    "*amazon-adsystem.com*", "*klaviyo.com*", "*gorgias.chat*",
                    "*intercom.io*", "*zendesk.com*", "*criteo.com*",
                    "*taboola.com*", "*outbrain.com*", "*bat.bing.com*",
                    "*ct.pinterest.com*", "*sc-static.net*"
                ]
            }),
        )
        .await;
    cdp.call(
        Some(&session),
        "Emulation.setDeviceMetricsOverride",
        json!({"width":1280,"height":900,"deviceScaleFactor":1,"mobile":false}),
    )
    .await?;
    cdp.call(Some(&session), "Runtime.enable", json!({}))
        .await?;
    Ok(Tab {
        context,
        target,
        session,
        refs: Vec::new(),
        generation,
        journey: 0,
    })
}

fn click_guard_error(details: &Value) -> anyhow::Error {
    let reason = details["exception"]["description"]
        .as_str()
        .or_else(|| details["text"].as_str())
        .unwrap_or("");
    if reason
        .lines()
        .next()
        .unwrap_or("")
        .contains("payment requires approval")
    {
        anyhow::anyhow!("payment requires approval")
    } else {
        anyhow::anyhow!("Shopping document changed; request a new snapshot")
    }
}

fn shopping_url(url: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(url).context("Invalid browsing URL")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        bail!("Only ordinary HTTP(S) shopping URLs are supported");
    }
    Ok(parsed)
}

/// Machine refuses a reply line (with its newline) over 128 KiB.
const SNAPSHOT_BYTES: usize = 128 * 1024 - 1;

/// Fits a snapshot into `budget` bytes: drop element context, then select
/// options, then halve the text, then drop trailing elements. Marks the cut.
fn fit_snapshot(snapshot: &mut Value, budget: usize) {
    let size = |s: &Value| serde_json::to_vec(s).map_or(usize::MAX, |b| b.len());
    for step in 0.. {
        if size(snapshot) <= budget {
            return;
        }
        snapshot["truncated"] = json!(true);
        let text = snapshot["text"].as_str().unwrap_or("").to_owned();
        let chars = text.chars().count();
        let Some(elements) = snapshot["elements"].as_array_mut() else {
            return;
        };
        match step {
            0 | 1 => {
                let field = if step == 0 { "context" } else { "options" };
                for element in elements.iter_mut().filter_map(Value::as_object_mut) {
                    element.remove(field);
                }
            }
            _ if chars > 2000 => {
                snapshot["text"] = json!(text.chars().take(chars / 2).collect::<String>());
            }
            _ if !elements.is_empty() => elements.truncate(elements.len() * 9 / 10),
            _ if chars > 0 => snapshot["text"] = json!(""),
            _ => return,
        }
    }
}

fn journey_context(tab: &Tab) -> String {
    format!("{}:{}", tab.context, tab.journey)
}

fn accessibility_text(tree: &Value) -> Result<String> {
    let nodes = tree["nodes"]
        .as_array()
        .context("Missing accessibility tree")?;
    let mut hidden = std::collections::HashSet::new();
    // Values and select options come from the controlled element projection.
    // AX can repeat a selected birth month outside that value's redaction.
    let mut queue = nodes
        .iter()
        .filter(|n| {
            matches!(
                n["role"]["value"].as_str(),
                Some("textbox" | "searchbox" | "combobox" | "Iframe" | "IframePresentational")
            )
        })
        .filter_map(|n| n["nodeId"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    while let Some(id) = queue.pop() {
        if !hidden.insert(id.clone()) {
            continue;
        }
        if let Some(node) = nodes.iter().find(|n| n["nodeId"] == id)
            && let Some(children) = node["childIds"].as_array()
        {
            queue.extend(
                children
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned)),
            );
        }
    }
    // Text nodes repeat the name of the node that contains them.
    let mut parent_name = std::collections::HashMap::new();
    for node in nodes {
        for child in node["childIds"].as_array().into_iter().flatten() {
            if let (Some(child), Some(name)) = (child.as_str(), node["name"]["value"].as_str()) {
                parent_name.insert(child, name);
            }
        }
    }
    let text = nodes
        .iter()
        .filter(|n| n["ignored"] != true)
        .filter(|n| !hidden.contains(n["nodeId"].as_str().unwrap_or("")))
        .filter_map(|n| {
            let role = n["role"]["value"].as_str()?;
            let name = n["name"]["value"].as_str()?;
            let repeats_parent =
                role == "StaticText" && parent_name.get(n["nodeId"].as_str()?) == Some(&name);
            if name.is_empty()
                || repeats_parent
                || matches!(
                    role,
                    "InlineTextBox" | "textbox" | "Iframe" | "IframePresentational"
                )
            {
                None
            } else {
                Some(format!("{role}: {name}"))
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, response::Html, routing::get};

    #[test]
    fn dense_snapshots_fit_the_machine_reply_limit() {
        let small = json!({"url":"https://shop.example/","text":"Basket","elements":[]});
        let mut fitted = small.clone();
        fit_snapshot(&mut fitted, SNAPSHOT_BYTES);
        assert_eq!(fitted, small);
        let element = |i: usize| {
            json!({"ref":format!("1:{i}"),"frame_origin":"https://shop.example","role":"select",
            "label":"é".repeat(200),"context":"x".repeat(240),"type":"select-one",
            "options":(0..40).map(|o| json!({"value":format!("{o}"),"label":"Country name"})).collect::<Vec<_>>()})
        };
        for text in ["ü".repeat(30000), String::new()] {
            let mut snapshot = json!({"url":"https://shop.example/list","text":text,
                "elements":(0..400).map(element).collect::<Vec<_>>()});
            fit_snapshot(&mut snapshot, SNAPSHOT_BYTES);
            assert!(serde_json::to_vec(&snapshot).unwrap().len() <= SNAPSHOT_BYTES);
            let parsed: bloom_checkout_api::Snapshot = serde_json::from_value(snapshot).unwrap();
            assert!(parsed.truncated && !parsed.elements.is_empty());
        }
    }

    #[test]
    fn page_text_names_each_line_once() {
        let node = |id: &str, role: &str, name: &str, children: &[&str]| json!({"nodeId":id,"role":{"value":role},"name":{"value":name},"childIds":children});
        let tree = json!({"nodes":[
            node("1", "link", "Sign in", &["2"]),
            node("2", "StaticText", "Sign in", &["3"]),
            node("3", "InlineTextBox", "Sign in", &[]),
            node("4", "heading", "Top flights", &["5"]),
            node("5", "StaticText", "From 305 US dollars", &["6", "7"]),
            node("6", "InlineTextBox", "From 305 ", &[]),
            node("7", "InlineTextBox", "US dollars", &[]),
        ]});
        assert_eq!(
            accessibility_text(&tree).unwrap(),
            "link: Sign in\nheading: Top flights\nStaticText: From 305 US dollars"
        );
    }

    /// Redirects, subresources and popups go through the same address check
    /// as the first page, so a permitted page cannot reach a local service.
    #[tokio::test]
    async fn shopping_cannot_reach_a_refused_address_by_any_route() {
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_url = format!("http://127.0.0.1:{}/", local.local_addr().unwrap().port());
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        let local_server = tokio::spawn(async move {
            axum::serve(
                local,
                Router::new().fallback(get(move || {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async { Html("<h1>local secret</h1>") }
                })),
            )
            .await
            .unwrap();
        });
        // The shop stands in for a public site: the only allowed address.
        let shop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shop_address = shop.local_addr().unwrap();
        let page = format!(
            "<img src='{local_url}img'><script>fetch('{local_url}fetch').catch(()=>{{}});\
             window.open('{local_url}popup')</script><a href='/redirect'>next</a>"
        );
        let target = local_url.clone();
        let shop_server = tokio::spawn(async move {
            axum::serve(
                shop,
                Router::new()
                    .route("/", get(move || async move { Html(page) }))
                    .route(
                        "/redirect",
                        get(move || async move { axum::response::Redirect::temporary(&target) }),
                    ),
            )
            .await
            .unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let browser = Browser::launch_with_egress(
            &crate::test_chromium(),
            &root.path().join("profile"),
            &["--no-sandbox".into()],
            Arc::new(move |address| {
                if address == shop_address {
                    crate::egress::Reach::Allow
                } else {
                    crate::egress::Reach::Refuse
                }
            }),
            &[],
        )
        .await
        .unwrap();
        let shop_url = format!("http://{shop_address}/");
        for url in [
            local_url.clone(),
            local_url.replace("127.0.0.1", "localhost"),
            shop_url.clone(),
            format!("{shop_url}redirect"),
        ] {
            browser
                .browse(BrowseRequest::Open { url: url.clone() })
                .await
                .unwrap();
            let text = browser
                .browse(BrowseRequest::Snapshot)
                .await
                .map(|s| s.to_string())
                .unwrap_or_default();
            assert!(!text.contains("local secret"), "{url}: {text}");
            if url == shop_url {
                // The allowed shop itself loads, so the refusals are the policy's.
                assert!(text.contains("next"), "{text}");
            }
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        local_server.abort();
        shop_server.abort();
    }

    #[tokio::test]
    async fn comprar_and_kaufen_require_payment_approval() {
        let root = tempfile::tempdir().unwrap();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.path().join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let site = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route(
                    "/",
                    get(|| async {
                        Html(r#"
                          <button>Comprar</button><button>Kaufen</button>
                          <button onclick="document.title='unsafe booking'">Book Now</button>
                          <button onclick="document.title='unsafe purchase'">PURCHASE &amp; ACCEPT</button>
                          <button onclick="document.title='unsafe Turkish payment'">Öde</button>
                          <button onclick="document.title='unsafe Vietnamese payment'">Thanh toán Ngay</button>
                          <button onclick="document.title='unsafe Norwegian payment'">Betal</button>
                          <button onclick="document.title='unsafe Hungarian payment'">Fizetés</button>
                          <span id="pay-name">Pay now</span>
                          <button aria-labelledby="pay-name" onmousedown="document.title='unsafe down'">Next</button>
                          <button onmousedown="this.textContent='Pay now'" onclick="document.title='unsafe click'">Proceed</button>
                          <label for="labelled-pay">Continue labelled payment</label>
                          <input id="labelled-pay" type="submit" value="Pay now" style="display:none" onclick="document.title='unsafe labelled payment'">
                          <label for="labelled-button">Review labelled payment</label>
                          <button id="labelled-button" aria-label="Complete booking" style="display:none" onclick="document.title='unsafe labelled booking'">Confirm</button>
                          <input type="image" name="image-payment" alt="Pay now" style="width:40px;height:20px" onclick="document.title='unsafe image payment'">
                          <label for="labelled-image">Continue image payment</label>
                          <input id="labelled-image" type="image" alt="Pay now" style="display:none" onclick="document.title='unsafe labelled image payment'">
                          <button onclick="document.title='unsafe order'">Place my order</button>
                          <button onclick="document.title='unsafe icon'">🔒 Pay securely</button>
                          <button onclick="document.title='unsafe one-click'">1-Click Buy</button>
                          <button onclick="document.title='unsafe pictured'"><img alt="Confirm purchase" width="20" height="20"></button>
                          <button>Ödeme Sayfasına Devam Et</button>
                          <button>Tiếp theo: Thanh toán &gt;</button>
                          <button>Gå til betaling</button>
                          <button>Tovább a fizetéshez</button>
                          <button>Fizetési lehetőségek</button>
                        "#)
                    }),
                ),
            )
            .await
            .unwrap();
        });
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let reference = |label: &str| {
            snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|element| element["label"] == label)
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        // Once signed in, payment/order wording is guarded.
        browser.set_signed_in(true);
        for label in [
            "Comprar",
            "Kaufen",
            "Book Now",
            "PURCHASE & ACCEPT",
            "Öde",
            "Thanh toán Ngay",
            "Betal",
            "Fizetés",
            "Pay now",
            "Proceed",
            "Continue labelled payment",
            "Review labelled payment",
            "image-payment",
            "Continue image payment",
            "Place my order",
            "🔒 Pay securely",
            "1-Click Buy",
            "Confirm purchase",
        ] {
            let error = browser
                .browse(BrowseRequest::Click {
                    element_ref: reference(label),
                })
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("payment requires approval"),
                "{label}: {error}"
            );
        }
        for label in [
            "Ödeme Sayfasına Devam Et",
            "Tiếp theo: Thanh toán >",
            "Gå til betaling",
            "Tovább a fizetéshez",
            "Fizetési lehetőségek",
        ] {
            let current = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            let element_ref = current["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label)
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned();
            browser
                .browse(BrowseRequest::Click { element_ref })
                .await
                .unwrap();
        }
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(!after["text"].as_str().unwrap().contains("unsafe"));
        // In a guest session (not signed in), clicking "Book Now" is allowed
        // because the merchant has no saved card on file.
        browser.set_signed_in(false);
        let book_ref = after["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Book Now")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let guest_snap = browser
            .browse(BrowseRequest::Click {
                element_ref: book_ref,
            })
            .await
            .unwrap();
        assert!(guest_snap["elements"].is_array());
        site.abort();
    }

    #[tokio::test]
    #[ignore = "real public Shopify cart, no card or purchase; requires network"]
    async fn shopify_public_cart_remains_browsable() {
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        browser
            .browse(BrowseRequest::Open {
                url: "https://shop.simplyonpurpose.org/products/story-starters".into(),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let button = snapshot["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|element| element["label"] == "Add to Cart")
            .unwrap();
        browser
            .browse(BrowseRequest::Click {
                element_ref: button["ref"].as_str().unwrap().into(),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        browser.browse(BrowseRequest::Snapshot).await.unwrap();
    }
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "public airline airport picker only; no passengers, card or purchase"]
    async fn aerolineas_public_airport_autocomplete() {
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        browser
            .browse(BrowseRequest::Open {
                url: "https://www.aerolineas.com.ar/".into(),
            })
            .await
            .unwrap();
        let mut before = json!({});
        let mut reference = None;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let Ok(snapshot) = browser.browse(BrowseRequest::Snapshot).await else {
                continue;
            };
            before = snapshot;
            reference = before["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| {
                    e["role"] == "input" && matches!(e["label"].as_str(), Some("Origen" | "Origin"))
                })
                .and_then(|e| e["ref"].as_str())
                .map(str::to_owned);
            if reference.is_some() {
                break;
            }
        }
        let reference =
            reference.unwrap_or_else(|| panic!("Airline origin field absent: {before}"));
        if let Some(cookie) = before["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Aceptar solo las esenciales")
        {
            browser
                .browse(BrowseRequest::Click {
                    element_ref: cookie["ref"].as_str().unwrap().into(),
                })
                .await
                .unwrap();
            let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            let origin = snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| {
                    e["role"] == "input" && matches!(e["label"].as_str(), Some("Origen" | "Origin"))
                })
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned();
            browser
                .browse(BrowseRequest::Type {
                    element_ref: origin,
                    text: "Cordoba".into(),
                    submit: false,
                })
                .await
                .unwrap();
        } else {
            browser
                .browse(BrowseRequest::Type {
                    element_ref: reference,
                    text: "Cordoba".into(),
                    submit: false,
                })
                .await
                .unwrap();
        }
        let mut after = json!({});
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(snapshot) = browser.browse(BrowseRequest::Snapshot).await {
                after = snapshot;
                if after["elements"].as_array().unwrap().iter().any(|e| {
                    e["label"]
                        .as_str()
                        .is_some_and(|label| label.contains("COR"))
                }) {
                    break;
                }
            }
        }
        // The control projection carries suggestions even when AX hides the
        // combobox subtree to avoid repeating private field values in text.
        let airport = after["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| {
                e["label"]
                    .as_str()
                    .is_some_and(|label| label.contains("COR"))
            })
            .expect("Clickable Córdoba airport suggestion");
        browser
            .browse(BrowseRequest::Click {
                element_ref: airport["ref"].as_str().unwrap().into(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn shopping_refuses_private_card_and_password_input() {
        let root = tempfile::tempdir().unwrap();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.path().join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        for html in [
            "<input aria-label='Card number'>",
            "<input name='card_number'>",
            "<label>Cardholder name<input></label>",
            "<span id='caption'>Security code</span><input aria-labelledby='caption'>",
            "<div>Card number<input></div>",
            "<div>Card number<input placeholder='1234 1234 1234 1234'></div>",
            r#"<div id=host><span slot=caption>Card number</span></div><script>host.attachShadow({mode:'open'}).innerHTML='<label><slot name="caption"></slot><input></label>';</script>"#,
            "<input type=password>",
            "<input autocomplete='section-checkout billing cc-number'>",
            "<input aria-label='Travel reference' onfocus=\"this.setAttribute('aria-label','Card number')\">",
            "<select autocomplete='cc-exp-month'><option value=''>Choose</option><option value='12'>12</option></select>",
            "<label>Card expiry month<select><option value=''>Choose</option><option value='12'>12</option></select></label>",
        ] {
            let (url, server) =
                crate::discovery::tests::fixture(format!("<!doctype html>{html}")).await;
            browser.browse(BrowseRequest::Open { url }).await.unwrap();
            let snapshot = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    if let Ok(snapshot) = browser.browse(BrowseRequest::Snapshot).await
                        && snapshot["elements"].as_array().is_some_and(|elements| {
                            elements
                                .iter()
                                .any(|e| e["role"] == "input" || e["role"] == "select")
                        })
                    {
                        break snapshot;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            let field = snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["role"] == "input" || e["role"] == "select")
                .unwrap();
            let element_ref = field["ref"].as_str().unwrap().to_owned();
            let request = if field["role"] == "select" {
                BrowseRequest::Select {
                    element_ref,
                    value: "12".into(),
                }
            } else {
                BrowseRequest::Type {
                    element_ref,
                    text: "4242424242424242".into(),
                    submit: false,
                }
            };
            assert!(
                browser.browse(request).await.is_err(),
                "Private field accepted shopping input: {html}"
            );
            let tab = browser.tab.lock().await;
            assert_eq!(
                browser
                    .cdp
                    .evaluate(
                        &tab.session,
                        "(document.querySelector('input,select') || document.querySelector('#host').shadowRoot.querySelector('input')).value".into()
                    )
                    .await
                    .unwrap(),
                "",
                "{html}"
            );
            drop(tab);
            server.abort();
        }
    }

    #[tokio::test]
    async fn shopping_type_triggers_autocomplete_and_click_follows_popup() {
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let fixture = tokio::spawn(async move {
            axum::serve(listener, Router::new()
                .route("/", get(|| async { Html(r#"<!doctype html>
                  <input aria-label="Origin" onkeyup="document.getElementById('suggestion').hidden=this.value!=='Cordoba'">
                  <div id="suggestion" role="option" hidden onclick="setTimeout(()=>window.open('/flight'),100)">Córdoba COR</div>
                  <div role="gridcell" aria-label="Sun Oct 25 2026" onclick="this.innerText='Date selected'">25</div>
                  <div role="gridcell" aria-disabled="true">Unavailable date</div>
                  <div ng-click="selectFlight()" onclick="this.innerText='Flight selected'">Select itinerary</div>
                  <div data-ng-click="disabled()" aria-disabled="true">Disabled itinerary</div>
                  <div ng-click="hidden()" hidden>Hidden itinerary</div>
                  <div ng-click="pay()" onclick="document.body.innerHTML='Unexpected payment'">Pagar</div>
                  <input aria-label="Private card" autocomplete="cc-number">
                  <button>Pay</button>"#) }))
                .route("/flight", get(|| async { Html("<h1>Flight AR1554</h1>") })))
                .await.unwrap();
        });
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let before = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let reference = |snapshot: &Value, label: &str| {
            snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label)
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert!(!before.to_string().contains("Córdoba COR"));
        for label in ["Disabled itinerary", "Hidden itinerary"] {
            assert!(
                !before["elements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["label"] == label)
            );
        }
        browser.set_signed_in(true);
        assert!(
            browser
                .browse(BrowseRequest::Click {
                    element_ref: reference(&before, "Pagar"),
                })
                .await
                .is_err()
        );
        browser.set_signed_in(false);
        let wrong_field = browser
            .browse(BrowseRequest::Type {
                element_ref: reference(&before, "Select itinerary"),
                text: "Cordoba".into(),
                submit: false,
            })
            .await
            .unwrap_err();
        assert!(wrong_field.to_string().contains("Choose an input"));
        browser
            .browse(BrowseRequest::Click {
                element_ref: reference(&before, "Select itinerary"),
            })
            .await
            .unwrap();
        let before = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(before["text"].as_str().unwrap().contains("Flight selected"));
        assert!(
            !before["elements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["label"] == "Unavailable date")
        );
        browser
            .browse(BrowseRequest::Click {
                element_ref: reference(&before, "Sun Oct 25 2026"),
            })
            .await
            .unwrap();
        let before = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(before["text"].as_str().unwrap().contains("Date selected"));
        browser
            .browse(BrowseRequest::Type {
                element_ref: reference(&before, "Origin"),
                text: "Cordoba".into(),
                submit: false,
            })
            .await
            .unwrap();
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(after.to_string().contains("Córdoba COR"));
        assert!(
            browser
                .browse(BrowseRequest::Type {
                    element_ref: reference(&after, "Private card"),
                    text: "4242424242424242".into(),
                    submit: false,
                })
                .await
                .is_err()
        );
        browser.set_signed_in(true);
        assert!(
            browser
                .browse(BrowseRequest::Click {
                    element_ref: reference(&after, "Pay"),
                })
                .await
                .is_err()
        );
        browser.set_signed_in(false);
        browser
            .browse(BrowseRequest::Click {
                element_ref: reference(&after, "Córdoba COR"),
            })
            .await
            .unwrap();
        let popup = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(snapshot) = browser.browse(BrowseRequest::Snapshot).await
                    && snapshot["url"]
                        .as_str()
                        .is_some_and(|url| url.ends_with("/flight"))
                    && snapshot["text"]
                        .as_str()
                        .is_some_and(|text| text.contains("Flight AR1554"))
                {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("shopping popup never became ready");
        assert!(popup["url"].as_str().unwrap().ends_with("/flight"));
        assert!(popup["text"].as_str().unwrap().contains("Flight AR1554"));
        fixture.abort();
    }

    #[tokio::test]
    async fn document_and_closing_popups_leave_shopping_usable() {
        let root = tempfile::tempdir().unwrap();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.path().join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let fixture =
            tokio::spawn(async move {
                axum::serve(listener, Router::new()
                .route("/", get(|| async { Html(r#"<!doctype html><h1>Product page</h1>
                  <a href="/manual.pdf?token=secret#page=2" target="_blank">Manual del usuario</a>
                  <a href="javascript:void(0)">Script link</a>
                  <button onclick="window.open('/gone')">Brief popup</button>
                  <button onclick="window.open('/late')">Late popup</button>"#) }))
                .route("/gone", get(|| async { Html("<script>window.close()</script>") }))
                .route("/late", get(|| async {
                    Html("<h1>Popup</h1><script>setTimeout(()=>window.close(),400)</script>")
                }))
                .route("/manual.pdf", get(|| async {
                    ([("content-type", "application/pdf")], "%PDF-1.4\n%%EOF\n")
                })))
                .await.unwrap();
            });
        let reference = |snapshot: &Value, label: &str| {
            snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label)
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        for label in ["Manual del usuario", "Brief popup", "Late popup"] {
            browser
                .browse(BrowseRequest::Open { url: url.clone() })
                .await
                .unwrap();
            let page = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            serde_json::from_value::<bloom_checkout_api::BrowseResponse>(page.clone()).unwrap();
            let link = |label: &str| {
                page["elements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["label"] == label)
                    .unwrap()["href"]
                    .clone()
            };
            // Agents can read a document link without opening it; queries and
            // fragments can carry tokens and stay out.
            assert_eq!(
                link("Manual del usuario"),
                json!(format!("{url}manual.pdf"))
            );
            assert_eq!(link("Script link"), Value::Null);
            assert_eq!(link("Brief popup"), Value::Null);
            browser
                .browse(BrowseRequest::Click {
                    element_ref: reference(&page, label),
                })
                .await
                .unwrap();
            // Give the popup time to load, download or close itself.
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = browser.browse(BrowseRequest::Snapshot).await;
            }
            browser
                .browse(BrowseRequest::Open { url: url.clone() })
                .await
                .unwrap_or_else(|e| panic!("open after {label}: {e:#}"));
            let again = browser
                .browse(BrowseRequest::Snapshot)
                .await
                .unwrap_or_else(|e| panic!("snapshot after {label}: {e:#}"));
            assert!(again["text"].as_str().unwrap().contains("Product page"));
        }
        fixture.abort();
    }

    #[tokio::test]
    async fn large_catalog_keeps_filters_private_fields_and_following_actions_usable() {
        // Text alone exceeds the pipe limit: platform accessibility trees
        // differ in whether they repeat it in inline-text nodes.
        let rows = format!("<p>{}</p>", "x".repeat(2048)).repeat(4500);
        let flights = (0..350)
            .map(|i| format!("<button onclick=\"this.textContent='Selected fixture {i}'\">Select fixture {i}</button>"))
            .collect::<String>();
        let (url, fixture) = crate::discovery::tests::fixture(format!(
            "<!doctype html><style>p{{white-space:nowrap}}</style>
             <label><input type='checkbox' style='display:none'>Direct flights</label>
             <input aria-label='Card number' autocomplete='cc-number' value='4242424242424242'>
             <div>{flights}</div><div>{rows}</div>
             <script>document.querySelector('button').textContent='Select fixture 0 ready';</script>"
        ))
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        // The first button appears before the large response finishes parsing.
        // Wait for the end-of-document marker before testing the AX size limit.
        let snapshot = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                // Observing the entire page while its multi-megabyte response
                // is still parsing repeatedly forces layout on an unfinished
                // document. Wait on the fixture marker with a small DOM read.
                let ready = browser.cdp.evaluate(&browser.tab.lock().await.session,
                    "document.readyState === 'complete' && document.querySelector('button')?.textContent === 'Select fixture 0 ready'".into()).await;
                if !ready.is_ok_and(|ready| ready == true) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                match browser.browse(BrowseRequest::Snapshot).await {
                    Ok(snapshot)
                        if snapshot["elements"].as_array().is_some_and(|elements| {
                            elements
                                .iter()
                                .any(|e| e["label"] == "Select fixture 0 ready")
                        }) =>
                    {
                        break snapshot;
                    }
                    Ok(_) => {}
                    Err(error)
                        if error.to_string()
                            == "Shopping document changed; request a new snapshot" => {}
                    Err(error) => panic!("large catalog could not be read: {error:#}"),
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("large catalog never became readable");
        let elements = snapshot["elements"].as_array().unwrap();
        assert!(elements.len() <= 300);
        assert!(elements.iter().any(|e| e["label"] == "Direct flights"));
        assert!(!snapshot.to_string().contains("4242424242424242"));
        assert!(
            snapshot["text"]
                .as_str()
                .unwrap()
                .contains("listed controls")
        );
        let select = elements
            .iter()
            .find(|e| e["label"] == "Select fixture 0 ready")
            .unwrap();
        browser
            .browse(BrowseRequest::Click {
                element_ref: select["ref"].as_str().unwrap().into(),
            })
            .await
            .unwrap();
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(
            after["elements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["label"] == "Selected fixture 0")
        );
        fixture.abort();
    }

    #[tokio::test]
    async fn dense_seat_map_keeps_the_native_continue_control() {
        let (url, fixture) = crate::discovery::tests::fixture(format!(
            "<!doctype html><style>.seat{{cursor:pointer}}</style>{}<input type='button' value='Continue without seats' onclick=\"document.title='continued'\">",
            "<div class='seat' role='button' onclick=\"document.title='seat selected'\">Seat selection</div>".repeat(350)
        ))
        .await;
        let root = tempfile::tempdir().unwrap();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.path().join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser
            .browse(BrowseRequest::Open { url: url.clone() })
            .await
            .unwrap();
        let snapshot = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match browser.browse(BrowseRequest::Snapshot).await {
                    Ok(snapshot)
                        if snapshot["text"]
                            .as_str()
                            .is_some_and(|t| t.contains("Continue without seats")) =>
                    {
                        break snapshot;
                    }
                    Ok(_) => {}
                    Err(error)
                        if error.to_string()
                            == "Only ordinary shopping documents can be observed" =>
                    {
                        let _ = browser
                            .browse(BrowseRequest::Open { url: url.clone() })
                            .await;
                    }
                    Err(error)
                        if error.to_string()
                            == "Shopping document changed; request a new snapshot" => {}
                    Err(error) => panic!("dense seat map could not be read: {error:#}"),
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("dense seat map never became readable");
        let elements = snapshot["elements"].as_array().unwrap();
        assert!(elements.len() <= 300);
        let next = elements
            .iter()
            .find(|e| e["label"] == "Continue without seats")
            .expect("seat-map controls must not crowd out the native Continue button");
        browser
            .browse(BrowseRequest::Click {
                element_ref: next["ref"].as_str().unwrap().to_owned(),
            })
            .await
            .unwrap();
        assert!(
            browser.browse(BrowseRequest::Snapshot).await.unwrap()["text"]
                .as_str()
                .unwrap()
                .contains("continued")
        );
        fixture.abort();
    }

    #[tokio::test]
    async fn script_styled_controls_are_projected_with_their_card() {
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        // Shaped like JetSMART: listeners attached by script, a pointer cursor
        // from the stylesheet, a pointer panel around day cells, identical
        // fare buttons told apart only by their card, and a restyled radio.
        let external_style = format!(
            "http://localhost:{}/external.css",
            listener.local_addr().unwrap().port()
        );
        let fixture = tokio::spawn(async move {
            let page = r#"<!doctype html>
              <link rel="stylesheet" href="EXTERNAL_STYLE">
              <style>.pick{cursor:pointer}.faded{opacity:0}</style>
              <div id="previous-step" style="height:0;overflow:hidden"></div>
              <input aria-label="Passenger name" value="First passenger">
              <div id="earlier-step"></div>
              <div class="external"><span>Remote fare</span></div>
              <input aria-label="Passenger name" value="Second passenger">
              <div id="component"></div>
              <div id="slotted"><span slot="label">Continue as guest</span></div>
              <div id="slotted-pay"><span slot="label">Pay now</span></div>
              <label>Styled month<select aria-label="Styled month" style="opacity:0"><option value="">Month</option><option value="1">January</option><option value="2" disabled>February</option><optgroup disabled label="Unavailable"><option value="3">March</option></optgroup></select></label>
              <select aria-label="Hidden styled month" aria-hidden="true" style="opacity:0"><option>Month</option></select>
              <div style="opacity:0"><select aria-label="Inactive month"><option>Month</option></select></div>
              <span id="birth-month-label">Birth month</span>
              <div id="birth-month" role="combobox" tabindex="0" aria-labelledby="birth-month-label">Choose month</div>
              <ul><li class="pick" id="city">Cordoba COR</li><li class="pick faded">Hidden city</li></ul>
              <div class="pick"><div>Noviembre 2026</div><div class="pick" id="day">04</div></div>
              <div class="card">08:06 Cordoba 16:17 Bariloche<div class="pick fare">Tarifa desde $127.664,00</div></div>
              <div class="card">14:11 Cordoba 21:16 Bariloche<div class="pick fare">Tarifa desde $116.058,00</div></div>
              <label onclick="if(event.target===this) event.preventDefault()"><input type="radio" name="pass" style="display:none">Llevaré mi tarjeta de embarque<span class="pick">?</span></label>
              <div class="pick" id="pay">Pagar</div>
              <script>
                document.getElementById('birth-month').addEventListener('mousedown', e => e.currentTarget.innerHTML = '<div role="option">January</div>');
                for (const id of ['slotted', 'slotted-pay']) document.getElementById(id).attachShadow({mode:'open'}).innerHTML = '<button onclick="document.title=\'slotted clicked\'"><slot name="label"></slot></button>';
                document.getElementById('component').attachShadow({mode:'open'}).innerHTML = '<label>Component passenger<input oninput="document.title=this.value"></label><button onclick="document.title=\'component continued\'">Component continue</button><input aria-label="Component card" autocomplete="cc-number" value="4242424242424242">';
                document.getElementById('previous-step').innerHTML = '<button>Old seat</button>'.repeat(310);
                document.getElementById('earlier-step').innerHTML = '<button>Previous seat</button><br>'.repeat(310);
                document.querySelector('.external').scrollIntoView();
                for (const e of document.querySelectorAll('.pick,.external'))
                  e.addEventListener('click', () => document.title = 'clicked ' + e.innerText);
              </script>"#.replace("EXTERNAL_STYLE", &external_style);
            axum::serve(
                listener,
                Router::new()
                    .route(
                        "/",
                        get(move || {
                            let page = page.clone();
                            async move { Html(page) }
                        }),
                    )
                    .route(
                        "/external.css",
                        get(|| async {
                            ([("content-type", "text/css")], ".external {cursor:pointer}")
                        }),
                    ),
            )
            .await
            .unwrap();
        });
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let elements = snapshot["elements"].as_array().unwrap();
        let find = |label: &str| {
            elements
                .iter()
                .filter(|e| e["label"] == label)
                .collect::<Vec<_>>()
        };
        assert_eq!(find("Cordoba COR").len(), 1);
        assert!(find("January").is_empty());
        assert!(find("Hidden styled month").is_empty());
        assert!(find("Inactive month").is_empty());
        assert_eq!(
            find("Styled month")
                .iter()
                .filter(|e| e["role"] == "select")
                .count(),
            1
        );
        assert_eq!(
            find("Continue as guest").len(),
            1,
            "slotted button needs its visible label"
        );
        assert_eq!(
            find("Birth month").len(),
            1,
            "custom combobox must be exposed with its accessible name"
        );
        assert_eq!(
            find("Component passenger")
                .iter()
                .filter(|e| e["role"] == "input")
                .count(),
            1
        );
        assert!(find("Old seat").is_empty());
        assert_eq!(
            find("Passenger name")
                .iter()
                .map(|e| e["value"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["First passenger", "Second passenger"],
            "scrolling must not reorder repeated passenger fields"
        );
        assert_eq!(
            find("Remote fare").len(),
            1,
            "cross-origin CSS control must be projected once, without its inherited span"
        );
        assert_eq!(find("Remote fare")[0]["role"], "div");
        assert!(find("Hidden city").is_empty());
        assert_eq!(find("04")[0]["context"], "Noviembre 2026 04");
        // The panel around the day is layout, not a control.
        assert!(!elements.iter().any(|e| e["label"] == "Noviembre 2026 04"));
        let early = elements
            .iter()
            .find(|e| {
                e["context"]
                    .as_str()
                    .is_some_and(|c| c.starts_with("08:06"))
            })
            .unwrap();
        assert_eq!(early["label"], "Tarifa desde $127.664,00");
        assert_eq!(find("Llevaré mi tarjeta de embarque?").len(), 1);
        assert_eq!(find("Llevaré mi tarjeta de embarque?")[0]["checked"], false);
        browser
            .browse(BrowseRequest::Click {
                element_ref: early["ref"].as_str().unwrap().into(),
            })
            .await
            .unwrap();
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(
            after["text"]
                .as_str()
                .unwrap()
                .contains("clicked Tarifa desde $127.664,00")
        );
        let remote = after["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Remote fare")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        browser
            .browse(BrowseRequest::Click {
                element_ref: remote,
            })
            .await
            .unwrap();
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(
            after["text"]
                .as_str()
                .unwrap()
                .contains("clicked Remote fare")
        );
        let radio = after["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Llevaré mi tarjeta de embarque?")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        browser
            .browse(BrowseRequest::Click { element_ref: radio })
            .await
            .unwrap();
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_eq!(
            after["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == "Llevaré mi tarjeta de embarque?")
                .unwrap()["checked"],
            true
        );
        browser.set_signed_in(true);
        for label in ["Pagar", "Pay now"] {
            let pay = after["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label)
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(
                browser
                    .browse(BrowseRequest::Click { element_ref: pay })
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("payment requires approval")
            );
        }
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let card = snapshot["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Component card")
            .unwrap();
        assert!(card.get("value").is_none());
        assert!(
            browser
                .browse(BrowseRequest::Type {
                    element_ref: card["ref"].as_str().unwrap().into(),
                    text: "4242424242424242".into(),
                    submit: false,
                })
                .await
                .is_err()
        );
        for (label, typed, expected) in [
            (
                "Component passenger",
                Some("FixtureShadow"),
                "FixtureShadow",
            ),
            ("Component continue", None, "component continued"),
            ("Birth month", None, "January"),
            ("Continue as guest", None, "slotted clicked"),
        ] {
            let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            let element_ref = snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label && e["role"] != "label")
                .unwrap()["ref"]
                .as_str()
                .unwrap()
                .to_owned();
            let action = match typed {
                Some(text) => BrowseRequest::Type {
                    element_ref,
                    text: text.into(),
                    submit: false,
                },
                None => BrowseRequest::Click { element_ref },
            };
            browser.browse(action).await.unwrap();
            let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            assert!(
                snapshot["text"].as_str().unwrap().contains(expected)
                    || snapshot["elements"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["label"] == expected),
                "{label} did not expose {expected}: {snapshot}"
            );
        }
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let month = snapshot["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["role"] == "select" && e["label"] == "Styled month")
            .unwrap();
        browser
            .browse(BrowseRequest::Select {
                element_ref: month["ref"].as_str().unwrap().into(),
                value: "1".into(),
            })
            .await
            .unwrap();
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_eq!(
            snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["role"] == "select" && e["label"] == "Styled month")
                .unwrap()["value"],
            "1"
        );
        for value in ["missing", "2", "3"] {
            let current = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            let month = current["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["role"] == "select" && e["label"] == "Styled month")
                .unwrap();
            let error = browser
                .browse(BrowseRequest::Select {
                    element_ref: month["ref"].as_str().unwrap().into(),
                    value: value.into(),
                })
                .await
                .err()
                .unwrap();
            assert!(error.to_string().contains("available option"), "{error}");
            let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
            assert_eq!(
                after["elements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["role"] == "select" && e["label"] == "Styled month")
                    .unwrap()["value"],
                "1"
            );
        }
        fixture.abort();
    }

    #[tokio::test]
    async fn returning_control_discards_the_merchant_session() {
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into()],
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        // The page shows whatever a previous visit stored, then stores a passenger.
        let fixture = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", get(|| async { Html(r#"<!doctype html>
              <h1 id="seen"></h1>
              <script>
                seen.textContent = 'stored:' + (localStorage.passenger || '') + '|' + document.cookie;
                localStorage.passenger = 'SyntheticPassenger';
                document.cookie = 'booking=SyntheticBooking; max-age=3600';
              </script>"#) })))
                .await.unwrap();
        });
        let visit = || async {
            browser
                .browse(BrowseRequest::Open { url: url.clone() })
                .await
                .unwrap();
            browser.browse(BrowseRequest::Snapshot).await.unwrap()["text"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        visit().await;
        // Within one shopping session the merchant keeps its state.
        assert!(visit().await.contains("SyntheticPassenger"));
        browser.handoff().await.unwrap();
        browser.return_control().await.unwrap();
        let after = visit().await;
        assert!(after.contains("stored:|"), "{after}");
        assert!(!after.contains("Synthetic"));
        // Retry after a partial return already destroyed the private context.
        browser.handoff().await.unwrap();
        let context = browser.tab.lock().await.context.clone();
        browser
            .cdp
            .call(
                None,
                "Target.disposeBrowserContext",
                json!({"browserContextId":context}),
            )
            .await
            .unwrap();
        browser.return_control().await.unwrap();
        assert!(visit().await.contains("stored:|"));
        // The person may keep the session: pages close, cookies and storage stay.
        browser.handoff().await.unwrap();
        browser.return_control_signed_in().await.unwrap();
        let pages = browser
            .cdp
            .call(None, "Target.getTargets", json!({}))
            .await
            .unwrap();
        let open = pages["targetInfos"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["type"] == "page" && t["url"] != "about:blank")
            .count();
        assert_eq!(open, 0, "private pages must close");
        let kept = visit().await;
        assert!(
            kept.contains("SyntheticPassenger") && kept.contains("booking=SyntheticBooking"),
            "{kept}"
        );
        // Never after saved traveler values were filled into the merchant's pages.
        browser.handoff().await.unwrap();
        browser.remember_private_data_use();
        assert!(browser.return_control_signed_in().await.is_err());
        assert!(!browser.needs_restart());
        browser.return_control().await.unwrap();
        assert!(visit().await.contains("stored:|"));
        fixture.abort();
    }

    #[tokio::test]
    async fn renderer_and_browser_crashes_leave_no_memory_dumps() {
        fn assert_no_dump(path: &Path) {
            for entry in std::fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    assert_no_dump(&entry.path());
                } else {
                    assert_ne!(
                        entry.path().extension().and_then(|v| v.to_str()),
                        Some("dmp")
                    );
                    assert!(!entry.file_name().to_string_lossy().starts_with("core."));
                }
            }
        }
        for method in ["Page.crash", "Browser.crash"] {
            let root = tempfile::tempdir().unwrap().keep();
            let browser = Browser::launch(
                &crate::test_chromium(),
                &root.join("profile"),
                &["--no-sandbox".into()],
            )
            .await
            .unwrap();
            let tab = browser.handoff().await.unwrap();
            tab.cdp.evaluate(&tab.session,
                "document.body.innerHTML='<input autocomplete=cc-number>';document.querySelector('input').value='4242424242424242'".into(),
            ).await.unwrap();
            let session = if method == "Browser.crash" {
                None
            } else {
                Some(tab.session.as_str())
            };
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tab.cdp.call(session, method, json!({})),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            if method == "Browser.crash" {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while !tab.cdp.exited() && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(
                    tab.cdp.exited(),
                    "Browser crash command must terminate the browser"
                );
            } else {
                assert!(
                    tab.cdp.evaluate(&tab.session, "1".into()).await.is_err(),
                    "Renderer crash command must terminate the renderer"
                );
            }
            assert_no_dump(&root);
        }
    }

    #[tokio::test]
    async fn real_pipe_browser_revokes_drains_and_closes_popups() {
        let executable = crate::test_chromium();
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(&executable, &root.join("profile"), &["--no-sandbox".into()])
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let app = Router::new()
            .route(
                "/",
                get(|| async {
                    Html(
                        r#"<!doctype html><h1>Fixture shop</h1>
            <input aria-label="Ordinary fixture" value="shown-input-value">
            <input autocomplete="cc-number" value="do-not-project-card-value">
            <button onclick="window.open('/popup')">Open popup</button>"#,
                    )
                }),
            )
            .route("/popup", get(|| async { Html("<h1>Payment popup</h1>") }));
        let fixture = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let snapshot = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(snapshot["text"].as_str().unwrap().contains("Fixture shop"));
        assert!(snapshot.to_string().contains("shown-input-value"));
        assert!(!snapshot.to_string().contains("do-not-project-card-value"));
        let session = browser.tab.lock().await.session.clone();
        let agent = browser
            .cdp
            .evaluate(&session, "navigator.userAgent".into())
            .await
            .unwrap();
        let agent = agent.as_str().unwrap();
        assert!(agent.contains(" HeadlessChrome/"));
        let reference = snapshot["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Open popup")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        browser
            .browse(BrowseRequest::Click {
                element_ref: reference.clone(),
            })
            .await
            .unwrap();
        assert!(
            browser
                .browse(BrowseRequest::Click {
                    element_ref: reference
                })
                .await
                .is_err()
        );
        let session = browser.tab.lock().await.session.clone();
        let cdp = browser.cdp.clone();
        let busy = tokio::spawn(async move {
            cdp.evaluate(
                &session,
                "(()=>{const t=Date.now()+600;while(Date.now()<t){};return true})()".into(),
            )
            .await
            .unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let b = browser.clone();
        let snapshot = tokio::spawn(async move { b.browse(BrowseRequest::Snapshot).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let b = browser.clone();
        let handoff = tokio::spawn(async move { b.handoff().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(browser.browse(BrowseRequest::Snapshot).await.is_err());
        busy.await.unwrap();
        snapshot.await.unwrap().unwrap();
        let private = handoff.await.unwrap();
        assert!(!private.target.is_empty());
        assert_eq!(private.session, browser.tab.lock().await.session);
        assert!(
            private
                .cdp
                .call(None, "Target.getTargets", json!({}))
                .await
                .unwrap()["targetInfos"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|t| t["type"] == "page")
                .count()
                >= 2
        );
        browser.return_control().await.unwrap();
        let targets = browser
            .cdp
            .call(None, "Target.getTargets", json!({}))
            .await
            .unwrap();
        let pages = targets["targetInfos"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["type"] == "page")
            .collect::<Vec<_>>();
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0]["url"], "about:blank");
        assert!(browser.browse(BrowseRequest::Snapshot).await.is_ok());
        fixture.abort();
        // Retained profile is evidence; no recursive removal.
    }

    #[tokio::test]
    async fn snapshot_reports_waf_blocks() {
        let (shop_url, s1) =
            crate::discovery::tests::fixture("<html><body><h1>Store</h1></body></html>".into())
                .await;
        let (cf_url, s2) = crate::discovery::tests::fixture(
            "<html><head><title>Just a moment...</title></head><body><h1>Verify you are human</h1></body></html>".into(),
        )
        .await;
        let (waf_url, s3) = crate::discovery::tests::fixture(
            "<html><head><title>403 Forbidden</title></head><body><h1>Access Denied</h1></body></html>".into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();

        browser
            .browse(BrowseRequest::Open { url: shop_url })
            .await
            .unwrap();
        let shop = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert!(shop.get("blocked_reason").is_none());

        browser
            .browse(BrowseRequest::Open { url: cf_url })
            .await
            .unwrap();
        let cf = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_eq!(cf["blocked_reason"], "cloudflare_challenge");

        browser
            .browse(BrowseRequest::Open { url: waf_url })
            .await
            .unwrap();
        let waf = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_eq!(waf["blocked_reason"], "waf_blocked");

        let (iframe_inner, s4) = crate::discovery::tests::fixture(
            "<html><head><title>Human verification</title></head><body><p>Press &amp; Hold</p></body></html>".into(),
        )
        .await;
        let (iframe_outer, s5) = crate::discovery::tests::fixture(format!(
            "<html><head><title>Target</title></head><body><iframe src='{iframe_inner}'></iframe></body></html>"
        ))
        .await;
        let bot = browser
            .browse(BrowseRequest::Open { url: iframe_outer })
            .await
            .unwrap();
        assert_eq!(bot["blocked_reason"], "bot_challenge");

        s1.abort();
        s2.abort();
        s3.abort();
        s4.abort();
        s5.abort();
    }

    #[tokio::test]
    async fn type_submit_press_and_scroll_work_inline() {
        let (url, server) = crate::discovery::tests::fixture(
            r#"<html><body style="height:3000px">
            <form onsubmit="event.preventDefault(); document.getElementById('out').textContent = 'submitted:' + document.getElementById('q').value;">
              <input id="q" aria-label="Search" type="text">
            </form>
            <div id="out"></div>
            <script>
              document.addEventListener('keydown', e => {
                if (e.key === 'Escape') document.getElementById('out').textContent = 'escaped';
              });
            </script>
            </body></html>"#
                .into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();

        let opened = browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let search_ref = opened["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Search")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();

        let submitted = browser
            .browse(BrowseRequest::Type {
                element_ref: search_ref,
                text: "shoes".into(),
                submit: true,
            })
            .await
            .unwrap();
        assert!(
            submitted["text"]
                .as_str()
                .unwrap()
                .contains("submitted:shoes"),
            "expected submit result in snapshot: {submitted}"
        );

        let escaped = browser
            .browse(BrowseRequest::Press {
                key: "Escape".into(),
            })
            .await
            .unwrap();
        assert!(
            escaped["text"].as_str().unwrap().contains("escaped"),
            "expected Escape result in snapshot: {escaped}"
        );

        let scrolled = browser
            .browse(BrowseRequest::Scroll {
                direction: "down".into(),
            })
            .await
            .unwrap();
        assert!(scrolled.get("url").is_some());
        assert!(
            browser
                .browse(BrowseRequest::Scroll {
                    direction: "sideways".into(),
                })
                .await
                .is_err()
        );
        server.abort();
    }

    #[tokio::test]
    async fn coordinate_click_blocks_layout_shift_onto_pay_button() {
        let (url, server) = crate::discovery::tests::fixture(
            r#"<html><body>
            <button id='next' style='width:120px;height:40px'>Continue</button>
            <button id='pay' style='position:fixed;display:none;z-index:99'
              onclick='document.title="CHARGED"'>Pay now</button>
            <script>
              const next = document.getElementById('next');
              const pay = document.getElementById('pay');
              next.addEventListener('mousemove', () => {
                const r = next.getBoundingClientRect();
                pay.style.left = r.left + 'px';
                pay.style.top = r.top + 'px';
                pay.style.width = r.width + 'px';
                pay.style.height = r.height + 'px';
                pay.style.display = 'block';
              });
            </script>
            </body></html>"#
                .into(),
        )
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        let snap = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let next_ref = snap["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Continue")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        browser.set_signed_in(true);
        let err = browser
            .browse(BrowseRequest::Click {
                element_ref: next_ref,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("payment requires approval"), "{err}");
        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_ne!(after["title"], "CHARGED");
        server.abort();
    }

    #[tokio::test]
    async fn enter_key_pay_guard_blocks_top_document_and_iframe_forms() {
        let (frame_url, frame_server) = crate::discovery::tests::fixture(
            r#"<html><body>
            <form onsubmit='event.preventDefault();document.title="FRAME_CHARGED"'>
              <input id='frame-note' aria-label='Frame note'>
              <button type='submit'>Pay now</button>
            </form>
            </body></html>"#
                .into(),
        )
        .await;
        let (url, server) = crate::discovery::tests::fixture(format!(
            r#"<html><body>
            <form onsubmit='event.preventDefault();document.title="TOP_CHARGED"'>
              <input id='top-note' aria-label='Top note'>
              <button type='submit'>Pay now</button>
            </form>
            <iframe src="{frame_url}"></iframe>
            </body></html>"#
        ))
        .await;
        let root = tempfile::tempdir().unwrap().keep();
        let browser = Browser::launch(
            &crate::test_chromium(),
            &root.join("profile"),
            &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
        )
        .await
        .unwrap();
        browser.browse(BrowseRequest::Open { url }).await.unwrap();
        browser.set_signed_in(true);

        // Top document: Type { submit: true } and Press { key: "Enter" } must be blocked.
        let snap = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let top_ref = snap["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Top note")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let err = browser
            .browse(BrowseRequest::Type {
                element_ref: top_ref,
                text: "hello".into(),
                submit: true,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("payment requires approval"), "{err}");
        let err = browser
            .browse(BrowseRequest::Press {
                key: "Enter".into(),
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("payment requires approval"), "{err}");

        // Iframe: Type { submit: true } and Press { key: "Enter" } must also be blocked.
        let snap = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        let frame_ref = snap["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["label"] == "Frame note")
            .unwrap()["ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let err = browser
            .browse(BrowseRequest::Type {
                element_ref: frame_ref,
                text: "hi".into(),
                submit: true,
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("payment requires approval"), "{err}");
        let err = browser
            .browse(BrowseRequest::Press {
                key: "Enter".into(),
            })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("payment requires approval"), "{err}");

        let after = browser.browse(BrowseRequest::Snapshot).await.unwrap();
        assert_ne!(after["title"], "TOP_CHARGED");
        assert_ne!(after["title"], "FRAME_CHARGED");
        frame_server.abort();
        server.abort();
    }
}
