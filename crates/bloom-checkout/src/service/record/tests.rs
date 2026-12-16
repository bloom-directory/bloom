use super::*;
use crate::browser::Browser;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const OP: &str = "7777777777777777777777777777777777777777777777777777777777777777";

/// Labels in a language Bloom has no words for.
const FORM: &str = r#"<form>
<label>Etunimi <input id=a></label><label>Sukunimi <input id=b></label>
<label>Katuosoite <input id=c></label><label>Postinumero <input id=d></label>
<label>Maa <select id=e><option value="">-</option><option>Suomi</option></select></label>
<label>Salasana <input id=p type=password></label>
<label>Kortti <input id=k autocomplete=cc-number></label>
</form><iframe src="/?frame"></iframe>"#;

const SIGN_IN: &str = r#"<form id=f><label>Tunnus <input id=u></label>
<label>Salasana <input id=p type=password></label><button>Kirjaudu</button></form>
<script>f.onsubmit=e=>{e.preventDefault();if(u.value==='alice'&&p.value==='hunter2')
{document.cookie='session=ok';document.body.innerHTML='<h1>Tervetuloa</h1>';}};</script>"#;

const TWO_STEP: &str = r#"<form id=f><label>Tunnus <input id=u></label><button>Jatka</button></form>
<script>f.onsubmit=e=>{e.preventDefault();if(!window.p){f.insertAdjacentHTML('beforeend',
'<input id=p type=password>');return;}if(u.value==='alice'&&p.value==='hunter2')
{document.cookie='session=ok';document.body.innerHTML='<h1>Tervetuloa</h1>';}};</script>"#;

struct Fixture {
    service: Arc<CheckoutService>,
    origin: String,
    /// Record returned by mock `record_info`; tests may mutate `revision`.
    record: Arc<parking_lot::Mutex<Value>>,
    /// Methods the fake Broker received, in order.
    methods: Arc<parking_lot::Mutex<Vec<String>>>,
    /// `scope.fields` arrays the fake Broker received on `record` requests.
    scopes: Arc<parking_lot::Mutex<Vec<Vec<String>>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
    }
}

/// Opens `html` for shopping, with a Broker that holds the record `record`
/// makes for the page's origin and approves once `approve` is set,
/// releasing `values`.
async fn fixture(
    html: &str,
    record: impl Fn(&str) -> Value,
    values: Value,
) -> (Fixture, Arc<AtomicU8>) {
    let (url, server) = crate::discovery::tests::fixture(html.into()).await;
    let origin = url.trim_end_matches('/').to_owned();
    let mut record_val = record(&origin);
    if record_val.get("revision").is_none() {
        record_val["revision"] = json!("rev-1");
    }
    let record = Arc::new(parking_lot::Mutex::new(record_val));
    let root = tempfile::tempdir().unwrap().keep();
    let browser = Browser::launch(
        &crate::test_chromium(),
        &root.join("profile"),
        &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
    )
    .await
    .unwrap();
    browser
        .browse(BrowseRequest::Open { url: url.clone() })
        .await
        .unwrap();
    let socket = root.join("broker.sock");
    let service = CheckoutService::new(
        browser,
        &root.join("state.db"),
        socket.clone(),
        unsafe { libc::geteuid() },
        47998,
    )
    .unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let approve = Arc::new(AtomicU8::new(0));
    let methods = Arc::new(parking_lot::Mutex::new(vec![]));
    let scopes = Arc::new(parking_lot::Mutex::new(vec![]));
    let (signal, seen, seen_scopes, rec) = (
        approve.clone(),
        methods.clone(),
        scopes.clone(),
        record.clone(),
    );
    let broker = tokio::spawn(async move {
        let mut prepared = Value::Null;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let method = request["method"].as_str().unwrap().to_owned();
            seen.lock().push(method.clone());
            let status = |state: &str| json!({"kind":"result","status":{"operation_id":request["operation_id"],"state":state,"receipt":null,"output_aad":null},"receipt":null,"output_aad":null});
            let response = match method.as_str() {
                "record_info" => json!({"kind":"record","record":rec.lock().clone()}),
                "record" => {
                    let fields = request["scope"]["fields"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned())
                        .collect::<Vec<_>>();
                    seen_scopes.lock().push(fields);
                    prepared = request.clone();
                    json!({"kind":"prepared","ceremony_url":"http://localhost:28735/review"})
                }
                "result" if signal.load(Ordering::SeqCst) == 1 => {
                    let allowed: std::collections::HashSet<&str> = prepared["scope"]["fields"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(Value::as_str)
                        .collect();
                    let scoped: serde_json::Map<String, Value> = values
                        .as_object()
                        .unwrap()
                        .iter()
                        .filter(|(k, _)| allowed.contains(k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    super::super::saved::tests::sealed(&prepared, &Value::Object(scoped))
                }
                "result" if signal.load(Ordering::SeqCst) == 2 => status("cancelled"),
                "result" => status("prepared"),
                "cancel" => {
                    signal.store(2, Ordering::SeqCst);
                    status("cancelled")
                }
                _ => json!({"kind":"error"}),
            };
            let mut encoded = serde_json::to_vec(&response).unwrap();
            encoded.push(b'\n');
            writer.write_all(&encoded).await.unwrap();
        }
    });
    let fixture = Fixture {
        service,
        origin,
        record,
        methods,
        scopes,
        tasks: vec![server, broker],
    };
    (fixture, approve)
}

fn person(_: &str) -> Value {
    json!({"record_id":"me","kind":"person","label":"Me",
        "fields":["given_name","family_name","address_line1","postal_code","country","document_number","document_kind"]})
}

/// The ref of the element labelled `label` in a fresh snapshot.
async fn element(service: &CheckoutService, label: &str) -> String {
    let snapshot = service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    snapshot["elements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"].as_str().unwrap_or("").starts_with(label))
        .unwrap_or_else(|| panic!("{label} not in {snapshot}"))["ref"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn refs(service: &CheckoutService, labels: &[(&str, &str)]) -> BTreeMap<String, String> {
    let snapshot = service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    labels
        .iter()
        .map(|(field, label)| {
            let element = snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"].as_str().unwrap_or("").starts_with(label))
                .unwrap_or_else(|| panic!("{label} not in {snapshot}"));
            ((*field).into(), element["ref"].as_str().unwrap().to_owned())
        })
        .collect()
}

async fn request(
    service: &Arc<CheckoutService>,
    fields: BTreeMap<String, String>,
    username_ref: Option<String>,
) -> Result<Value> {
    service
        .request(Request::Checkout {
            operation_id: OP.into(),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref,
            words: Default::default(),
            agent_description: "Shipping form".into(),
            take_over: false,
            resolves: None,
        })
        .await
}

async fn settled(service: &CheckoutService) -> Status {
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let status = service.store.get(OP).unwrap();
            if !matches!(
                status.state.as_str(),
                "awaiting_approval" | "release_started"
            ) && service
                .browser
                .browse(BrowseRequest::Snapshot)
                .await
                .is_ok()
            {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn the_agent_maps_details_in_any_language_and_keeps_the_page() {
    let values = json!({"given_name":"Aino","family_name":"Virtanen",
        "address_line1":"Mannerheimintie 1","postal_code":"00100","country":"AR"});
    let (f, approve) = fixture(FORM, person, values).await;
    let fields = refs(
        &f.service,
        &[
            ("given_name", "Etunimi"),
            ("family_name", "Sukunimi"),
            ("address_line1", "Katuosoite"),
            ("postal_code", "Postinumero"),
            ("country", "Maa"),
        ],
    )
    .await;
    let status = request(&f.service, fields, None).await.unwrap();
    assert_eq!(status["state"], "awaiting_approval");
    // Shopping is paused until the person answers.
    assert!(
        f.service
            .browser
            .browse(BrowseRequest::Snapshot)
            .await
            .is_err()
    );
    let scope = f.methods.lock().clone();
    assert_eq!(scope, ["record_info", "record"]);
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    let mut filled = status.filled_fields.clone();
    filled.sort();
    assert_eq!(
        filled,
        ["address_line1", "family_name", "given_name", "postal_code"]
    );
    // The page lists Finland, not Argentina: the agent picks it.
    assert_eq!(status.unfilled_fields, ["country"]);
    // The same page is back with the values on it.
    let snapshot = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    let text = snapshot.to_string();
    assert!(text.contains("Mannerheimintie 1") && text.contains("00100"));
}

#[tokio::test]
async fn a_document_number_is_typed_but_hidden_from_the_agent() {
    let values = json!({"document_number":"SYN-12345678"});
    let (f, approve) = fixture(FORM, person, values).await;
    let fields = refs(&f.service, &[("document_number", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    assert_eq!(status.filled_fields, ["document_number"]);
    let snapshot = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    let text = snapshot.to_string();
    assert!(
        text.contains("[hidden]") && !text.contains("12345678"),
        "{text}"
    );
}

/// One approval covers the shop visit: a later form on the same site takes
/// the same record at once, with no second approval.
#[tokio::test]
async fn a_later_form_at_the_same_shop_needs_no_second_approval() {
    let values = json!({
        "given_name": "Aino",
        "family_name": "Virtanen",
        "postal_code": "00100",
        "document_kind": "passport"
    });
    let (f, approve) = fixture(FORM, person, values).await;
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    // One approval requests every agent-visible field plus document_number,
    // excluding other document fields such as document_kind.
    assert_eq!(
        f.scopes.lock().clone(),
        vec![vec![
            "given_name",
            "family_name",
            "address_line1",
            "postal_code",
            "country",
            "document_number",
        ]]
    );
    approve.store(1, Ordering::SeqCst);
    assert_eq!(settled(&f.service).await.filled_fields, ["given_name"]);
    // The fake Broker honored scope.fields, so document_kind was not released.
    assert!(
        !f.service
            .kept
            .lock()
            .iter()
            .any(|k| k.values.contains_key("document_kind"))
    );
    let asked = f.methods.lock().iter().filter(|m| *m == "record").count();
    let fields = refs(
        &f.service,
        &[("family_name", "Sukunimi"), ("postal_code", "Postinumero")],
    )
    .await;
    let status = f
        .service
        .request(Request::Checkout {
            operation_id: "b".repeat(64),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref: None,
            words: Default::default(),
            agent_description: "Next form".into(),
            take_over: false,
            resolves: None,
        })
        .await
        .unwrap();
    assert_eq!(status["state"], "details_filled", "{status}");
    assert_eq!(
        status["filled_fields"],
        json!(["family_name", "postal_code"])
    );
    assert_eq!(
        f.methods.lock().iter().filter(|m| *m == "record").count(),
        asked,
        "no second approval was requested"
    );
    // The page is back with the values on it.
    let text = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap()
        .to_string();
    assert!(
        text.contains("Virtanen") && text.contains("00100"),
        "{text}"
    );
    // A field the person did not release still asks.
    let fields = refs(&f.service, &[("address_line1", "Katuosoite")]).await;
    let status = f
        .service
        .request(Request::Checkout {
            operation_id: "c".repeat(64),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref: None,
            words: Default::default(),
            agent_description: "Address".into(),
            take_over: false,
            resolves: None,
        })
        .await
        .unwrap();
    assert_eq!(status["state"], "awaiting_approval", "{status}");
}

/// What the person released for one site is not typed on another.
#[tokio::test]
async fn kept_values_stay_on_the_site_they_were_approved_for() {
    let values = json!({"given_name":"Aino"});
    let (f, approve) = fixture(FORM, person, values).await;
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    assert_eq!(settled(&f.service).await.filled_fields, ["given_name"]);
    // The same server under its other name is another origin.
    let other = if f.origin.contains("localhost") {
        f.origin.replace("localhost", "127.0.0.1")
    } else {
        f.origin.replace("127.0.0.1", "localhost")
    };
    assert_ne!(other, f.origin);
    f.service
        .browser
        .browse(BrowseRequest::Open { url: other })
        .await
        .unwrap();
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    let status = f
        .service
        .request(Request::Checkout {
            operation_id: "b".repeat(64),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref: None,
            words: Default::default(),
            agent_description: "Other site".into(),
            take_over: false,
            resolves: None,
        })
        .await
        .unwrap();
    assert_eq!(status["state"], "awaiting_approval", "{status}");
}

/// A payment provider's frame takes saved values too (Tiendanube asks for
/// the account holder's tax ID inside its processor's frame).
#[tokio::test]
async fn a_field_in_a_payment_providers_frame_is_filled() {
    let values = json!({"given_name":"Aino"});
    let (f, approve) = fixture(FORM, person, values).await;
    // The frames load after the page: wait until their forms stop arriving.
    let (mut inner, mut seen) = (None, 0);
    for _ in 0..50 {
        if let Ok(snapshot) = f.service.browser.browse(BrowseRequest::Snapshot).await {
            let found: Vec<_> = snapshot["elements"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["label"] == "Etunimi")
                .collect();
            if found.len() >= 2 && found.len() == seen {
                inner = found[seen - 1]["ref"].as_str().map(str::to_owned);
                break;
            }
            seen = found.len();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let inner = inner.expect("the frame's form never showed");
    request(&f.service, [("given_name".to_owned(), inner)].into(), None)
        .await
        .unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    assert_eq!(status.filled_fields, ["given_name"]);
    let snapshot = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    let values: Vec<&str> = snapshot["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["label"] == "Etunimi")
        .map(|e| e["value"].as_str().unwrap_or(""))
        .collect();
    // The page's own field is untouched; the frame's holds the value.
    assert_eq!(values.last(), Some(&"Aino"));
    assert_eq!(
        values.iter().filter(|v| **v == "Aino").count(),
        1,
        "{values:?}"
    );
}

#[tokio::test]
async fn a_value_the_field_empties_is_reported_unfilled() {
    const DIGITS: &str = r#"<form><label>Etunimi <input id=a oninput="this.value=this.value.replace(/\D/g,'')"></label></form>"#;
    let values = json!({"given_name":"Aino"});
    let (f, approve) = fixture(DIGITS, person, values).await;
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    assert!(
        status.filled_fields.is_empty(),
        "{:?}",
        status.filled_fields
    );
    assert_eq!(status.unfilled_fields, ["given_name"]);
}

/// A field that keeps only the digits would show the agent part of a hidden
/// number: Bloom empties it.
#[tokio::test]
async fn a_hidden_value_the_field_cuts_is_emptied() {
    const DIGITS: &str = r#"<form><label>Etunimi <input id=a oninput="this.value=this.value.replace(/\D/g,'')"></label></form>"#;
    let values = json!({"document_number":"SYN12345678"});
    let (f, approve) = fixture(DIGITS, person, values).await;
    let fields = refs(&f.service, &[("document_number", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.unfilled_fields, ["document_number"]);
    let text = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap()
        .to_string();
    assert!(!text.contains("12345678"), "{text}");
}

/// A document number too short to hide is not typed. The other fields fill.
#[tokio::test]
async fn a_short_document_number_stays_out_and_the_rest_fills() {
    const TWO: &str =
        "<form><label>Etunimi <input id=a></label><label>Sukunimi <input id=b></label></form>";
    let values = json!({"given_name":"Aino","document_number":"A123"});
    let (f, approve) = fixture(TWO, person, values).await;
    let fields = refs(
        &f.service,
        &[("given_name", "Etunimi"), ("document_number", "Sukunimi")],
    )
    .await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    assert_eq!(status.filled_fields, ["given_name"]);
    assert_eq!(status.unfilled_fields, ["document_number"]);
    let text = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap()
        .to_string();
    assert!(text.contains("Aino") && !text.contains("A123"), "{text}");
}

#[tokio::test]
async fn an_item_is_typed_but_hidden_from_the_agent() {
    let item =
        |_: &str| json!({"record_id":"me","kind":"item","label":"Tax ID","fields":["value"]});
    let (f, approve) = fixture(FORM, item, json!({"value":"20-30405060-7"})).await;
    let fields = refs(&f.service, &[("value", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service).await;
    assert_eq!(status.state, "details_filled");
    assert_eq!(status.filled_fields, ["value"]);
    let text = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap()
        .to_string();
    assert!(
        text.contains("[hidden]") && !text.contains("30405060"),
        "{text}"
    );
}

#[tokio::test]
async fn unsafe_or_stale_mappings_are_refused_and_shopping_continues() {
    let (f, _) = fixture(FORM, person, json!({})).await;
    let first = element(&f.service, "Etunimi").await;
    let mut cases: Vec<(BTreeMap<String, String>, &str)> = vec![];
    // An older snapshot's ref.
    let stale = first.clone();
    let fresh = refs(
        &f.service,
        &[("given_name", "Etunimi"), ("postal_code", "Salasana")],
    )
    .await;
    cases.push(([("given_name".into(), stale)].into(), "latest snapshot"));
    cases.push((
        [("postal_code".into(), fresh["postal_code"].clone())].into(),
        "password or card",
    ));
    for (fields, reason) in cases {
        let error = request(&f.service, fields, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{error}");
        assert!(f.service.store.get(OP).is_err());
    }
    let card = refs(&f.service, &[("postal_code", "Kortti")]).await;
    let error = request(&f.service, card, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("password or card"), "{error}");
    // The same form again, inside a frame: its fields come last. One
    // request fills one document: the page or one frame.
    let snapshot = f
        .service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
    let elements = snapshot["elements"].as_array().unwrap();
    let named = |element: Option<&Value>| element.unwrap()["ref"].as_str().unwrap().to_owned();
    let inner = named(elements.iter().rfind(|e| e["label"] == "Etunimi"));
    let outer = named(elements.iter().find(|e| e["label"] == "Sukunimi"));
    let mixed = [
        ("given_name".to_owned(), inner),
        ("family_name".to_owned(), outer),
    ]
    .into();
    let error = request(&f.service, mixed, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("different frame"), "{error}");
    let twice = refs(
        &f.service,
        &[("given_name", "Etunimi"), ("family_name", "Etunimi")],
    )
    .await;
    let error = request(&f.service, twice, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("mapped twice"), "{error}");
    let passport = refs(&f.service, &[("document_kind", "Etunimi")]).await;
    let error = request(&f.service, passport, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("take-over"), "{error}");
    // Nothing was asked of the person, and the agent can still shop.
    assert!(!f.methods.lock().contains(&"record".to_owned()));
    f.service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
}

fn login(origin: &str) -> Value {
    json!({"record_id":"me","kind":"login","label":"Shop","origin":origin,
        "fields":["username","password"]})
}

async fn login_request(f: &Fixture, username_ref: Option<String>) -> Value {
    request(&f.service, BTreeMap::new(), username_ref)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_saved_login_signs_in_and_hands_back_only_cookies() {
    for html in [SIGN_IN, TWO_STEP] {
        let values = json!({"username":"alice","password":"hunter2"});
        let (f, approve) = fixture(html, login, values).await;
        let user = element(&f.service, "Tunnus").await;
        let status = login_request(&f, Some(user)).await;
        assert_eq!(status["state"], "awaiting_approval", "{status}");
        approve.store(1, Ordering::SeqCst);
        let status = settled(&f.service).await;
        assert_eq!(status.state, "signed_in");
        // The page that held the password is gone; the cookie stays.
        let snapshot = f
            .service
            .browser
            .browse(BrowseRequest::Snapshot)
            .await
            .unwrap();
        assert!(!snapshot.to_string().contains("Tunnus"));
        f.service
            .browser
            .browse(BrowseRequest::Open {
                url: format!("{}/", f.origin),
            })
            .await
            .unwrap();
        let tab = f.service.browser.handoff().await.unwrap();
        let cookie = tab
            .cdp
            .evaluate(&tab.session, "document.cookie".into())
            .await
            .unwrap();
        assert_eq!(cookie, "session=ok");
    }
}

#[tokio::test]
async fn a_login_for_another_site_is_refused_before_any_approval() {
    let other = |_: &str| login("https://shop.example");
    let (f, _) = fixture(SIGN_IN, other, json!({})).await;
    let status = login_request(&f, None).await;
    assert_eq!(status["state"], "failed_before_release");
    assert_eq!(status["reason"], "login_origin_mismatch");
    assert_eq!(f.methods.lock().clone(), ["record_info"]);
    f.service
        .browser
        .browse(BrowseRequest::Snapshot)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_password_box_that_stops_being_one_gets_no_password() {
    // The page turns the box into plain text as Bloom types the username.
    let html =
        format!("{SIGN_IN}<script>u.addEventListener('input',()=>{{p.type='text'}})</script>");
    let values = json!({"username":"alice","password":"hunter2"});
    let (f, approve) = fixture(&html, login, values).await;
    let user = element(&f.service, "Tunnus").await;
    login_request(&f, Some(user)).await;
    approve.store(1, Ordering::SeqCst);
    // The password is never typed; the agent asks for a take-over.
    let status = settled(&f.service).await;
    assert_eq!(status.state, "needs_input");
    assert_eq!(status.filled_fields, ["username"]);
}

#[tokio::test]
async fn a_page_without_one_password_box_is_not_a_sign_in() {
    let (f, _) = fixture(
        FORM.replace("<label>Salasana <input id=p type=password></label>", "")
            .as_str(),
        login,
        json!({}),
    )
    .await;
    let status = login_request(&f, None).await;
    assert_eq!(status["reason"], "login_fields_unsupported");
}

#[tokio::test]
async fn the_agent_can_withdraw_an_unanswered_request() {
    let (f, _) = fixture(FORM, person, json!({})).await;
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    request(&f.service, fields, None).await.unwrap();
    let status = f
        .service
        .request(Request::Cancel {
            operation_id: OP.into(),
        })
        .await
        .unwrap();
    assert_eq!(status["state"], "cancelled");
    assert_eq!(settled(&f.service).await.state, "cancelled");
}

#[tokio::test]
async fn a_replaced_record_requires_a_new_approval() {
    let values = json!({"given_name":"Ada"});
    let (f, approve) = fixture(FORM, person, values).await;
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    let first = request(&f.service, fields, None).await.unwrap();
    assert_eq!(first["state"], "awaiting_approval");
    approve.store(1, Ordering::SeqCst);
    assert_eq!(settled(&f.service).await.state, "details_filled");

    // Same revision reuses kept values without asking again.
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    let second = f
        .service
        .request(Request::Checkout {
            operation_id: "8".repeat(64),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref: None,
            words: Default::default(),
            agent_description: "Same revision".into(),
            take_over: false,
            resolves: None,
        })
        .await
        .unwrap();
    assert_eq!(second["state"], "details_filled");

    // After the record is replaced, its revision changes and Bloom asks again.
    f.record.lock()["revision"] = json!("rev-2");
    let fields = refs(&f.service, &[("given_name", "Etunimi")]).await;
    let third = f
        .service
        .request(Request::Checkout {
            operation_id: "9".repeat(64),
            card_id: None,
            record_id: Some("me".into()),
            fields,
            username_ref: None,
            words: Default::default(),
            agent_description: "Updated revision".into(),
            take_over: false,
            resolves: None,
        })
        .await
        .unwrap();
    assert_eq!(third["state"], "awaiting_approval");
    f.service
        .request(Request::Cancel {
            operation_id: "9".repeat(64),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_saved_login_is_refused_when_hidden_values_are_present() {
    let values = json!({"username":"alice","password":"hunter2"});
    let (f, _) = fixture(SIGN_IN, login, values).await;
    f.service.browser.remember_hidden_values();
    let user = element(&f.service, "Tunnus").await;
    let error = request(&f.service, BTreeMap::new(), Some(user))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("take-over"), "{error}");
    assert_eq!(f.methods.lock().clone(), ["record_info"]);
}

#[tokio::test]
async fn record_refusals_cross_the_socket_with_their_specific_error_text() {
    let (f, _) = fixture(FORM, person, json!({})).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o710),
    )
    .unwrap();
    let api_socket = dir.path().join("checkout.sock");
    let uid = unsafe { libc::geteuid() };
    let server = tokio::spawn({
        let service = f.service.clone();
        let path = api_socket.clone();
        async move {
            let _ = crate::service::serve_api(service, &path, uid).await;
        }
    });
    for _ in 0..50 {
        if api_socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let send = |req: Value| {
        let path = api_socket.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut bytes = serde_json::to_vec(&req).unwrap();
            bytes.push(b'\n');
            writer.write_all(&bytes).await.unwrap();
            let mut line = String::new();
            BufReader::new(reader).read_line(&mut line).await.unwrap();
            serde_json::from_str::<Refusal>(&line).unwrap()
        }
    };

    let bad_id = send(json!({
        "method": "checkout",
        "operation_id": OP,
        "record_id": "BAD ID",
        "fields": {},
        "agent_description": "Bad record ID"
    }))
    .await;
    assert_eq!(bad_id.to_string(), "Invalid record ID");

    let wrong_arg = send(json!({
        "method": "checkout",
        "operation_id": OP,
        "record_id": "me",
        "fields": {},
        "username_ref": "1:0",
        "agent_description": "Login arg on person"
    }))
    .await;
    assert_eq!(
        wrong_arg.to_string(),
        "\"username_ref\" is for a saved login"
    );

    let missing_record_id = send(json!({
        "method": "checkout",
        "operation_id": OP,
        "fields": {"given_name": "1:0"},
        "agent_description": "Fields without record_id"
    }))
    .await;
    assert_eq!(
        missing_record_id.to_string(),
        "\"fields\" and \"username_ref\" need a record_id"
    );

    server.abort();
}
