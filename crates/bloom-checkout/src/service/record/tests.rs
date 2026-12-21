use super::*;
use crate::browser::Browser;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const OP: &str = "7777777777777777777777777777777777777777777777777777777777777777";

struct Fixture {
    service: Arc<CheckoutService>,
    record: Arc<Mutex<Value>>,
    methods: Arc<Mutex<Vec<String>>>,
    scopes: Arc<Mutex<Vec<Vec<String>>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn fixture(record: Value, values: Value) -> (Fixture, Arc<AtomicU8>) {
    let root = tempfile::tempdir().unwrap().keep();
    let browser = Browser::launch(
        &crate::test_chromium(),
        &root.join("profile"),
        &["--no-sandbox".into(), "--ignore-certificate-errors".into()],
    )
    .await
    .unwrap();
    let broker_socket = root.join("broker.sock");
    let listener = tokio::net::UnixListener::bind(&broker_socket).unwrap();
    let approve = Arc::new(AtomicU8::new(0));
    let methods = Arc::new(Mutex::new(Vec::<String>::new()));
    let scopes = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let mut record = record;
    if record.get("revision").is_none() {
        record["revision"] = json!("rev-1");
    }
    let record_slot = Arc::new(Mutex::new(record));
    let broker = tokio::spawn({
        let approve = approve.clone();
        let methods = methods.clone();
        let scopes = scopes.clone();
        let record_slot = record_slot.clone();
        async move {
            let mut prepared = Value::Null;
            let mut scope_fields: Option<Vec<String>> = None;
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                BufReader::new(reader).read_line(&mut line).await.unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                let method = req["method"].as_str().unwrap().to_owned();
                methods.lock().push(method.clone());
                let reply = match method.as_str() {
                    "record_info" => {
                        json!({"kind": "record", "record": record_slot.lock().clone()})
                    }
                    "record" => {
                        prepared = req.clone();
                        let requested: Vec<String> = req["scope"]["fields"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|f| f.as_str().unwrap().to_owned())
                            .collect();
                        scopes.lock().push(requested.clone());
                        scope_fields = Some(requested);
                        json!({"kind": "prepared", "ceremony_url": "http://127.0.0.1/approve"})
                    }
                    "cancel" => {
                        approve.store(2, Ordering::SeqCst);
                        json!({"kind":"result","status":{"operation_id":req["operation_id"],"state":"cancelled"}})
                    }
                    "result" => match approve.load(Ordering::SeqCst) {
                        0 => {
                            json!({"kind":"result","status":{"operation_id":req["operation_id"],"state":"prepared"}})
                        }
                        1 => {
                            let released = match (&scope_fields, values.as_object()) {
                                (Some(allowed), Some(map)) => Value::Object(
                                    map.iter()
                                        .filter(|(k, _)| allowed.contains(k))
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect(),
                                ),
                                _ => values.clone(),
                            };
                            super::super::saved::tests::sealed(&prepared, &released)
                        }
                        _ => {
                            json!({"kind":"result","status":{"operation_id":req["operation_id"],"state":"cancelled"}})
                        }
                    },
                    other => panic!("unexpected intake {other}"),
                };
                writer
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        }
    });
    let service = CheckoutService::new(
        browser,
        &root.join("state.db"),
        broker_socket,
        unsafe { libc::geteuid() },
        47999,
    )
    .unwrap();
    (
        Fixture {
            service,
            record: record_slot,
            methods,
            scopes,
            tasks: vec![broker],
        },
        approve,
    )
}

fn person() -> Value {
    json!({
        "record_id": "me",
        "kind": "person",
        "label": "Personal",
        "fields": ["given_name", "family_name", "email", "phone", "address_line1", "postal_code", "document_number"]
    })
}

async fn unlock(service: &Arc<CheckoutService>, op: &str) -> Result<Value> {
    service
        .request(Request::Checkout {
            operation_id: op.into(),
            card_id: None,
            record_id: Some("me".into()),
            words: Default::default(),
            agent_description: "Unlock shipping profile".into(),
            take_over: false,
        })
        .await
}

async fn settled(service: &Arc<CheckoutService>, op: &str) -> Status {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let value = service
                .request(Request::Status {
                    operation_id: op.into(),
                })
                .await
                .unwrap();
            let status: Status = serde_json::from_value(value).unwrap();
            if !matches!(status.state.as_str(), "awaiting_approval" | "requested") {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn profile_unlocks_once_per_session_strips_document_number_and_stays_in_ram() {
    let values = json!({
        "given_name": "Aino",
        "family_name": "Virtanen",
        "email": "aino@example.com",
        "phone": "+358 40 123 4567",
        "address_line1": "Mannerheimintie 1",
        "postal_code": "00100",
        "document_number": "SECRET-PASSPORT-99"
    });
    let (f, approve) = fixture(person(), values).await;
    let first = unlock(&f.service, OP).await.unwrap();
    assert_eq!(first["state"], "awaiting_approval");
    // Document number is never even requested in scope.
    assert!(!f.scopes.lock()[0].iter().any(|s| s == "document_number"));

    approve.store(1, Ordering::SeqCst);
    let status = settled(&f.service, OP).await;
    assert_eq!(status.state, "details_unlocked");
    let unlocked = status.values.expect("unlocked values returned");
    assert_eq!(unlocked.get("given_name").map(String::as_str), Some("Aino"));
    assert_eq!(
        unlocked.get("postal_code").map(String::as_str),
        Some("00100")
    );
    assert!(!unlocked.contains_key("document_number"));

    // SQLite store never persists plaintext contact values on disk.
    let stored = f.service.store.get(OP).unwrap();
    assert!(stored.values.is_none());

    // A second request reuses the in-RAM session unlock with zero passkey prompt.
    let asked_before = f.methods.lock().iter().filter(|m| *m == "record").count();
    let second_op = "b".repeat(64);
    let second = unlock(&f.service, &second_op).await.unwrap();
    assert_eq!(second["state"], "details_unlocked");
    assert_eq!(second["values"]["given_name"], "Aino");
    assert_eq!(
        f.methods.lock().iter().filter(|m| *m == "record").count(),
        asked_before
    );
}

#[tokio::test]
async fn a_replaced_record_requires_a_new_approval() {
    let (f, approve) = fixture(person(), json!({"given_name": "Ada"})).await;
    unlock(&f.service, OP).await.unwrap();
    approve.store(1, Ordering::SeqCst);
    assert_eq!(settled(&f.service, OP).await.state, "details_unlocked");

    f.record.lock()["revision"] = json!("rev-2");
    let next_op = "9".repeat(64);
    let third = unlock(&f.service, &next_op).await.unwrap();
    assert_eq!(third["state"], "awaiting_approval");
    f.service
        .request(Request::Cancel {
            operation_id: next_op,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn saved_login_is_refused_in_favor_of_take_over() {
    let login = json!({
        "record_id": "me",
        "kind": "login",
        "label": "Shop",
        "origin": "https://shop.example",
        "fields": ["username", "password"]
    });
    let (f, _) = fixture(login, json!({})).await;
    let err = unlock(&f.service, OP).await.unwrap_err().to_string();
    assert!(err.contains("take-over"), "{err}");
}
