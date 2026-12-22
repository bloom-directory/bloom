//! Public card metadata and the keyless shopping surface. No plaintext card inputs.
use crate::{
    handler::{Entry, Handler, HandlerError},
    path::VfsPath,
};
use async_trait::async_trait;
use bloom_broker_api::{
    CardAddRequest, CardDeleteRequest, MachineBrokerRequest as BrokerRequest,
    MachineBrokerResponse as BrokerResponse, OperationId, OperationRequest, RecordDeleteRequest,
    RecordSaveRequest,
};
use bloom_checkout_api::{BrowseRequest, Request};
use bloom_machine_client::{MachineBrokerClient, checkout::CheckoutClient};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

pub struct CardsHandler {
    broker: Option<MachineBrokerClient>,
    root: PathBuf,
    records: bool,
}
impl CardsHandler {
    pub fn new(broker: Option<MachineBrokerClient>, root: PathBuf) -> Self {
        Self {
            broker,
            root,
            records: false,
        }
    }
    pub fn records(broker: Option<MachineBrokerClient>, root: PathBuf) -> Self {
        Self {
            broker,
            root,
            records: true,
        }
    }
    async fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, HandlerError> {
        self.broker
            .as_ref()
            .ok_or_else(|| HandlerError::backend("Card custody unavailable"))?
            .request(request)
            .await
            .map_err(|error| {
                HandlerError::backend(
                    if error.code == bloom_broker_api::ProtocolErrorCode::CeremonyRateLimited {
                        "Too many approval requests: Bloom allows 4 in 5 minutes. Wait, then request once"
                    } else {
                        "Card custody request rejected; inspect status before retrying"
                    },
                )
            })
    }
}

fn safe_json(value: impl serde::Serialize) -> Result<Vec<u8>, HandlerError> {
    serde_json::to_vec_pretty(&value)
        .map_err(|_| HandlerError::backend("Public checkout projection unavailable"))
}
fn input<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, HandlerError> {
    if bytes.len() > 16384 {
        return Err(HandlerError::invalid("Checkout input exceeds limit"));
    }
    serde_json::from_slice(bytes).map_err(|_| {
        // A random hex ID starts with a digit more often than not; say so.
        let bad_id = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|value| {
                ["card_id", "record_id"].into_iter().find(|name| {
                    value[name]
                        .as_str()
                        .is_some_and(|id| bloom_broker_api::Token::new(id).is_err())
                })
            });
        match bad_id {
            Some(name) => HandlerError::invalid(format!(
                "{name} must start with a lowercase letter, then use a-z, 0-9, '.', '_' or '-', 64 characters at most"
            )),
            None => HandlerError::invalid(
                "Invalid public checkout request; never include card details",
            ),
        }
    })
}
fn operation(id: &str) -> Result<OperationId, HandlerError> {
    if let Ok(op) = OperationId::new(id) {
        return Ok(op);
    }
    if bloom_broker_api::Token::new(id).is_ok() {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"bloom.vfs.op:");
        h.update(id.as_bytes());
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        return OperationId::new(hex)
            .map_err(|_| HandlerError::backend("Failed to derive operation ID"));
    }
    Err(HandlerError::invalid(
        "Operation ID must be a short name (a-z, 0-9, '.', '_' or '-') or 64-hex ID",
    ))
}
fn normalize_operation_field(bytes: &[u8]) -> Result<Vec<u8>, HandlerError> {
    let Ok(mut value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(bytes.to_vec());
    };
    if let Some(raw) = value.get("operation_id").and_then(Value::as_str)
        && OperationId::new(raw).is_err()
        && let Ok(op) = operation(raw)
    {
        value["operation_id"] = Value::String(op.to_string());
        return serde_json::to_vec(&value)
            .map_err(|_| HandlerError::invalid("Invalid checkout JSON"));
    }
    Ok(bytes.to_vec())
}
fn browse_slot(id: &str) -> Result<(), HandlerError> {
    if bloom_broker_api::Token::new(id).is_ok() || OperationId::new(id).is_ok() {
        Ok(())
    } else {
        Err(HandlerError::invalid(
            "Browse slot must be a short name (a-z, 0-9, '.', '_' or '-') or 64-hex ID",
        ))
    }
}
fn record(
    root: &std::path::Path,
    id: &str,
    value: &impl serde::Serialize,
) -> Result<(), HandlerError> {
    let op = operation(id)?;
    std::fs::create_dir_all(root)?;
    let bytes = safe_json(value)?;
    // Projection only; custody and replay protection stay in the services.
    if let Some(url) = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .as_ref()
        .and_then(|value| value["ceremony_url"].as_str())
    {
        open_for_person(url);
    }
    std::fs::write(root.join(format!("{}.json", op.as_str())), bytes)?;
    Ok(())
}
fn is_loopback_ceremony_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    match parsed.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Opens an approval page in the person's browser, once per link. The person
/// may not be reading the agent's chat, and the link expires. Best effort:
/// a computer without a desktop keeps the link in the status file only.
/// On in release builds; `BLOOM_OPEN_APPROVALS` set to `1` or `0` decides.
fn open_for_person(url: &str) {
    static OPENED: parking_lot::Mutex<Vec<String>> = parking_lot::Mutex::new(Vec::new());
    let wanted = match std::env::var("BLOOM_OPEN_APPROVALS").as_deref() {
        Ok("1") => true,
        Ok(_) => false,
        Err(_) => !cfg!(debug_assertions),
    };
    if !wanted || !is_loopback_ceremony_url(url) {
        return;
    }
    {
        let mut opened = OPENED.lock();
        if opened.iter().any(|seen| seen == url) {
            return;
        }
        if opened.len() >= 256 {
            opened.remove(0);
        }
        opened.push(url.into());
    }
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let child = std::process::Command::new(program)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}
/// A status read waits this long for the person before it answers. Shorter
/// than the 30 s after which a mount fails a read (`RENDER_TIMEOUT`).
const PERSON_WAIT: std::time::Duration = std::time::Duration::from_secs(25);
fn operations(root: &std::path::Path) -> Vec<Entry> {
    std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|s| s.strip_suffix(".json"))
                .map(str::to_owned)
        })
        .filter(|s| operation(s).is_ok())
        .map(|s| Entry::dir(&s))
        .collect()
}

#[async_trait]
impl Handler for CardsHandler {
    async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let s = segments.as_slice();
        match s {
            [] | ["operations"] => Ok(Entry::dir(s.last().copied().unwrap_or(if self.records {
                "saved"
            } else {
                "cards"
            }))),
            ["index.json"] => Ok(Entry::file("index.json")),
            ["delete.json"] => Ok(Entry::writable_file(s[0])),
            ["save.json"] if self.records => Ok(Entry::writable_file(s[0])),
            ["add.json"] if !self.records => Ok(Entry::writable_file(s[0])),
            ["operations", id] => {
                operation(id)?;
                Ok(Entry::dir(id))
            }
            ["operations", id, "status.json" | "ceremony.json"] => {
                operation(id)?;
                Ok(Entry::file(s[2]))
            }
            _ => Err(HandlerError::not_found(path.to_string_path())),
        }
    }
    async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        match segments.as_slice() {
            ["index.json"] => match self
                .call(if self.records {
                    BrokerRequest::RecordList(bloom_broker_api::Empty {})
                } else {
                    BrokerRequest::CardList(bloom_broker_api::Empty {})
                })
                .await?
            {
                BrokerResponse::CardList(cards) if !self.records => safe_json(cards),
                BrokerResponse::RecordList(records) if self.records => safe_json(records),
                _ => Err(HandlerError::backend("Invalid card listing")),
            },
            ["operations", id, "status.json"] => match self
                .call(BrokerRequest::CardStatus(OperationRequest {
                    operation_id: operation(id)?,
                }))
                .await?
            {
                BrokerResponse::CardStatus(status) => safe_json(status),
                _ => Err(HandlerError::backend("Invalid card status")),
            },
            ["operations", id, "ceremony.json"] => {
                let op = operation(id)?;
                Ok(std::fs::read(
                    self.root.join(format!("{}.json", op.as_str())),
                )?)
            }
            _ => Err(HandlerError::not_found(path.to_string_path())),
        }
    }
    async fn write(&self, path: &VfsPath, bytes: &[u8]) -> Result<(), HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let bytes = normalize_operation_field(bytes)?;
        let bytes = bytes.as_slice();
        let (id, response) = match segments.as_slice() {
            ["save.json"] if self.records => {
                let request: RecordSaveRequest = input(bytes)?;
                let id = request.operation_id.to_string();
                (id, self.call(BrokerRequest::RecordSave(request)).await?)
            }
            ["add.json"] if !self.records => {
                let request: CardAddRequest = input(bytes)?;
                let id = request.operation_id.to_string();
                (id, self.call(BrokerRequest::CardAdd(request)).await?)
            }
            ["delete.json"] => {
                if self.records {
                    let request: RecordDeleteRequest = input(bytes)?;
                    let id = request.operation_id.to_string();
                    let response = self.call(BrokerRequest::RecordDelete(request)).await?;
                    if let BrokerResponse::RecordDelete(prepared) = response {
                        return record(&self.root, &id, &prepared);
                    }
                    return Err(HandlerError::backend("Invalid record ceremony response"));
                }
                let request: CardDeleteRequest = input(bytes)?;
                let id = request.operation_id.to_string();
                (id, self.call(BrokerRequest::CardDelete(request)).await?)
            }
            _ => return Err(HandlerError::PermissionDenied),
        };
        let prepared = match response {
            BrokerResponse::CardAdd(r) | BrokerResponse::CardDelete(r) if !self.records => r,
            BrokerResponse::RecordSave(r) if self.records => r,
            _ => return Err(HandlerError::backend("Invalid card ceremony response")),
        };
        record(&self.root, &id, &prepared)
    }
    async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        match segments.as_slice() {
            [] => Ok(vec![
                Entry::file("index.json"),
                Entry::writable_file(if self.records {
                    "save.json"
                } else {
                    "add.json"
                }),
                Entry::writable_file("delete.json"),
                Entry::dir("operations"),
            ]),
            ["operations"] => Ok(operations(&self.root)),
            ["operations", id] => {
                operation(id)?;
                Ok(vec![
                    Entry::file("status.json"),
                    Entry::file("ceremony.json"),
                ])
            }
            _ => Err(HandlerError::NotADir(path.to_string_path())),
        }
    }
}

pub struct CheckoutHandler {
    client: CheckoutClient,
    root: PathBuf,
    browse: parking_lot::Mutex<std::collections::BTreeMap<String, (std::time::Instant, Vec<u8>)>>,
    /// Requests whose approval link a status read has already handed over.
    linked: parking_lot::Mutex<std::collections::BTreeSet<String>>,
}
impl CheckoutHandler {
    pub fn new(client: CheckoutClient, root: PathBuf) -> Self {
        Self {
            client,
            root,
            browse: parking_lot::Mutex::new(std::collections::BTreeMap::new()),
            linked: parking_lot::Mutex::new(std::collections::BTreeSet::new()),
        }
    }
    async fn call(&self, request: Request) -> Result<Value, HandlerError> {
        self.client
            .call(&request)
            .await
            .map_err(HandlerError::backend)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutInput {
    #[serde(default)]
    card_id: Option<String>,
    #[serde(default)]
    record_id: Option<String>,
    #[serde(default)]
    pay_label: Option<String>,
    #[serde(default)]
    agent_description: String,
    #[serde(default)]
    take_over: bool,
}

#[async_trait]
impl Handler for CheckoutHandler {
    async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let s = segments.as_slice();
        match s {
            [] | ["browse"] | ["requests"] => {
                Ok(Entry::dir(s.last().copied().unwrap_or("checkout")))
            }
            ["history.json"] => Ok(Entry::file("history.json")),
            ["browse", id] => {
                browse_slot(id)?;
                Ok(Entry::dir(id))
            }
            ["requests", id] => {
                operation(id)?;
                Ok(Entry::dir(id))
            }
            ["browse", id, "in.json"] => {
                browse_slot(id)?;
                Ok(Entry::writable_file(s[2]))
            }
            ["requests", id, "in.json" | "cancel"] => {
                operation(id)?;
                Ok(Entry::writable_file(s[2]))
            }
            ["browse", id, "out.json"] => {
                browse_slot(id)?;
                Ok(Entry::file(s[2]))
            }
            ["requests", id, "status.json"] => {
                operation(id)?;
                Ok(Entry::file(s[2]))
            }
            _ => Err(HandlerError::not_found(path.to_string_path())),
        }
    }
    async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        match segments.as_slice() {
            ["history.json"] => safe_json(self.call(Request::History).await?),
            ["browse", id, "out.json"] => {
                browse_slot(id)?;
                self.browse
                    .lock()
                    .get(*id)
                    .filter(|(at, _)| at.elapsed() < std::time::Duration::from_secs(300))
                    .map(|(_, bytes)| bytes.clone())
                    .ok_or_else(|| HandlerError::not_found("No browse result"))
            }
            ["requests", id, "status.json"] => {
                let op = operation(id)?;
                let op_id = op.to_string();
                // The first read that shows the approval link answers at
                // once and opens the page. A later read waits for the
                // person, so the agent continues without asking them.
                let until = std::time::Instant::now() + PERSON_WAIT;
                loop {
                    let status: bloom_checkout_api::Status = serde_json::from_value(
                        self.call(Request::Status {
                            operation_id: op_id.clone(),
                        })
                        .await?,
                    )
                    .map_err(|_| HandlerError::backend("Invalid public checkout status"))?;
                    let waiting = match (status.state.as_str(), &status.ceremony_url) {
                        ("awaiting_approval", Some(url)) => {
                            open_for_person(url);
                            !self.linked.lock().insert(op_id.clone())
                        }
                        ("requested" | "preparing" | "release_started", _) => true,
                        _ => false,
                    };
                    if !waiting || std::time::Instant::now() >= until {
                        return safe_json(status);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            _ => Err(HandlerError::not_found(path.to_string_path())),
        }
    }
    async fn write(&self, path: &VfsPath, bytes: &[u8]) -> Result<(), HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        match segments.as_slice() {
            ["browse", id, "in.json"] => {
                browse_slot(id)?;
                let request: BrowseRequest = input(bytes)?;
                let full = {
                    let mut browse = self.browse.lock();
                    browse.retain(|_, (at, _)| at.elapsed() < std::time::Duration::from_secs(300));
                    browse.len() >= 64 && !browse.contains_key(*id)
                };
                if full {
                    return Err(HandlerError::backend("Too many browse result slots"));
                }
                let response = self.call(Request::Browse { request }).await?;
                self.browse.lock().insert(
                    (*id).into(),
                    (std::time::Instant::now(), safe_json(response)?),
                );
                Ok(())
            }
            ["requests", id, "in.json"] => {
                let op = operation(id)?;
                let request: CheckoutInput = input(bytes)?;
                if request.agent_description.trim().is_empty() {
                    return Err(HandlerError::invalid("agent_description must not be empty"));
                }
                let response = self
                    .call(Request::Checkout {
                        operation_id: op.to_string(),
                        card_id: request.card_id,
                        record_id: request.record_id,
                        words: bloom_checkout_api::PageWords {
                            pay_label: request.pay_label,
                        },
                        agent_description: request.agent_description,
                        take_over: request.take_over,
                    })
                    .await?;
                let response: bloom_checkout_api::Status = serde_json::from_value(response)
                    .map_err(|_| HandlerError::backend("Invalid public checkout status"))?;
                record(&self.root, op.as_str(), &response)
            }
            ["requests", id, "cancel"] => {
                let op = operation(id)?;
                self.call(Request::Cancel {
                    operation_id: op.to_string(),
                })
                .await?;
                Ok(())
            }
            _ => Err(HandlerError::PermissionDenied),
        }
    }
    async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        let segments = path
            .segments()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        match segments.as_slice() {
            [] => Ok(vec![
                Entry::file("history.json"),
                Entry::dir("browse"),
                Entry::dir("requests"),
            ]),
            ["requests"] => Ok(operations(&self.root)),
            ["browse"] => Ok(self.browse.lock().keys().map(|id| Entry::dir(id)).collect()),
            ["browse", id] => {
                browse_slot(id)?;
                Ok(vec![
                    Entry::writable_file("in.json"),
                    Entry::file("out.json"),
                ])
            }
            ["requests", id] => {
                operation(id)?;
                Ok(vec![
                    Entry::writable_file("in.json"),
                    Entry::file("status.json"),
                    Entry::writable_file("cancel"),
                ])
            }
            _ => Err(HandlerError::NotADir(path.to_string_path())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hex ID that starts with a digit is refused by name, not as a card leak.
    #[test]
    fn an_id_that_starts_with_a_digit_is_named_in_the_refusal() {
        let op = "a".repeat(64);
        let refusal = |id: &str| {
            let body = format!(
                r#"{{"operation_id":"{op}","record_id":"{id}","kind":"person","label":"Home"}}"#
            );
            input::<RecordSaveRequest>(body.as_bytes())
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        assert!(refusal("home").is_ok());
        assert!(refusal(&"b".repeat(64)).is_ok());
        let error = refusal(&"1".repeat(64)).unwrap_err();
        assert!(
            error.contains("record_id must start with a lowercase letter"),
            "{error}"
        );
        let error = input::<RecordSaveRequest>(b"{}")
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(error.contains("never include card details"), "{error}");
    }

    /// The first read hands over the approval link at once. The next read
    /// waits until the person has answered.
    #[tokio::test]
    async fn a_second_status_read_waits_for_the_person() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("checkout.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let id = "a".repeat(64);
        let status = |state: &str, url: &str| {
            format!(
                "{{\"operation_id\":\"{id}\",\"state\":\"{state}\",\"ceremony_url\":{url},\"filled_fields\":[],\"outcome\":null}}\n"
            )
        };
        let link = "\"bloom-test://approval\"";
        let answers = [
            status("preparing", "null"),
            status("awaiting_approval", link),
            status("awaiting_approval", link),
            status("awaiting_approval", link),
            status("details_filled", "null"),
        ];
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = served.clone();
        tokio::spawn(async move {
            for answer in answers {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                tokio::io::BufReader::new(reader)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                writer.write_all(answer.as_bytes()).await.unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap());
        let handler = CheckoutHandler::new(
            CheckoutClient::new(socket, uid),
            dir.path().join("requests"),
        );
        let path = VfsPath::parse(&format!("/requests/{id}/status.json")).unwrap();
        let read = || async {
            serde_json::from_slice::<Value>(&handler.read(&path).await.unwrap()).unwrap()
        };
        // Waits through "preparing", then answers with the link.
        assert_eq!(read().await["state"], "awaiting_approval");
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Waits through two more "awaiting_approval" answers.
        assert_eq!(read().await["state"], "details_filled");
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 5);
    }

    /// The page's own labels reach Checkout; a misspelt field is refused.
    #[tokio::test]
    async fn a_payment_request_carries_the_quoted_labels() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("checkout.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let id = "a".repeat(64);
        let reply = format!(
            "{{\"operation_id\":\"{id}\",\"state\":\"awaiting_approval\",\"ceremony_url\":null,\"filled_fields\":[],\"outcome\":null}}\n"
        );
        let received = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut line = String::new();
            tokio::io::BufReader::new(reader)
                .read_line(&mut line)
                .await
                .unwrap();
            writer.write_all(reply.as_bytes()).await.unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        });
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap());
        let handler = CheckoutHandler::new(
            CheckoutClient::new(socket, uid),
            dir.path().join("requests"),
        );
        let path = VfsPath::parse(&format!("/requests/{id}/in.json")).unwrap();
        let misspelt = br#"{"card_id":"home","agent_description":"Tea","pay_lable":"x"}"#;
        assert!(handler.write(&path, misspelt).await.is_err());
        let request =
            r#"{"card_id":"home","agent_description":"Tea","pay_label":"注文を確定する"}"#;
        handler.write(&path, request.as_bytes()).await.unwrap();
        let sent = received.await.unwrap();
        assert_eq!(
            sent["words"],
            serde_json::json!({"pay_label":"注文を確定する"})
        );
    }

    /// Lookup, list, read and write agree on every operation path.
    #[tokio::test]
    async fn lookup_advertises_only_paths_that_read_or_write_accept() {
        let dir = tempfile::tempdir().unwrap();
        let handler = CheckoutHandler::new(
            CheckoutClient::new(dir.path().join("unused.sock"), 0),
            dir.path().join("requests"),
        );
        let id = "a".repeat(64);
        assert!(
            handler
                .lookup(&VfsPath::parse("/browse/s1/in.json").unwrap())
                .await
                .is_ok()
        );
        assert!(
            handler
                .lookup(&VfsPath::parse("/requests/s1/in.json").unwrap())
                .await
                .is_ok()
        );
        assert!(
            handler
                .lookup(&VfsPath::parse("/requests/1bad/in.json").unwrap())
                .await
                .is_err()
        );
        assert!(
            handler
                .lookup(&VfsPath::parse("/profile.json").unwrap())
                .await
                .is_err()
        );
        for dir in ["browse", "requests"] {
            let listed = handler
                .list(&VfsPath::parse(&format!("/{dir}/{id}")).unwrap())
                .await
                .unwrap();
            for name in ["in.json", "out.json", "status.json", "cancel"] {
                let path = VfsPath::parse(&format!("/{dir}/{id}/{name}")).unwrap();
                let shown = listed.iter().find(|e| e.name == name);
                let looked = handler.lookup(&path).await;
                assert_eq!(looked.is_ok(), shown.is_some(), "{dir}/{name}");
                let unknown = |r: &Result<_, HandlerError>| matches!(r, Err(HandlerError::NotFound(p)) if *p == path.to_string_path());
                let write = handler.write(&path, b"{}").await;
                match shown {
                    None => {
                        assert!(unknown(&handler.read(&path).await), "{dir}/{name}");
                        assert!(matches!(write, Err(HandlerError::PermissionDenied)));
                    }
                    Some(entry) => {
                        assert_eq!(looked.unwrap().mode, entry.mode, "{dir}/{name}");
                        let writable = entry.mode & 0o200 != 0;
                        assert_eq!(
                            matches!(write, Err(HandlerError::PermissionDenied)),
                            !writable,
                            "{dir}/{name}"
                        );
                        if !writable {
                            assert!(!unknown(&handler.read(&path).await), "{dir}/{name}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn loopback_ceremony_url_check_accepts_only_loopback_http_urls() {
        for allowed in [
            "http://127.0.0.1:18734/approve/abc",
            "https://localhost:18734/approve/abc",
            "http://[::1]:18734/approve/abc",
            "http://LOCALHOST/approve",
        ] {
            assert!(is_loopback_ceremony_url(allowed), "should allow {allowed}");
        }
        for rejected in [
            "https://evil.example/approve",
            "http://127.0.0.1.evil.example/approve",
            "http://localhost.evil.example/approve",
            "http://127.0.0.1@evil.example/approve",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "not a url",
        ] {
            assert!(
                !is_loopback_ceremony_url(rejected),
                "should reject {rejected}"
            );
        }
    }
}
