//! Owner-readable projection of pending/completed Petal key custody requests.
//!
//! Machine writes public reconciliation records into this directory. This
//! handler exposes those exact records read-only through the mounted VFS; it
//! never accepts guest writes and follows no symlinks.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bloom_machine_client::MachineBrokerClient;

use crate::handler::{Entry, Handler, HandlerError};
use crate::path::VfsPath;

#[derive(Clone)]
pub struct PetalKeyRequestsHandler {
    root: PathBuf,
    broker: Option<MachineBrokerClient>,
}

impl PetalKeyRequestsHandler {
    pub fn new(root: PathBuf) -> Self {
        Self { root, broker: None }
    }

    pub fn with_broker(mut self, broker: Option<MachineBrokerClient>) -> Self {
        self.broker = broker;
        self
    }

    fn write_record_atomic(path: &Path, bytes: &[u8]) -> Result<(), HandlerError> {
        let temporary = path.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(temporary, path)?;
        Ok(())
    }

    async fn reconcile_if_terminal(
        &self,
        path: &Path,
        raw: Vec<u8>,
    ) -> Result<Vec<u8>, HandlerError> {
        let Some(broker) = &self.broker else {
            return Ok(raw);
        };
        let Ok(mut record) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(raw);
        };
        if record.get("status").and_then(|value| value.as_str()) != Some("awaiting_user") {
            return Ok(raw);
        }
        let terminal_status: Option<&'static str> = if record
            .get("public_key")
            .is_none_or(|value| value.is_null())
        {
            let operation_id = record
                .get("scope")
                .and_then(|scope| scope.get("custody_operation_id"))
                .and_then(|value| value.as_str())
                .and_then(|id| bloom_broker_api::OperationId::new(id.to_owned()).ok());
            match operation_id {
                Some(operation_id) => match broker.ceremony_status(operation_id.clone()).await {
                    Ok(status) if status.operation_id == operation_id => match status.state {
                        bloom_broker_api::CeremonyState::Failed => Some("failed"),
                        bloom_broker_api::CeremonyState::Cancelled => Some("cancelled"),
                        bloom_broker_api::CeremonyState::Expired => Some("expired"),
                        _ => None,
                    },
                    _ => None,
                },
                None => None,
            }
        } else if let Some(approval_id) = record
            .get("reusable_approval_id")
            .and_then(|value| value.as_str())
            .and_then(|id| bloom_broker_api::Digest32::new(id.to_owned()).ok())
        {
            match broker.approval_status(approval_id.clone()).await {
                Ok(status) if status.approval_id == approval_id => match status.state {
                    bloom_broker_api::ApprovalLifecycleState::Failed => Some("failed"),
                    bloom_broker_api::ApprovalLifecycleState::Cancelled => Some("cancelled"),
                    bloom_broker_api::ApprovalLifecycleState::Expired => Some("expired"),
                    bloom_broker_api::ApprovalLifecycleState::Revoked => Some("revoked"),
                    bloom_broker_api::ApprovalLifecycleState::Orphaned => Some("orphaned"),
                    _ => None,
                },
                _ => None,
            }
        } else {
            None
        };
        let Some(terminal_status) = terminal_status else {
            return Ok(raw);
        };
        if let Some(object) = record.as_object_mut() {
            object.insert("status".into(), serde_json::json!(terminal_status));
            object.insert("ceremony_url".into(), serde_json::Value::Null);
        }
        let updated = serde_json::to_vec_pretty(&record)
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        Self::write_record_atomic(path, &updated)?;
        Ok(updated)
    }

    fn record_path(&self, path: &VfsPath) -> Result<PathBuf, HandlerError> {
        let [name] = path.segments() else {
            return Err(HandlerError::NotAFile(path.to_string_path()));
        };
        if !valid_record_name(name) {
            return Err(HandlerError::NotFound(path.to_string_path()));
        }
        Ok(self.root.join(name))
    }

    fn regular_metadata(path: &Path) -> Result<std::fs::Metadata, HandlerError> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => Ok(metadata),
            Ok(_) => Err(HandlerError::NotFound(path.display().to_string())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(HandlerError::NotFound(path.display().to_string()))
            }
            Err(error) => Err(error.into()),
        }
    }
}

fn valid_record_name(name: &str) -> bool {
    name.len() == 69
        && name.ends_with(".json")
        && name[..64].bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[async_trait]
impl Handler for PetalKeyRequestsHandler {
    async fn lookup(&self, path: &VfsPath) -> Result<Entry, HandlerError> {
        let record = self.record_path(path)?;
        let metadata = Self::regular_metadata(&record)?;
        let name = path.first().expect("record path contains one segment");
        Ok(Entry::read_only_file(name).with_fs_metadata(&metadata))
    }

    async fn read(&self, path: &VfsPath) -> Result<Vec<u8>, HandlerError> {
        let record = self.record_path(path)?;
        Self::regular_metadata(&record)?;
        let raw = std::fs::read(&record)?;
        self.reconcile_if_terminal(&record, raw).await
    }

    async fn list(&self, path: &VfsPath) -> Result<Vec<Entry>, HandlerError> {
        if !path.is_root() {
            return Err(HandlerError::NotADir(path.to_string_path()));
        }
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !valid_record_name(&name) {
                continue;
            }
            let metadata = Self::regular_metadata(&entry.path())?;
            records.push(Entry::read_only_file(&name).with_fs_metadata(&metadata));
        }
        records.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn projects_regular_json_records_read_only() {
        let directory = tempfile::tempdir().unwrap();
        let name = format!("{}.json", "ab".repeat(32));
        std::fs::write(directory.path().join(&name), br#"{"state":"pending"}"#).unwrap();
        std::fs::write(directory.path().join("ignored.tmp"), b"secret").unwrap();
        let handler = PetalKeyRequestsHandler::new(directory.path().to_path_buf());
        let entries = handler.list(&VfsPath::root()).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, name);
        assert_eq!(entries[0].mode, 0o444);
        assert_eq!(
            handler.read(&VfsPath::parse(&name).unwrap()).await.unwrap(),
            br#"{"state":"pending"}"#
        );
        assert!(matches!(
            handler
                .write(&VfsPath::parse(&name).unwrap(), b"replace")
                .await,
            Err(HandlerError::PermissionDenied)
        ));
    }
}
