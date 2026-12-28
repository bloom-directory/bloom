//! VFS path router for bloom.
//!
//! This crate translates POSIX-ish path operations (lookup, read, write,
//! list) into calls against the underlying engines (chain, keystore, tx,
//! tools). It is transport-agnostic — the NFS mount adapter
//! (`bloom-mount`) and the CLI (`bloom`) both call into [`Vfs`] directly.
//!
//! Path semantics follow §3 of the bloom spec. Top-level segments:
//!
//! - `chains/<chain>/...` — read-only chain views
//! - `wallets/<wallet>/...` — managed wallets, including the outbox
//! - `petals/...` — installed application surfaces such as the Enso Petal
//! - `watch/...` — subscriptions (stub)
//! - `tools/...` — pure helpers (keccak, checksum, units)
//! - `status/...` — daemon health
//! - `docs/...` — vendored docs

#![forbid(unsafe_code)]

pub mod cache;
pub mod exact_signing;
pub mod handler;
pub mod handlers;
pub mod operation_index;
pub mod owner_wait;
pub mod paginate;
pub mod path;
pub mod planning;
pub mod router;
#[cfg(test)]
pub(crate) mod test_support;

pub use cache::PathCache;
pub use exact_signing::{
    BrokerExactPayloadSigner, ExactPayloadBatchOutcome, ExactPayloadOutcome, ExactSigningError,
};
pub use handler::{
    Entry, EntryKind, Handler, HandlerError, entry_for_fs_path, entry_from_fs_dir_entry,
    entry_from_fs_metadata, fs_path_modified,
};
pub use handlers::status::{UpdateAvailable, UpdateSnapshot};
pub use operation_index::{FileOperationIndex, OperationIndex};
pub use paginate::{PAGE_SIZE, Projection, page_indices, page_name, page_slice, parse_page_name};
pub use path::{PercentDecodeError, VfsPath, percent_decode_segment};
pub use planning::{advisory_evm_policy, advisory_exact_evm_policy, advisory_paid_http_policy};
pub use router::{Vfs, WeakVfs};

/// Whether a VFS write path targets a legacy local wallet-signer lane that
/// the plain IPC and mount write paths must reject.
///
/// Outbox `cancel` requires a signer only for EVM chains (where it signs a
/// same-nonce replacement); Solana, Bitcoin, and other non-EVM chains perform
/// local outbox transitions that sign nothing.
pub fn write_path_uses_wallet_signer(path: &VfsPath) -> bool {
    let segs = path.segments();
    match segs {
        [
            root,
            _wallet,
            _account,
            chains,
            chain,
            outbox,
            pending,
            _id,
            action,
        ] if root == "wallets"
            && chains == "chains"
            && outbox == "outbox"
            && pending == "pending"
            && (action == "replace" || (action == "cancel" && is_evm_chain(chain))) =>
        {
            true
        }
        [root, _wallet, sign, kind]
            if root == "wallets"
                && sign == "sign"
                && matches!(kind.as_str(), "message" | "hash" | "typed_data") =>
        {
            true
        }
        _ => false,
    }
}

fn is_evm_chain(chain: &str) -> bool {
    let lower = chain.to_ascii_lowercase();
    !(lower == "solana"
        || lower.starts_with("solana-")
        || lower == "bitcoin"
        || lower.starts_with("bitcoin-")
        || lower == "btc"
        || lower.starts_with("btc-"))
}
