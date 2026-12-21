//! `wallets/<wallet>/<n>/...`: one numbered account.
//!
//! A number is a presentation of two derivation paths, EVM
//! `m/44'/60'/0'/0/<n>` and Solana `m/44'/501'/<n>'/0'`, computed here from
//! the authenticated projection and never stored or sent anywhere. The
//! wallet's chain views live here and nowhere above: `<n>/chains/<chain>/`
//! reads balance, nonce, mempool views and outbox through the account's key
//! for the chain's family.
//!
//! Writes go through the outbox code with the sender fixed: an EVM stage is
//! built for the account's address and later signed by the key the
//! transaction engine resolves from that address; a Solana stage pins the
//! account's fingerprint. Pending controls under `<n>/` act only on entries
//! that account staged.
//!
//! The key files ([`ACCOUNT_KEY_FILES`]) and `chains/` live here and nowhere
//! above: the wallet directory holds the numbered accounts and wallet-wide
//! state only.
//! Installed Petals are never mounted under an account; they live at the
//! VFS root's `petals/`.

use super::*;
use bloom_broker_api::{AccountLifecycleState, DerivationProfile, DerivedAccountPublic};

/// Every file under `wallets/<w>/<n>/` that presents one of the account's
/// keys. Address files name their family and exist only when the Broker
/// projected an address for it; there is no family-less `address`.
/// `public_key` presents the display key independently: the EVM key when the
/// account has one, otherwise its Solana key.
pub const ACCOUNT_KEY_FILES: [&str; 10] = [
    "address.evm",
    "address.evm.qr.png",
    "address.evm.qr.svg",
    "address.sol",
    "address.sol.qr.png",
    "address.sol.qr.svg",
    "address.btc",
    "address.btc.qr.png",
    "address.btc.qr.svg",
    "public_key",
];

/// The mempool views under `<n>/chains/<evm-chain>/`. Both read the
/// account's own EVM address from the chain's mempool index and compare it
/// only with outbox entries that account's EVM key staged.
const EVM_MEMPOOL_LEAVES: [&str; 2] = ["pending_external.jsonl", "nonce_conflicts.json"];

/// How long `holdings.json` waits for each chain. Chains are read
/// concurrently, so this bounds the whole read; reads finished by then are
/// kept and the rest are named under `errors`.
const HOLDINGS_CHAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The token symbols `holdings.json` checks on each EVM chain. The token
/// catalog lists hundreds of tokens on major chains, far too many reads for
/// one file; this keeps each chain to a handful of `balanceOf` calls. Other
/// tokens are read one at a time under `chains/<chain>/addresses/<a>/tokens/`.
const HOLDINGS_SYMBOLS: [&str; 11] = [
    "USDC", "USDC.e", "USDT", "USDT0", "DAI", "USDS", "pathUSD", "WETH", "wstETH", "WBTC", "cbBTC",
];

/// Token balance reads in flight per chain.
const HOLDINGS_CONCURRENCY: usize = 4;

/// The catalog rows on `chain_id` whose symbol is in `HOLDINGS_SYMBOLS`.
pub(super) fn holdings_tokens(chain_id: u64) -> Vec<(alloy::primitives::Address, String, u8)> {
    // A loop, not slice methods: the catalog may be a slice or an iterator.
    let mut rows = Vec::new();
    for token in crate::handlers::well_known_tokens::for_chain(chain_id) {
        if HOLDINGS_SYMBOLS
            .iter()
            .any(|symbol| token.symbol.eq_ignore_ascii_case(symbol))
            && let Ok(address) = token.address.parse()
        {
            rows.push((address, token.symbol.to_string(), token.decimals));
        }
    }
    // Lido stETH is not yet in bloom-broker-api's static catalog; include its
    // canonical Ethereum address so stake/wrap receipts show exact post-tx
    // balances without an extra RPC call.
    if chain_id == 1
        && !rows.iter().any(|(_, s, _)| s.eq_ignore_ascii_case("stETH"))
        && let Ok(address) = "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84".parse()
    {
        rows.push((address, "stETH".to_string(), 18));
    }
    rows
}

/// Whether `chains/<chain>/holdings.json` has anything to read on an EVM chain.
fn has_evm_chain_holdings(spec: &bloom_proto::ChainSpec) -> bool {
    spec.has_native_asset() || !holdings_tokens(spec.chain_id).is_empty()
}

/// One chain's part of `holdings.json`.
#[derive(Default)]
struct ChainHoldings {
    found: Vec<serde_json::Value>,
    /// Symbols whose balance could not be read.
    unread: Vec<String>,
    timed_out: bool,
    error: Option<String>,
}

/// Sorted account-owned nonces and the transaction hashes grouped by nonce.
type EvmOutboxNonces = (Vec<u64>, std::collections::BTreeMap<u64, Vec<String>>);

/// One family's key inside an account.
#[derive(Clone, Debug)]
pub(super) struct FamilyKey {
    key_ref: bloom_broker_api::KeyRef,
    /// Broker-projected display address in the family's encoding. `None`
    /// means the account exists but the Broker did not project an address.
    address: Option<String>,
    /// Decoded canonical public key bytes, as the projection carries them.
    public_key: Vec<u8>,
    fingerprint: String,
    /// Empty for a legacy root or imported single key, which has no path.
    path: String,
    lifecycle: AccountLifecycleState,
    /// The projection entry, when the key is a derived child. `None` for a
    /// legacy root, which the Solana helpers never need.
    derived: Option<DerivedAccountPublic>,
}

/// `wallets/<wallet>/<n>/confirm-batch`: one owner approval for several
/// staged entries. Written with the entries, read for the result.
const CONFIRM_BATCH: &str = "confirm-batch";
const CONFIRM_BATCH_HELP: &str = "write the staged entries to send under one approval, in order, as chain:id separated by spaces (ethereum:0001-abcde ethereum:0002-fghij); y repeats the batch while it waits for approval. Read this file for the result: the approval link, then each transaction hash.\n";

/// `outbox/send.tx`: stage a body and ask the owner in one write.
const SEND_TX: &str = "send.tx";

/// The outbox explains itself where it is used, so the root guide need not.
/// Reading `send.tx` or `new.tx` returns the same README; a mount reports
/// them empty (see `is_write_sink`).
const OUTBOX_README: &str = "README.md";
const EVM_OUTBOX_README: &str = include_str!("../../docs/outbox-evm.md");
const SOLANA_OUTBOX_README: &str = include_str!("../../docs/outbox-solana.md");
const BITCOIN_OUTBOX_README: &str = include_str!("../../docs/outbox-bitcoin.md");

const BITCOIN_OUTBOX_FILES: &[&str] = &[
    "plan.md",
    "intent.json",
    "status.json",
    "tx_hash",
    "broadcast_attempted.json",
    "receipt.json",
    "unresolved.md",
    "approval_challenge.json",
];

fn outbox_readme_entry(text: &str) -> Entry {
    Entry::file(OUTBOX_README).with_size(text.len() as u64)
}

impl FamilyKey {
    /// The display address the outbox fence compares staged senders
    /// against (EVM, case-insensitively).
    pub(super) fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }
}

/// A numbered account as the mounted tree presents it.
#[derive(Clone, Debug)]
pub(super) struct AccountView {
    number: u32,
    evm: Option<FamilyKey>,
    solana: Option<FamilyKey>,
    bitcoin: Option<FamilyKey>,
    freshness: bloom_machine_client::ProjectionFreshness,
}

/// The account number a derived child's path encodes, or `None` for a path
/// outside the default mapping (an EVM child under a non-zero hardened
/// account), which the account tree does not present.
pub(crate) fn account_number(account: &DerivedAccountPublic) -> Option<u32> {
    derivation_path_number(account.derivation_profile, account.path.as_str())
}

/// The account number a derivation path encodes, for callers that hold a
/// parent key reference rather than a full projection row.
pub fn derivation_path_number(profile: DerivationProfile, path: &str) -> Option<u32> {
    let digits = match profile {
        DerivationProfile::Bip44EvmSecp256k1V1 => path.strip_prefix("m/44'/60'/0'/0/")?,
        DerivationProfile::Bip44SolanaSlip10Ed25519V1 => {
            path.strip_prefix("m/44'/501'/")?.strip_suffix("'/0'")?
        }
        DerivationProfile::Bip84BitcoinSecp256k1V1 => {
            path.strip_prefix("m/84'/0'/")?.strip_suffix("'/0/0")?
        }
    };
    parse_account_segment(digits)
}

/// A path segment that names an account: decimal digits, canonical spelling,
/// inside the non-hardened BIP-32 range.
pub fn parse_account_segment(segment: &str) -> Option<u32> {
    if segment.is_empty()
        || segment.len() > 10
        || !segment.bytes().all(|byte| byte.is_ascii_digit())
        || (segment.len() > 1 && segment.starts_with('0'))
    {
        return None;
    }
    segment
        .parse::<u32>()
        .ok()
        .filter(|number| *number < (1_u32 << 31))
}

/// `accounts.json` with the number each entry's path encodes, shared by the
/// VFS read and the CLI's `wallet accounts` projection. `unavailable` is the
/// Broker's reason the inventory could not be projected, rendered as
/// `accounts_unavailable` so an empty list is never mistaken for an answer.
pub fn accounts_json_with_numbers(
    accounts: &bloom_broker_api::WalletAccountsPublic,
    unavailable: Option<&str>,
) -> Result<Vec<u8>, HandlerError> {
    let mut value = serde_json::to_value(accounts).map_err(err_be)?;
    if let (Some(reason), serde_json::Value::Object(fields)) = (unavailable, &mut value) {
        fields.insert("accounts_unavailable".into(), serde_json::json!(reason));
    }
    if let (Some(serde_json::Value::Array(entries)), Some(numbers)) = (
        value.get_mut("accounts"),
        Some(
            accounts
                .accounts
                .iter()
                .map(account_number)
                .collect::<Vec<_>>(),
        ),
    ) {
        for (entry, number) in entries.iter_mut().zip(numbers) {
            if let serde_json::Value::Object(fields) = entry {
                fields.insert("number".into(), serde_json::json!(number));
            }
        }
    }
    let mut out = serde_json::to_vec_pretty(&value).map_err(err_be)?;
    out.push(b'\n');
    Ok(out)
}

fn lifecycle_label(lifecycle: AccountLifecycleState) -> &'static str {
    match lifecycle {
        AccountLifecycleState::Active => "active",
        AccountLifecycleState::Retired => "retired",
    }
}

fn family_json(family: Option<&FamilyKey>) -> serde_json::Value {
    match family {
        None => serde_json::json!({ "state": "missing" }),
        Some(key) => serde_json::json!({
            "state": lifecycle_label(key.lifecycle),
            "address": key.address,
            "public_key_fingerprint": key.fingerprint,
            "path": if key.path.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(key.path.clone()) },
            "key_ref": key.key_ref,
        }),
    }
}

impl WalletsHandler {
    /// Every account the wallet presents, ordered by number. A legacy or
    /// imported single-key wallet is account 0 from its projection; a BIP-39
    /// wallet's accounts come from the authenticated `wallet.accounts`
    /// projection, grouped by the number their paths encode.
    async fn account_views(
        &self,
        wallet: &str,
        navigation: bool,
    ) -> Result<Vec<AccountView>, HandlerError> {
        let projection = if navigation {
            self.wallet_projection_navigation(wallet).await?
        } else {
            self.wallet_projection_authority(wallet).await?
        };
        // Authority reads bypass the production cache. Also reject stale
        // results from any other projection-reader implementation before
        // constructing Petal context or selecting an account for a write.
        if !navigation && projection.freshness == bloom_machine_client::ProjectionFreshness::Stale {
            return Err(HandlerError::backend(
                "SERVICE_UNAVAILABLE: account authority requires a fresh Broker wallet projection",
            ));
        }
        if let Some(root) = &projection.wallet.root_key_ref {
            // A root-key wallet is account 0 in the root key's own family:
            // an imported Secp256k1 root renders as EVM, an Ed25519 root as
            // Solana. The other family simply does not exist for it.
            let key = projection.primary_key().map_err(err_be)?;
            let address = Some(projection.primary_address().map_err(err_be)?.to_owned());
            let family = FamilyKey {
                key_ref: key.key_ref.clone(),
                address,
                public_key: key.canonical_public_key.decode(),
                fingerprint: key.key_ref.public_key_fingerprint.as_str().to_owned(),
                path: String::new(),
                lifecycle: AccountLifecycleState::Active,
                derived: None,
            };
            let (evm, solana) = match root.key_spec {
                bloom_broker_api::KeySpec::Secp256k1 => (Some(family), None),
                bloom_broker_api::KeySpec::Ed25519 => (None, Some(family)),
            };
            return Ok(vec![AccountView {
                number: 0,
                evm,
                solana,
                bitcoin: None,
                freshness: projection.freshness,
            }]);
        }
        // The numbered tree renders from the wallet projection's cached,
        // authenticated account inventory: listings, stats and reads carry no
        // authority side effects and stay truthful about freshness even while
        // the Broker edge is down (a stale projection is marked as such).
        // Authority changes and offline signing still go through the Broker
        // and remain refused while it is unreachable.
        let accounts = &projection.accounts;
        let mut views: std::collections::BTreeMap<u32, AccountView> =
            std::collections::BTreeMap::new();
        for account in &accounts.accounts {
            let Some(number) = account_number(account) else {
                continue;
            };
            let address = projected_family_address(account)?.map(str::to_owned);
            let family = FamilyKey {
                key_ref: account.key_ref.clone(),
                address,
                public_key: account.canonical_public_key.decode(),
                fingerprint: account.public_key_fingerprint.as_str().to_owned(),
                path: account.path.clone(),
                lifecycle: account.lifecycle,
                derived: Some(account.clone()),
            };
            let view = views.entry(number).or_insert_with(|| AccountView {
                number,
                evm: None,
                solana: None,
                bitcoin: None,
                freshness: projection.freshness,
            });
            let (slot, family_name) = match account.derivation_profile {
                DerivationProfile::Bip44EvmSecp256k1V1 => (&mut view.evm, "EVM"),
                DerivationProfile::Bip44SolanaSlip10Ed25519V1 => (&mut view.solana, "Solana"),
                DerivationProfile::Bip84BitcoinSecp256k1V1 => (&mut view.bitcoin, "Bitcoin"),
            };
            if slot.is_some() {
                return Err(integrity(&format!(
                    "duplicate {family_name} entries for account {number}"
                )));
            }
            *slot = Some(family);
        }
        Ok(views.into_values().collect())
    }

    pub(super) async fn account_view(
        &self,
        wallet: &str,
        number: u32,
    ) -> Result<AccountView, HandlerError> {
        self.account_views(wallet, false)
            .await?
            .into_iter()
            .find(|view| view.number == number)
            .ok_or_else(|| {
                HandlerError::not_found(format!("wallet '{wallet}' has no account {number}"))
            })
    }

    async fn account_view_navigation(
        &self,
        wallet: &str,
        number: u32,
    ) -> Result<AccountView, HandlerError> {
        self.account_views(wallet, true)
            .await?
            .into_iter()
            .find(|view| view.number == number)
            .ok_or_else(|| {
                HandlerError::not_found(format!("wallet '{wallet}' has no account {number}"))
            })
    }

    /// Directory entries for the wallet's numbered accounts.
    pub(super) async fn account_number_entries(
        &self,
        wallet: &str,
    ) -> Result<Vec<Entry>, HandlerError> {
        Ok(self
            .account_views(wallet, true)
            .await?
            .into_iter()
            .map(|view| Entry::dir(&view.number.to_string()))
            .collect())
    }

    fn account_json(&self, wallet: &str, view: &AccountView) -> Result<Vec<u8>, HandlerError> {
        let mut out = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "bloom.account.v1",
            "wallet": wallet,
            "number": view.number,
            "freshness": view.freshness,
            "evm": family_json(view.evm.as_ref()),
            "solana": family_json(view.solana.as_ref()),
            "bitcoin": family_json(view.bitcoin.as_ref()),
        }))
        .map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    fn evm_family<'a>(view: &'a AccountView, chain: &str) -> Result<&'a FamilyKey, HandlerError> {
        let family = view.evm.as_ref().ok_or_else(|| {
            HandlerError::not_found(format!(
                "account {} has no EVM key; chain '{chain}' cannot be read through it",
                view.number
            ))
        })?;
        if family.address.is_none() {
            return Err(HandlerError::not_found(format!(
                "account {} has no Broker-projected EVM address; chain '{chain}' cannot be read through it",
                view.number
            )));
        }
        Ok(family)
    }

    fn solana_family<'a>(
        view: &'a AccountView,
        chain: &str,
    ) -> Result<(&'a FamilyKey, SolanaAccount), HandlerError> {
        let family = view.solana.as_ref().ok_or_else(|| {
            HandlerError::not_found(format!(
                "account {} has no Solana key; chain '{chain}' cannot be read through it",
                view.number
            ))
        })?;
        if family.address.is_none() {
            return Err(HandlerError::not_found(format!(
                "account {} has no Broker-projected Solana address; chain '{chain}' cannot be read through it",
                view.number
            )));
        }
        let derived = family
            .derived
            .as_ref()
            .ok_or_else(|| HandlerError::backend("Solana account without a projection entry"))?;
        Ok((family, SolanaAccount::from_projection(derived)?))
    }

    fn bitcoin_family<'a>(
        view: &'a AccountView,
        chain: &str,
    ) -> Result<&'a FamilyKey, HandlerError> {
        let family = view.bitcoin.as_ref().ok_or_else(|| {
            HandlerError::not_found(format!(
                "account {} has no Bitcoin key; chain '{chain}' cannot be read through it. \
                 To add a Bitcoin key on an upgraded wallet, write {{\"request_id\":\"<id>\",\"bitcoin_only\":true}} to wallets/<wallet>/new",
                view.number
            ))
        })?;
        if family.address.is_none() {
            return Err(HandlerError::not_found(format!(
                "account {} has no Broker-projected Bitcoin address; chain '{chain}' cannot be read through it",
                view.number
            )));
        }
        Ok(family)
    }

    fn bitcoin_latest_target(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
    ) -> Result<Option<String>, HandlerError> {
        let engine = self.bitcoin_engine(chain).ok_or_else(|| {
            HandlerError::not_found(format!(
                "chain '{chain}' is configured for reads only; staging is unavailable"
            ))
        })?;
        let entries = engine
            .outbox()
            .list_entries(wallet, chain, bloom_bitcoin_tx::BitcoinOutboxState::Pending)
            .map_err(|e| HandlerError::backend(e.to_string()))?;
        let pending: Vec<(u128, String)> = entries
            .into_iter()
            .filter(|entry| entry.account_key_ref == family.key_ref)
            .map(|entry| (u128::from(entry.created_at_ms), entry.id))
            .collect();
        let mut done: Option<(u128, String)> = None;
        for state in [
            bloom_bitcoin_tx::BitcoinOutboxState::Sent,
            bloom_bitcoin_tx::BitcoinOutboxState::Failed,
        ] {
            let state_entries = engine
                .outbox()
                .list_entries(wallet, chain, state)
                .map_err(|e| HandlerError::backend(e.to_string()))?;
            for entry in state_entries {
                if entry.account_key_ref != family.key_ref {
                    continue;
                }
                let staged_ms = u128::from(entry.created_at_ms);
                if done.as_ref().is_none_or(|(ms, _)| staged_ms > *ms) {
                    done = Some((staged_ms, format!("{}/{}", state.dir_name(), entry.id)));
                }
            }
        }
        let newest_pending = pending.iter().map(|(ms, _)| *ms).max();
        Ok(match done {
            Some((ms, target)) if newest_pending.is_none_or(|pending| ms > pending) => Some(target),
            _ => newest_pending_target(pending),
        })
    }

    async fn lookup_account_bitcoin_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        match rest {
            [] => Ok(Entry::dir(chain)),
            [leaf]
                if matches!(
                    leaf.as_str(),
                    "address" | "balance" | "balance.raw" | "balance.json"
                ) =>
            {
                Ok(Entry::file(leaf))
            }
            [dir] if dir == "outbox" => Ok(Entry::dir("outbox")),
            [dir, leaf] if dir == "outbox" && leaf == OUTBOX_README => {
                Ok(outbox_readme_entry(BITCOIN_OUTBOX_README))
            }
            [dir, leaf] if dir == "outbox" && (leaf == "new.tx" || leaf == SEND_TX) => {
                Ok(Entry::writable_file(leaf))
            }
            [dir, leaf] if dir == "outbox" && leaf == "latest" => {
                let target = self
                    .bitcoin_latest_target(wallet, family, chain)?
                    .ok_or_else(|| HandlerError::not_found("outbox/latest"))?;
                Ok(Entry::symlink("latest", &target))
            }
            [dir, state]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                Ok(Entry::dir(state))
            }
            [dir, state, id]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                let engine = self.bitcoin_engine(chain).ok_or_else(|| {
                    HandlerError::not_found(format!("Bitcoin engine unavailable for '{chain}'"))
                })?;
                let st = bloom_bitcoin_tx::BitcoinOutboxState::parse(state).unwrap();
                let entry = engine
                    .outbox()
                    .load(wallet, chain, st, id)
                    .map_err(|e| match e {
                        bloom_bitcoin_tx::OutboxError::NotFound(_) => {
                            HandlerError::not_found(e.to_string())
                        }
                        other => HandlerError::backend(other.to_string()),
                    })?;
                if entry.account_key_ref != family.key_ref {
                    return Err(HandlerError::not_found(id.clone()));
                }
                Ok(Entry::dir(id))
            }
            [dir, state, id, leaf]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                let st = bloom_bitcoin_tx::BitcoinOutboxState::parse(state).unwrap();
                match (st, leaf.as_str()) {
                    (bloom_bitcoin_tx::BitcoinOutboxState::Pending, "confirm" | "cancel") => {
                        Ok(Entry::writable_file(leaf))
                    }
                    (_, name) if BITCOIN_OUTBOX_FILES.contains(&name) => {
                        let engine = self.bitcoin_engine(chain).ok_or_else(|| {
                            HandlerError::not_found(format!(
                                "Bitcoin engine unavailable for '{chain}'"
                            ))
                        })?;
                        let entry =
                            engine
                                .outbox()
                                .load(wallet, chain, st, id)
                                .map_err(|e| match e {
                                    bloom_bitcoin_tx::OutboxError::NotFound(_) => {
                                        HandlerError::not_found(id.clone())
                                    }
                                    other => HandlerError::backend(other.to_string()),
                                })?;
                        if entry.account_key_ref != family.key_ref {
                            return Err(HandlerError::not_found(id.clone()));
                        }
                        let path = engine.outbox().entry_dir(wallet, chain, st, id).join(leaf);
                        if !path.exists() {
                            return Err(HandlerError::not_found(leaf.clone()));
                        }
                        Ok(Entry::file(leaf))
                    }
                    _ => Err(HandlerError::not_found(rest.join("/"))),
                }
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    async fn list_account_bitcoin_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        match rest {
            [] => Ok(vec![
                Entry::file("address"),
                Entry::file("balance"),
                Entry::file("balance.raw"),
                Entry::file("balance.json"),
                Entry::dir("outbox"),
            ]),
            [dir] if dir == "outbox" => {
                let mut entries = vec![
                    outbox_readme_entry(BITCOIN_OUTBOX_README),
                    Entry::writable_file("new.tx"),
                    Entry::writable_file(SEND_TX),
                    Entry::dir("pending"),
                    Entry::dir("sent"),
                    Entry::dir("failed"),
                ];
                if let Ok(Some(target)) = self.bitcoin_latest_target(wallet, family, chain) {
                    entries.push(Entry::symlink("latest", &target));
                }
                Ok(entries)
            }
            [dir, state]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                let Some(engine) = self.bitcoin_engine(chain) else {
                    return Ok(Vec::new());
                };
                let st = bloom_bitcoin_tx::BitcoinOutboxState::parse(state).unwrap();
                let entries = engine
                    .outbox()
                    .list_entries(wallet, chain, st)
                    .map_err(|e| HandlerError::backend(e.to_string()))?;
                Ok(entries
                    .into_iter()
                    .filter(|entry| entry.account_key_ref == family.key_ref)
                    .map(|entry| Entry::dir(&entry.id))
                    .collect())
            }
            [dir, state, id]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                let engine = self.bitcoin_engine(chain).ok_or_else(|| {
                    HandlerError::not_found(format!("Bitcoin engine unavailable for '{chain}'"))
                })?;
                let st = bloom_bitcoin_tx::BitcoinOutboxState::parse(state).unwrap();
                let entry = engine
                    .outbox()
                    .load(wallet, chain, st, id)
                    .map_err(|e| match e {
                        bloom_bitcoin_tx::OutboxError::NotFound(_) => {
                            HandlerError::not_found(id.clone())
                        }
                        other => HandlerError::backend(other.to_string()),
                    })?;
                if entry.account_key_ref != family.key_ref {
                    return Err(HandlerError::not_found(id.clone()));
                }
                let dir_path = engine.outbox().entry_dir(wallet, chain, st, id);
                let mut entries = Vec::new();
                for name in BITCOIN_OUTBOX_FILES {
                    if dir_path.join(name).exists() {
                        entries.push(Entry::file(name));
                    }
                }
                if st == bloom_bitcoin_tx::BitcoinOutboxState::Pending {
                    entries.push(Entry::writable_file("confirm"));
                    entries.push(Entry::writable_file("cancel"));
                }
                Ok(entries)
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    async fn read_account_bitcoin_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        let address = family
            .address
            .as_deref()
            .ok_or_else(|| HandlerError::not_found("Bitcoin address unavailable"))?;
        match rest {
            [leaf] if leaf == "address" => Ok(format!("{address}\n").into_bytes()),
            [leaf] if matches!(leaf.as_str(), "balance" | "balance.raw" | "balance.json") => {
                let engine = self
                    .bitcoin_engine(chain)
                    .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
                let breakdown = engine
                    .balance_breakdown(wallet, chain, address)
                    .await
                    .map_err(HandlerError::backend)?;
                let spendable_sats = breakdown.spendable_sats;
                match leaf.as_str() {
                    "balance" => Ok(format!(
                        "{} BTC\n",
                        bloom_bitcoin_tx::format_btc(spendable_sats)
                    )
                    .into_bytes()),
                    "balance.raw" => Ok(format!("{spendable_sats}\n").into_bytes()),
                    "balance.json" => {
                        let mut v = serde_json::to_vec_pretty(&breakdown).map_err(err_be)?;
                        v.push(b'\n');
                        Ok(v)
                    }
                    _ => unreachable!(),
                }
            }
            [dir, leaf] if dir == "outbox" && leaf == OUTBOX_README => {
                Ok(BITCOIN_OUTBOX_README.as_bytes().to_vec())
            }
            [dir, state, id, leaf]
                if dir == "outbox"
                    && bloom_bitcoin_tx::BitcoinOutboxState::parse(state).is_some() =>
            {
                let engine = self.bitcoin_engine(chain).ok_or_else(|| {
                    HandlerError::not_found(format!("Bitcoin engine unavailable for '{chain}'"))
                })?;
                let st = bloom_bitcoin_tx::BitcoinOutboxState::parse(state).unwrap();
                let entry = engine
                    .outbox()
                    .load(wallet, chain, st, id)
                    .map_err(|e| match e {
                        bloom_bitcoin_tx::OutboxError::NotFound(_) => {
                            HandlerError::not_found(id.clone())
                        }
                        other => HandlerError::backend(other.to_string()),
                    })?;
                if entry.account_key_ref != family.key_ref {
                    return Err(HandlerError::not_found(id.clone()));
                }
                if !BITCOIN_OUTBOX_FILES.contains(&leaf.as_str()) {
                    return Err(HandlerError::not_found(leaf.clone()));
                }
                let path = engine.outbox().entry_dir(wallet, chain, st, id).join(leaf);
                let bytes =
                    std::fs::read(&path).map_err(|_| HandlerError::not_found(leaf.clone()))?;
                if leaf == bloom_bitcoin_tx::APPROVAL_CHALLENGE_FILE {
                    let challenge: serde_json::Value =
                        serde_json::from_slice(&bytes).map_err(err_be)?;
                    return self.live_approval_challenge(wallet, challenge).await;
                }
                Ok(bytes)
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn confirm_bitcoin_entry(
        &self,
        wallet: &str,
        account: u32,
        chain: &str,
        id: &str,
        entry: &bloom_bitcoin_tx::StagedBitcoinTransfer,
        engine: &Arc<bloom_bitcoin_tx::BitcoinTransferEngine>,
    ) -> Result<(), HandlerError> {
        match engine
            .confirm(wallet, chain, id)
            .await
            .map_err(HandlerError::backend)?
        {
            bloom_bitcoin_tx::BitcoinSignOutcome::ApprovalRequired {
                approval_id,
                ceremony_url,
                ceremony_expires_at_ms,
            } => {
                let outbox_path = format!("wallets/{wallet}/{account}/chains/{chain}/outbox");
                let challenge_path = engine
                    .outbox()
                    .entry_dir(
                        wallet,
                        chain,
                        bloom_bitcoin_tx::BitcoinOutboxState::Pending,
                        id,
                    )
                    .join(bloom_bitcoin_tx::APPROVAL_CHALLENGE_FILE);
                let payload = serde_json::json!({
                    "schema": "bloom.bitcoin-approval-challenge/1",
                    "action_id": id,
                    "tx_id": id,
                    "wallet": wallet,
                    "chain": chain,
                    "approval_id": approval_id.as_str(),
                    "ceremony_url": ceremony_url,
                    "expiry_ms": ceremony_expires_at_ms,
                    "destination": entry.to,
                    "amount_sats": entry.amount_sats,
                    "fee_sats": entry.fee_sats,
                    "plan_path": format!("{outbox_path}/pending/{id}/plan.md"),
                    "retry_path": format!("{outbox_path}/pending/{id}/confirm"),
                });
                let bytes = serde_json::to_vec_pretty(&payload).map_err(err_be)?;
                std::fs::write(&challenge_path, bytes).map_err(err_be)?;
                Err(approval_pending(&outbox_path, id))
            }
            bloom_bitcoin_tx::BitcoinSignOutcome::Signed { .. } => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_bitcoin_outbox(
        &self,
        wallet: &str,
        account: u32,
        chain: &str,
        family: &FamilyKey,
        rest: &[String],
        data: &[u8],
        engine: &Arc<bloom_bitcoin_tx::BitcoinTransferEngine>,
    ) -> Result<(), HandlerError> {
        self.write_permit()?;
        match rest {
            [leaf] if leaf == "new.tx" || leaf == SEND_TX => {
                let intent: bloom_bitcoin_tx::BitcoinTransferIntent = serde_json::from_slice(data)
                    .map_err(|e| {
                        HandlerError::invalid(format!("invalid Bitcoin intent JSON: {e}"))
                    })?;
                let compressed_pubkey =
                    bloom_bitcoin_tx::secp256k1_compressed_from_spki(&family.public_key)
                        .map_err(HandlerError::backend)?;
                let pin = bloom_bitcoin_tx::BitcoinAccountPin {
                    wallet: wallet.to_owned(),
                    chain: chain.to_owned(),
                    compressed_pubkey,
                    key_ref: family.key_ref.clone(),
                };
                let (staged, _plan_md) = engine
                    .stage(&pin, &intent)
                    .await
                    .map_err(HandlerError::invalid)?;
                if leaf == SEND_TX {
                    return match self
                        .confirm_bitcoin_entry(wallet, account, chain, &staged.id, &staged, engine)
                        .await
                    {
                        Ok(()) => Ok(()),
                        Err(err @ HandlerError::ApprovalPending(_)) => Err(err),
                        Err(err) => {
                            let msg = err.to_string();
                            if bloom_bitcoin_tx::is_definite_prepare_refusal(&msg) {
                                let _ = engine
                                    .fail_unapproved_pending(wallet, chain, &staged.id, &msg)
                                    .await;
                                Err(err)
                            } else {
                                Err(HandlerError::backend(format!(
                                    "{msg}; staged entry '{}' remains in pending/ (cancel via wallets/{wallet}/{account}/chains/{chain}/outbox/pending/{}/cancel)",
                                    staged.id, staged.id
                                )))
                            }
                        }
                    };
                }
                Ok(())
            }
            [state, id, leaf] if state == "pending" && (leaf == "confirm" || leaf == "cancel") => {
                let entry = engine
                    .outbox()
                    .load(
                        wallet,
                        chain,
                        bloom_bitcoin_tx::BitcoinOutboxState::Pending,
                        id,
                    )
                    .map_err(|_| HandlerError::not_found(format!("outbox/pending/{id}")))?;
                if entry.account_key_ref != family.key_ref {
                    return Err(HandlerError::not_found(format!("outbox/pending/{id}")));
                }
                let text = std::str::from_utf8(data)
                    .map_err(|_| HandlerError::invalid("non-utf8 input"))?
                    .trim();
                let lower = text.to_ascii_lowercase();
                if leaf == "cancel" {
                    if !matches!(lower.as_str(), "y" | "yes" | "cancel") {
                        return Err(HandlerError::invalid(
                            "write 'y' or 'cancel' to discard this transfer",
                        ));
                    }
                    engine
                        .cancel(wallet, chain, id)
                        .await
                        .map_err(HandlerError::backend)?;
                    return Ok(());
                }
                if matches!(lower.as_str(), "cancel" | "n" | "no") {
                    engine
                        .cancel(wallet, chain, id)
                        .await
                        .map_err(HandlerError::backend)?;
                    return Ok(());
                }
                if !matches!(lower.as_str(), "y" | "yes" | "confirm") {
                    return Err(HandlerError::invalid(
                        "write 'y' or 'confirm' to confirm, or 'cancel' to discard",
                    ));
                }
                self.confirm_bitcoin_entry(wallet, account, chain, id, &entry, engine)
                    .await
            }
            _ => Err(HandlerError::PermissionDenied),
        }
    }

    fn evm_address(family: &FamilyKey) -> Result<alloy::primitives::Address, HandlerError> {
        family
            .address
            .as_deref()
            .ok_or_else(|| HandlerError::not_found("EVM account has no Broker-projected address"))?
            .parse()
            .map_err(|error| HandlerError::backend(format!("invalid projected address: {error}")))
    }

    fn account_dir_entries(view: &AccountView) -> Vec<Entry> {
        let mut entries = vec![Entry::file("account.json"), Entry::file("holdings.json")];
        entries.extend(
            ACCOUNT_KEY_FILES
                .into_iter()
                .filter(|leaf| Self::key_file_key(view, leaf).is_some())
                .map(Entry::file),
        );
        entries.push(Entry::dir("chains"));
        entries.push(Entry::dir("sessions"));
        entries.push(Entry::writable_file(CONFIRM_BATCH));
        entries
    }

    /// What `confirm-batch` reads as: the last batch's status, or how to
    /// write one.
    fn batch_status(&self, wallet: &str, number: u32) -> Vec<u8> {
        let stored = self.batches(wallet, number).last().cloned();
        match stored {
            Some(stored) => self.batch_view(wallet, stored),
            None => CONFIRM_BATCH_HELP.as_bytes().to_vec(),
        }
    }

    /// A recorded batch status as it reads now.
    fn batch_view(&self, wallet: &str, stored: Vec<u8>) -> Vec<u8> {
        // A batch waits for the owner only while every entry is still
        // pending. Once one was cancelled or sent on its own, the rest are
        // confirmed singly again, so a later `y` asks for no more than it names.
        let Ok(mut status) = serde_json::from_slice::<serde_json::Value>(&stored) else {
            return stored;
        };
        let pending = |entry: &serde_json::Value| {
            let named = entry.as_str().and_then(|r| r.split_once(':'));
            named.is_some_and(|(chain, id)| {
                self.tx_engine
                    .outbox
                    .read_in_state(wallet, chain, id, OutboxState::Pending)
                    .is_ok()
            })
        };
        if status["status"] != "awaiting_ceremony"
            || status["entries"]
                .as_array()
                .is_some_and(|entries| entries.iter().all(pending))
        {
            return stored;
        }
        status["status"] = "ended".into();
        status["note"] = "an entry of this batch is no longer pending; confirm the others on their own or write a new batch".into();
        let mut text = serde_json::to_vec_pretty(&status).unwrap_or(stored);
        text.push(b'\n');
        text
    }

    /// The batch waiting for the owner that `entry` (`chain:id`) is part of,
    /// with its status, newest first: a batch started since does not
    /// replace it.
    fn awaited_batch_with(
        &self,
        wallet: &str,
        number: u32,
        entry: &str,
    ) -> Option<(Vec<String>, serde_json::Value)> {
        let batches = self.batches(wallet, number);
        batches.into_iter().rev().find_map(|stored| {
            let status: serde_json::Value =
                serde_json::from_slice(&self.batch_view(wallet, stored)).ok()?;
            let refs: Vec<String> = status["entries"]
                .as_array()?
                .iter()
                .filter_map(|e| e.as_str().map(str::to_owned))
                .collect();
            (status["status"] == "awaiting_ceremony" && refs.iter().any(|r| r == entry))
                .then_some((refs, status))
        })
    }

    /// `confirm-batch`: send several staged entries under one owner
    /// approval, in the order written.
    async fn write_confirm_batch(
        &self,
        wallet: &str,
        number: u32,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        let body = std::str::from_utf8(data)
            .map_err(|_| HandlerError::invalid("non-utf8 confirm-batch content"))?;
        let mut refs = Vec::new();
        if body.trim() == "y" {
            // `y` repeats the batch this file last reported.
            let last: serde_json::Value =
                serde_json::from_slice(&self.batch_status(wallet, number)).unwrap_or_default();
            let entries = last["entries"].as_array().cloned().unwrap_or_default();
            let refs: Vec<String> = entries
                .iter()
                .filter_map(|entry| entry.as_str().map(str::to_owned))
                .collect();
            // Only a batch still waiting for the owner is repeated: one that
            // was sent, failed or lost an entry is not asked for again.
            if refs.is_empty() || last["status"] != "awaiting_ceremony" {
                return Err(HandlerError::invalid(format!(
                    "no batch is waiting to repeat; {CONFIRM_BATCH_HELP}"
                )));
            }
            return self.confirm_batch_entries(wallet, number, refs).await;
        }
        for reference in body.split_whitespace() {
            match reference.split_once(':') {
                Some(_) => refs.push(reference.to_owned()),
                None => {
                    return Err(HandlerError::invalid(format!(
                        "'{reference}' is not chain:id; {CONFIRM_BATCH_HELP}"
                    )));
                }
            }
        }
        if refs.is_empty() {
            return Err(HandlerError::invalid(format!(
                "no entries to confirm; {CONFIRM_BATCH_HELP}"
            )));
        }
        self.confirm_batch_entries(wallet, number, refs).await
    }

    /// Confirm `refs` (`chain:id`, in order) under one approval and record
    /// the outcome, with the entries, as what `confirm-batch` reads as.
    async fn confirm_batch_entries(
        &self,
        wallet: &str,
        number: u32,
        refs: Vec<String>,
    ) -> Result<(), HandlerError> {
        let confirm = self.batch_confirm.read().clone().ok_or_else(|| {
            HandlerError::Unsupported("batch confirmation is not available on this Bloom".into())
        })?;
        let outcome = confirm(wallet.to_owned(), number, refs.clone(), "y".into()).await;
        let (mut status, result) = match outcome {
            Ok(status) => {
                let awaiting = status["status"] == "awaiting_ceremony";
                let path = format!("wallets/{wallet}/{number}/{CONFIRM_BATCH}");
                (
                    status,
                    if awaiting {
                        Err(HandlerError::ApprovalPending(path))
                    } else {
                        Ok(())
                    },
                )
            }
            Err(error) => (
                serde_json::json!({"status": "failed", "error": error.to_string()}),
                Err(match error {
                    bloom_tx::tx_engine::BatchConfirmError::Refused(error) => {
                        HandlerError::Refused(error)
                    }
                    bloom_tx::tx_engine::BatchConfirmError::Failed(error) => {
                        HandlerError::backend(error)
                    }
                }),
            ),
        };
        if let Some(fields) = status.as_object_mut() {
            fields.insert("entries".into(), refs.into());
        }
        let mut text = serde_json::to_vec_pretty(&status).map_err(err_be)?;
        text.push(b'\n');
        // This result replaces its batch's earlier one and becomes the
        // latest; of the rest, only batches still waiting are kept.
        // Loads a record saved before a restart, if there is one.
        self.batches(wallet, number);
        let mut results = self.batch_results.lock();
        let batches = results.entry((wallet.to_owned(), number)).or_default();
        batches.retain(|stored| {
            let stored: serde_json::Value = serde_json::from_slice(stored).unwrap_or_default();
            stored["status"] == "awaiting_ceremony" && stored["entries"] != status["entries"]
        });
        batches.push(text);
        // Kept on disk too: after a Machine restart, a batch the owner is
        // still approving must continue, not open a second approval. Saved
        // under the lock, so concurrent batches save in order.
        if let Some(file) = self.batches_file(wallet, number) {
            let saved: Vec<serde_json::Value> = batches
                .iter()
                .filter_map(|stored| serde_json::from_slice(stored).ok())
                .collect();
            if let Err(error) = serde_json::to_vec(&saved)
                .map_err(err_be)
                .and_then(|bytes| write_atomic_file(&file, &bytes))
            {
                tracing::warn!(%wallet, number, %error, "confirm_batch.record_unsaved");
            }
        }
        drop(results);
        result
    }

    /// Where an account's `confirm-batch` record is kept, beside its outbox.
    fn batches_file(&self, wallet: &str, number: u32) -> Option<std::path::PathBuf> {
        let dir = self
            .tx_engine
            .outbox
            .wallet_chain_dir(wallet, CONFIRM_BATCH)
            .ok()?;
        Some(dir.with_file_name(format!(".{CONFIRM_BATCH}-{number}.json")))
    }

    /// An account's `confirm-batch` results, oldest first, loaded from disk
    /// the first time after a restart.
    fn batches(&self, wallet: &str, number: u32) -> Vec<Vec<u8>> {
        let key = (wallet.to_owned(), number);
        if let Some(batches) = self.batch_results.lock().get(&key) {
            return batches.clone();
        }
        let loaded: Vec<Vec<u8>> = self
            .batches_file(wallet, number)
            .and_then(|file| std::fs::read(file).ok())
            .and_then(|raw| serde_json::from_slice::<Vec<serde_json::Value>>(&raw).ok())
            .unwrap_or_default()
            .iter()
            .filter_map(|status| {
                let mut text = serde_json::to_vec_pretty(status).ok()?;
                text.push(b'\n');
                Some(text)
            })
            .collect();
        self.batch_results
            .lock()
            .entry(key)
            .or_insert(loaded)
            .clone()
    }

    /// The key one of the [`ACCOUNT_KEY_FILES`] presents, or `None` when the
    /// file does not exist for this account: it names a family the account
    /// has no Broker-projected address or key for, or it is not a key file at
    /// all. For account 0 the
    /// display key is the wallet's primary key: the canonical initial EVM
    /// child, or a root key in its own family.
    fn key_file_key<'a>(view: &'a AccountView, leaf: &str) -> Option<&'a FamilyKey> {
        match leaf {
            "address.evm" | "address.evm.qr.png" | "address.evm.qr.svg" => {
                view.evm.as_ref().filter(|key| key.address.is_some())
            }
            "address.sol" | "address.sol.qr.png" | "address.sol.qr.svg" => {
                view.solana.as_ref().filter(|key| key.address.is_some())
            }
            "address.btc" | "address.btc.qr.png" | "address.btc.qr.svg" => {
                view.bitcoin.as_ref().filter(|key| key.address.is_some())
            }
            "public_key" => view
                .evm
                .as_ref()
                .or(view.solana.as_ref())
                .or(view.bitcoin.as_ref()),
            _ => None,
        }
    }

    fn read_account_key_file(view: &AccountView, leaf: &str) -> Result<Vec<u8>, HandlerError> {
        let key = Self::key_file_key(view, leaf).ok_or_else(|| {
            HandlerError::not_found(format!("account {} has no {leaf}", view.number))
        })?;
        if leaf == "public_key" {
            return Ok(format!("0x{}\n", hex::encode(&key.public_key)).into_bytes());
        }
        // An EVM address displays checksummed; a Solana address as projected.
        let (address, form) = match leaf.strip_prefix("address.evm") {
            Some(form) => (
                bloom_proto::checksum_address(&Self::evm_address(key)?),
                form,
            ),
            None => (
                key.address.clone().ok_or_else(|| {
                    HandlerError::not_found(format!("account {} has no {leaf}", view.number))
                })?,
                leaf.strip_prefix("address.sol")
                    .or_else(|| leaf.strip_prefix("address.btc"))
                    .unwrap_or(leaf),
            ),
        };
        match form {
            "" => Ok(format!("{address}\n").into_bytes()),
            ".qr.svg" => render_address_qr_svg(&address),
            ".qr.png" => render_address_qr_png(&address),
            _ => Err(HandlerError::NotAFile(leaf.to_owned())),
        }
    }

    fn account_context(wallet: &str, view: &AccountView) -> AccountPetalContext {
        AccountPetalContext {
            wallet: wallet.to_owned(),
            number: view.number,
            evm_fingerprint: view.evm.as_ref().map(|key| key.fingerprint.clone()),
            solana_fingerprint: view.solana.as_ref().map(|key| key.fingerprint.clone()),
            freshness: view.freshness,
        }
    }

    fn account_sessions(
        &self,
        wallet: &str,
        view: &AccountView,
    ) -> Result<Vec<AccountSessionEntry>, HandlerError> {
        let petals = self.account_petals.read();
        let Some(petals) = petals.as_ref() else {
            return Ok(Vec::new());
        };
        petals.sessions(&Self::account_context(wallet, view))
    }

    /// The configured EVM chain whose chain id is `id`, unless a chain is
    /// already named that.
    fn chain_name_entries(&self, view: &AccountView) -> Vec<Entry> {
        self.chain_names(view)
            .into_iter()
            .map(|name| Entry::dir(&name))
            .collect()
    }

    fn chain_names(&self, view: &AccountView) -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        if view.evm.as_ref().and_then(FamilyKey::address).is_some() {
            names.extend(self.chains.list_names());
        }
        if view.solana.as_ref().and_then(FamilyKey::address).is_some() {
            names.extend(self.solana_chain_names());
            if let Some(solana) = &self.solana {
                names.extend(solana.keys().cloned());
            }
        }
        if view.bitcoin.as_ref().and_then(FamilyKey::address).is_some() {
            names.extend(self.bitcoin_chain_names());
        }
        names
    }

    fn record_chain_holdings(
        chain: &str,
        read: ChainHoldings,
        holdings: &mut Vec<serde_json::Value>,
        errors: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        holdings.extend(read.found);
        if !read.unread.is_empty() {
            let prefix = if read.timed_out { "timed out; " } else { "" };
            let suffix = read
                .error
                .as_deref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            let message = format!("{prefix}could not read {}{suffix}", read.unread.join(", "));
            errors.insert(chain.to_owned(), message.into());
        }
    }

    fn encode_holdings_json(
        holdings: Vec<serde_json::Value>,
        errors: serde_json::Map<String, serde_json::Value>,
    ) -> Result<Vec<u8>, HandlerError> {
        serde_json::to_vec_pretty(&serde_json::json!({
            "holdings": holdings,
            "errors": errors,
        }))
        .map_err(err_be)
    }

    /// `holdings.json`: the account's non-zero native and major token
    /// balances on every chain it lists. Chains are read concurrently, each
    /// under one deadline; a chain keeps the rows it read and lists what it
    /// could not read under `errors`.
    async fn holdings_json(
        &self,
        wallet: &str,
        view: &AccountView,
    ) -> Result<Vec<u8>, HandlerError> {
        let names = self.chain_names(view);
        let deadline = tokio::time::Instant::now() + HOLDINGS_CHAIN_TIMEOUT;
        let reads = futures::future::join_all(names.iter().map(|chain| async move {
            (
                chain,
                self.chain_holdings(wallet, view, chain, deadline).await,
            )
        }))
        .await;
        let mut holdings = Vec::new();
        let mut errors = serde_json::Map::new();
        for (chain, read) in reads {
            match read {
                Ok(read) => Self::record_chain_holdings(chain, read, &mut holdings, &mut errors),
                Err(error) => {
                    errors.insert(chain.clone(), error.to_string().into());
                }
            }
        }
        Self::encode_holdings_json(holdings, errors)
    }

    /// `chains/<chain>/holdings.json`: one chain's non-zero balances, avoiding
    /// fan-out across unrelated chains when callers only need a single chain.
    async fn chain_holdings_json(
        &self,
        view: &AccountView,
        chain: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        let deadline = tokio::time::Instant::now() + HOLDINGS_CHAIN_TIMEOUT;
        let read = self.chain_holdings(view, chain, deadline).await?;
        let mut holdings = Vec::new();
        let mut errors = serde_json::Map::new();
        Self::record_chain_holdings(chain, read, &mut holdings, &mut errors);
        Self::encode_holdings_json(holdings, errors)
    }

    /// One chain's non-zero balances for `holdings.json`: the native asset
    /// (none on a chain without one) and, on EVM chains, the major tokens of
    /// `HOLDINGS_SYMBOLS`. Reads that fail or miss `deadline` are named in
    /// `unread`; completed rows are kept.
    async fn chain_holdings(
        &self,
        wallet: &str,
        view: &AccountView,
        chain: &str,
        deadline: tokio::time::Instant,
    ) -> Result<ChainHoldings, HandlerError> {
        use crate::handlers::balances::{SOL_DECIMALS, SOL_SYMBOL, amount_fields};
        use alloy::primitives::U256;
        use futures::StreamExt;
        let mut read = ChainHoldings::default();
        if self.is_solana_chain(chain) {
            let (_, account) = Self::solana_family(view, chain)?;
            match tokio::time::timeout_at(deadline, self.solana_balance(chain, &account.address))
                .await
            {
                Ok(Ok(lamports)) => read.found.push(amount_fields(
                    chain,
                    "native",
                    SOL_SYMBOL,
                    SOL_DECIMALS,
                    U256::from(lamports),
                )),
                Ok(Err(error)) => {
                    read.unread.push(SOL_SYMBOL.into());
                    read.error = Some(error.to_string());
                }
                Err(_) => {
                    read.timed_out = true;
                    read.unread.push(SOL_SYMBOL.into());
                }
            }
        } else if self.is_bitcoin_chain(chain) {
            let family = Self::bitcoin_family(view, chain)?;
            let address = family.address.as_deref().unwrap_or_default();
            let engine = self
                .bitcoin_engine(chain)
                .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
            match tokio::time::timeout_at(
                deadline,
                engine.balance_breakdown(wallet, chain, address),
            )
            .await
            {
                Ok(Ok(breakdown)) => {
                    read.found.push(amount_fields(
                        chain,
                        "native",
                        "BTC",
                        8,
                        U256::from(breakdown.spendable_sats),
                    ));
                }
                Ok(Err(err)) => return Err(HandlerError::backend(err)),
                Err(_) => {
                    read.timed_out = true;
                    read.unread.push("BTC".into());
                }
            }
        } else {
            let client = self
                .chains
                .get(chain)
                .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
            let holder = Self::evm_address(Self::evm_family(view, chain)?)?;
            let spec = client.spec();
            if spec.has_native_asset() {
                match tokio::time::timeout_at(deadline, client.balance(holder)).await {
                    Ok(Ok(native)) => read.found.push(amount_fields(
                        chain,
                        "native",
                        &spec.native_symbol,
                        spec.native_decimals,
                        native,
                    )),
                    Ok(Err(_)) => read.unread.push(spec.native_symbol.clone()),
                    Err(_) => {
                        read.timed_out = true;
                        read.unread.push(spec.native_symbol.clone());
                    }
                }
            }
            let tokens = holdings_tokens(spec.chain_id);
            if !spec.has_native_asset() && tokens.is_empty() {
                // Otherwise the chain would look checked and empty.
                return Err(HandlerError::not_found(format!(
                    "no balances checked: chain '{chain}' has no native token and no known \
                     tokens; read chains/{chain}/addresses/<address>/tokens/<token>/ by address"
                )));
            }
            let client = &client;
            let contracts: Vec<_> = tokens.iter().map(|(contract, ..)| *contract).collect();
            let mut done = vec![None; tokens.len()];
            // One Multicall3 request where the node has it. If the batch is
            // unavailable there, read tokens one by one; if the node failed or
            // throttled, send it nothing more.
            let batch = if contracts.is_empty() {
                Ok(Ok(Some(Vec::new())))
            } else {
                tokio::time::timeout_at(
                    deadline,
                    client.token_balances_by_multicall(holder, &contracts),
                )
                .await
            };
            match batch {
                Ok(Ok(Some(balances))) => {
                    for (slot, balance) in done.iter_mut().zip(balances) {
                        *slot = Some(balance);
                    }
                }
                Ok(Ok(None)) => {
                    // Owned (index, contract) pairs keep the futures free of
                    // borrowed closure arguments, which async-trait's Send
                    // bound rejects. `buffer_unordered` runs at most
                    // HOLDINGS_CONCURRENCY and yields each read as it
                    // finishes, so a slow token does not hide later ones.
                    let reads =
                        contracts
                            .into_iter()
                            .enumerate()
                            .map(|(index, contract)| async move {
                                (index, client.erc20_balance(contract, holder).await)
                            });
                    let mut balances =
                        futures::stream::iter(reads).buffer_unordered(HOLDINGS_CONCURRENCY);
                    loop {
                        let Ok(next) = tokio::time::timeout_at(deadline, balances.next()).await
                        else {
                            read.timed_out = true;
                            break;
                        };
                        let Some((index, balance)) = next else { break };
                        match balance {
                            Ok(balance) => done[index] = Some(balance),
                            // The node failed or throttled: stop asking it.
                            Err(_) => break,
                        }
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => read.timed_out = true,
            }
            for ((contract, symbol, decimals), balance) in tokens.iter().zip(done) {
                match balance {
                    Some(Some(raw)) => {
                        let mut held = amount_fields(chain, "erc20", symbol, *decimals, raw);
                        held["address"] = bloom_proto::checksum_address(contract).into();
                        read.found.push(held);
                    }
                    _ => read.unread.push(symbol.clone()),
                }
            }
        }
        read.found.retain(|held| held["raw"] != "0");
        Ok(read)
    }

    /// Fence batch confirmation to the selected account, as single-item
    /// controls do, and refuse an entry its Petal must confirm.
    pub async fn require_outbox_account(
        &self,
        wallet: &str,
        number: u32,
        chain: &str,
        id: &str,
    ) -> Result<(), HandlerError> {
        let view = self.account_view(wallet, number).await?;
        let from = Self::evm_address(Self::evm_family(&view, chain)?)?;
        // Batch retries also reconcile already-sent children.
        let entry = self
            .tx_engine
            .outbox
            .read(wallet, chain, id)
            .map_err(super::outbox_err)?;
        if !entry.staged.from.eq_ignore_ascii_case(&from.to_string()) {
            return Err(HandlerError::not_found(format!(
                "account {number}/outbox/{id}"
            )));
        }
        self.require_direct_confirm_allowed(wallet, number, chain, id)
    }

    pub(super) async fn lookup_account(
        &self,
        wallet: &str,
        number: u32,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        let view = self.account_view_navigation(wallet, number).await?;
        match rest {
            [] => Ok(Entry::dir(&number.to_string())),
            [dir] if dir == "sessions" => Ok(Entry::dir("sessions")),
            [dir, sessions_rest @ ..] if dir == "sessions" => {
                let sessions = self.account_sessions(wallet, &view)?;
                Self::lookup_account_session(&sessions, sessions_rest)
            }
            [leaf]
                if leaf == "account.json"
                    || leaf == "holdings.json"
                    || Self::key_file_key(&view, leaf).is_some() =>
            {
                Ok(Entry::file(leaf))
            }
            [leaf] if leaf == CONFIRM_BATCH => Ok(Entry::writable_file(CONFIRM_BATCH)
                .with_size(self.batch_status(wallet, number).len() as u64)),
            [dir] if dir == "chains" => Ok(Entry::dir("chains")),
            // A chain is also reachable by its numeric id (`chains/1`), as a
            // link to its name: requests usually give the id.
            [dir, id] if dir == "chains" && self.chains.named_by_id(id).is_some() => Ok(
                Entry::symlink(id, &self.chains.named_by_id(id).unwrap_or_default()),
            ),
            [dir, chain, chain_rest @ ..] if dir == "chains" => {
                if self.is_solana_chain(chain) {
                    let (family, _) = Self::solana_family(&view, chain)?;
                    return self
                        .lookup_account_solana_chain(wallet, family, chain, chain_rest)
                        .await;
                }
                if self.is_bitcoin_chain(chain) {
                    let family = Self::bitcoin_family(&view, chain)?;
                    return self
                        .lookup_account_bitcoin_chain(wallet, family, chain, chain_rest)
                        .await;
                }
                let family = Self::evm_family(&view, chain)?;
                self.lookup_account_evm_chain(wallet, family, chain, chain_rest)
                    .await
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    pub(super) async fn read_account(
        &self,
        wallet: &str,
        number: u32,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        // The Petal router consumes account.json as an authorization context
        // even for guest writes and side-effecting reads. Keep that document
        // on the live authority path; only ordinary navigation uses the
        // bounded snapshot.
        let view = if rest == ["account.json"] {
            self.account_view(wallet, number).await?
        } else {
            self.account_view_navigation(wallet, number).await?
        };
        match rest {
            [leaf] if leaf == "account.json" => self.account_json(wallet, &view),
            [leaf] if leaf == "holdings.json" => self.holdings_json(wallet, &view).await,
            [leaf] if leaf == CONFIRM_BATCH => Ok(self.batch_status(wallet, number)),
            [leaf] if ACCOUNT_KEY_FILES.contains(&leaf.as_str()) => {
                Self::read_account_key_file(&view, leaf)
            }
            [dir, mount, slot, leaf] if dir == "sessions" && leaf == "session.json" => {
                let sessions = self.account_sessions(wallet, &view)?;
                sessions
                    .iter()
                    .find(|session| session.petal_mount == *mount && session.key_slot == *slot)
                    .map(|session| session.document.clone())
                    .ok_or_else(|| HandlerError::not_found(rest.join("/")))
            }
            [dir, chain, leaf] if dir == "chains" && leaf == "holdings.json" => {
                self.chain_holdings_json(&view, chain).await
            }
            [dir, chain, chain_rest @ ..] if dir == "chains" => {
                if self.is_solana_chain(chain) {
                    let (family, account) = Self::solana_family(&view, chain)?;
                    return self
                        .read_account_solana_chain(wallet, family, &account, chain, chain_rest)
                        .await;
                }
                if self.is_bitcoin_chain(chain) {
                    let family = Self::bitcoin_family(&view, chain)?;
                    return self
                        .read_account_bitcoin_chain(wallet, family, chain, chain_rest)
                        .await;
                }
                let family = Self::evm_family(&view, chain)?;
                self.read_account_evm_chain(wallet, number, family, chain, chain_rest)
                    .await
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    pub(super) async fn list_account(
        &self,
        wallet: &str,
        number: u32,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        let view = self.account_view_navigation(wallet, number).await?;
        match rest {
            [] => Ok(Self::account_dir_entries(&view)),
            [dir] if dir == "sessions" => {
                let sessions = self.account_sessions(wallet, &view)?;
                let mounts: std::collections::BTreeSet<&str> = sessions
                    .iter()
                    .map(|session| session.petal_mount.as_str())
                    .collect();
                Ok(mounts.into_iter().map(Entry::dir).collect())
            }
            [dir, mount] if dir == "sessions" => {
                let sessions = self.account_sessions(wallet, &view)?;
                let slots: std::collections::BTreeSet<&str> = sessions
                    .iter()
                    .filter(|session| session.petal_mount == *mount)
                    .map(|session| session.key_slot.as_str())
                    .collect();
                if slots.is_empty() {
                    return Err(HandlerError::not_found(rest.join("/")));
                }
                Ok(slots.into_iter().map(Entry::dir).collect())
            }
            [dir, mount, slot] if dir == "sessions" => {
                let sessions = self.account_sessions(wallet, &view)?;
                Self::lookup_account_session(&sessions, &[mount.clone(), slot.clone()])?;
                let mut entries = vec![Entry::file("session.json")];
                if sessions.iter().any(|session| {
                    session.petal_mount == *mount && session.key_slot == *slot && session.stoppable
                }) {
                    entries.push(Entry::writable_file("stop"));
                }
                Ok(entries)
            }
            [dir] if dir == "chains" => Ok(self.chain_name_entries(&view)),
            [dir, chain, chain_rest @ ..] if dir == "chains" => {
                if self.is_solana_chain(chain) {
                    let (family, _) = Self::solana_family(&view, chain)?;
                    return self
                        .list_account_solana_chain(wallet, family, chain, chain_rest)
                        .await;
                }
                if self.is_bitcoin_chain(chain) {
                    let family = Self::bitcoin_family(&view, chain)?;
                    return self
                        .list_account_bitcoin_chain(wallet, family, chain, chain_rest)
                        .await;
                }
                let family = Self::evm_family(&view, chain)?;
                self.list_account_evm_chain(wallet, family, chain, chain_rest)
                    .await
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    /// Writes under `<n>/chains/<c>/outbox/`: the wallet's outbox surface
    /// with the sender fixed to this account's key for the chain's family.
    /// Policy stays wallet-wide, so the same advisory policy applies.
    pub(super) async fn write_account(
        &self,
        wallet: &str,
        number: u32,
        rest: &[String],
        data: &[u8],
    ) -> Result<(), HandlerError> {
        // Unsigned construction can use an authenticated cached account while
        // Broker is unavailable. Every other write still resolves live authority.
        let unsigned_stage = matches!(rest, [dir, _, sub, leaf]
            if dir == "chains" && sub == "outbox" && leaf == "new.tx");
        let view = if unsigned_stage {
            self.account_view_navigation(wallet, number).await?
        } else {
            self.account_view(wallet, number).await?
        };
        if let [leaf] = rest
            && leaf == CONFIRM_BATCH
        {
            return self.write_confirm_batch(wallet, number, data).await;
        }
        if let [dir, mount, slot, leaf] = rest
            && dir == "sessions"
            && leaf == "stop"
        {
            let content = std::str::from_utf8(data)
                .map_err(|_| HandlerError::invalid("non-utf8 stop content"))?;
            if content.trim().is_empty() {
                return Err(HandlerError::invalid(
                    "stop requires non-empty content (e.g. 'y')",
                ));
            }
            let petals = {
                let guard = self.account_petals.read();
                guard.as_ref().cloned().ok_or_else(|| {
                    HandlerError::not_found("account session runtime is unavailable")
                })?
            };
            return petals
                .stop_session(&Self::account_context(wallet, &view), mount, slot)
                .await;
        }
        let [dir, chain, sub, chain_rest @ ..] = rest else {
            return Err(HandlerError::PermissionDenied);
        };
        if dir != "chains" || sub != "outbox" {
            return Err(HandlerError::PermissionDenied);
        }
        if self.is_solana_chain(chain) {
            let (family, _) = Self::solana_family(&view, chain)?;
            let engine = self.solana_engine(chain).ok_or_else(|| {
                HandlerError::not_found(format!(
                    "chain '{chain}' is configured for reads only; staging is unavailable"
                ))
            })?;
            return self
                .write_solana_outbox(
                    wallet,
                    chain,
                    chain_rest,
                    data,
                    &engine,
                    Self::solana_sender(family),
                    number,
                )
                .await;
        }
        if self.is_bitcoin_chain(chain) {
            let family = Self::bitcoin_family(&view, chain)?;
            let engine = self.bitcoin_engine(chain).ok_or_else(|| {
                HandlerError::not_found(format!(
                    "chain '{chain}' is configured for reads only; staging is unavailable"
                ))
            })?;
            return self
                .write_bitcoin_outbox(wallet, number, chain, family, chain_rest, data, &engine)
                .await;
        }
        let family = Self::evm_family(&view, chain)?;
        let from = Self::evm_address(family)?;
        // A body fingerprint that names a different account is an error,
        // symmetric with the Solana outbox: the path fixes the sender. Every
        // body of a `send.tx` batch is checked before any is staged.
        if chain_rest == ["new.tx"] || chain_rest == [SEND_TX] {
            let text = String::from_utf8_lossy(data);
            for body in bloom_tx::intent_parser::bodies(&text) {
                if let Ok(body) = serde_json::from_str::<serde_json::Value>(body)
                    && let Some(named) = body.get("account_fingerprint").and_then(|v| v.as_str())
                    && !family
                        .fingerprint
                        .to_ascii_lowercase()
                        .starts_with(&named.to_ascii_lowercase())
                {
                    return Err(HandlerError::invalid(format!(
                        "intent names account {named}, but this path stages from {}; nothing was staged",
                        family.fingerprint
                    )));
                }
            }
        }
        let projection = if unsigned_stage {
            self.wallet_projection_navigation(wallet).await?
        } else {
            self.wallet_projection(wallet).await?
        };
        // The numeric-chain opt-in has to be read here, not only on the
        // `bloom deploy` RPC path. This is the outbox the docs tell an agent
        // to stage through, and `advisory_evm_policy` always returns a
        // non-empty recipient allowlist -- the canonical destinations, or a
        // fail-closed sentinel when none match the chain name. A contract
        // creation has no recipient to satisfy one, so every `kind: "deploy"`
        // staged here carried a hard policy violation and was refused at
        // confirm, no matter what policy the owner had approved.
        let chain_id = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::invalid(format!("chain '{chain}' is not configured")))?
            .spec()
            .chain_id;
        let policy =
            crate::advisory_exact_evm_policy(&projection, chain, chain_id).map_err(err_be)?;
        // An entry that already left `pending` (its batch was sent, say) is
        // reported where it now is, so the caller reads the result instead
        // of guessing what a bare "not found" means. A broadcast entry is
        // still cancelled through `pending/<id>/cancel` (`bloom wallet cancel`).
        if let [state, id, control] = chain_rest
            && state == "pending"
            && EVM_PENDING_CONTROLS.contains(&control.as_str())
            && let Some(now) = ["sent", "failed"].into_iter().find(|now| {
                !(control == "cancel" && *now == "sent")
                    && self
                        .evm_outbox_entry(wallet, family, chain, now, id)
                        .is_ok()
            })
        {
            return Err(HandlerError::not_found(format!(
                "pending/{id}: it is no longer pending; its result is in `{now}/{id}/`"
            )));
        }
        // An entry asked for as part of a batch is confirmed with its batch:
        // `latest/confirm` continues whatever `send.tx` started.
        if let [state, id, control] = chain_rest
            && state == "pending"
            && control == "confirm"
            && data.trim_ascii() == b"y"
            && let Some((refs, _)) =
                self.awaited_batch_with(wallet, number, &format!("{chain}:{id}"))
        {
            return self.confirm_batch_entries(wallet, number, refs).await;
        }
        // `cancel` discards the whole batch: an entry left behind would hold
        // its nonce and block whatever is staged next.
        if let [state, id, control] = chain_rest
            && state == "pending"
            && control == "confirm"
            && data.trim_ascii().eq_ignore_ascii_case(b"cancel")
            && let Some((refs, _)) =
                self.awaited_batch_with(wallet, number, &format!("{chain}:{id}"))
        {
            // A batch may span chains: each entry is cancelled at its own
            // outbox, under that chain's policy.
            let mut left = Vec::new();
            for (entry_chain, entry) in refs.iter().filter_map(|r| r.split_once(':')) {
                let cancel = ["pending".to_owned(), entry.to_owned(), "confirm".to_owned()];
                let Some(client) = self.chains.get(entry_chain) else {
                    left.push(format!("{entry_chain}:{entry}"));
                    continue;
                };
                let still_pending = self
                    .tx_engine
                    .outbox
                    .read_in_state(wallet, entry_chain, entry, OutboxState::Pending)
                    .is_ok();
                if !still_pending {
                    continue;
                }
                let other;
                let policy = if entry_chain == chain {
                    &policy
                } else {
                    other = crate::advisory_exact_evm_policy(
                        &projection,
                        entry_chain,
                        client.spec().chain_id,
                    )
                    .map_err(err_be)?;
                    &other
                };
                self.write_outbox_from(
                    wallet,
                    entry_chain,
                    from,
                    policy,
                    &cancel,
                    b"cancel",
                    number,
                )
                .await?;
            }
            let batch_refs: Vec<(&str, &str)> =
                refs.iter().filter_map(|r| r.split_once(':')).collect();
            if !batch_refs.is_empty() {
                self.tx_engine
                    .cancel_batch_ceremony(wallet, &batch_refs)
                    .await;
            }
            if !left.is_empty() {
                return Err(HandlerError::invalid(format!(
                    "the rest of this batch was cancelled; {} are not on an EVM chain here: cancel each at its own outbox",
                    left.join(", ")
                )));
            }
            return Ok(());
        }
        if let [control] = chain_rest
            && EVM_PENDING_CONTROLS.contains(&control.as_str())
        {
            return Err(HandlerError::invalid(format!(
                "`{control}` belongs to an entry: write `latest/{control}` or `pending/<id>/{control}`"
            )));
        }
        if chain_rest == [SEND_TX] {
            return self
                .stage_and_confirm(wallet, chain, from, &policy, data, number)
                .await;
        }
        self.write_outbox_from(wallet, chain, from, &policy, chain_rest, data, number)
            .await
    }

    /// `outbox/send.tx`: stage the body and confirm it in the same write, as
    /// `bloom wallet stage --confirm` does. The owner is asked at once (the
    /// write is denied with the entry's challenge), or the entry is sent when
    /// no approval is needed.
    async fn stage_and_confirm(
        &self,
        wallet: &str,
        chain: &str,
        from: alloy::primitives::Address,
        policy: &Policy,
        data: &[u8],
        number: u32,
    ) -> Result<(), HandlerError> {
        let text = std::str::from_utf8(data)
            .map_err(|_| HandlerError::invalid("non-utf8 outbox content"))?;
        let bodies = bloom_tx::intent_parser::bodies(text);
        let mut staged: Vec<String> = Vec::new();
        // Every body is checked before any is staged, so a mistake in a
        // later line leaves nothing behind for a retry to duplicate.
        let max = bloom_tx::tx_engine::MAX_BATCH_CHILDREN;
        if bodies.len() > max {
            return Err(HandlerError::invalid(format!(
                "{} transactions, but one approval covers at most {max}; nothing was staged",
                bodies.len()
            )));
        }
        if bodies.len() > 1 {
            bloom_tx::intent_parser::validate_batch(&bodies)
                .map_err(|e| HandlerError::invalid(format!("{e}; nothing was staged")))?;
        }
        for (n, body) in bodies.iter().enumerate() {
            match self.stage_from(wallet, chain, from, policy, body).await {
                Ok(id) => staged.push(id),
                // A body the chain or policy refused: discard the ones
                // before it, which were only ever meant to go together. The
                // error names the line, so the fix is made to that one.
                Err(error) => {
                    let error = if bodies.len() > 1 {
                        reworded(error, |m| {
                            format!("line {} of {}: {m}", n + 1, bodies.len())
                        })
                    } else {
                        error
                    };
                    return Err(self
                        .discard_staged(wallet, chain, from, policy, &staged, number, error)
                        .await);
                }
            }
        }
        if let [id] = staged.as_slice() {
            let confirm = ["pending".to_owned(), id.clone(), "confirm".to_owned()];
            // One that failed (not one waiting for the owner) is discarded,
            // so a corrected retry is not blocked behind its nonce.
            return match self
                .write_outbox_from(wallet, chain, from, policy, &confirm, b"y", number)
                .await
            {
                Err(error @ (HandlerError::Invalid(_) | HandlerError::Backend(_))) => Err(self
                    .discard_staged(wallet, chain, from, policy, &staged, number, error)
                    .await),
                result => result,
            };
        }
        // Several bodies go under one approval, in the order written. A
        // batch that failed (not one waiting for the owner) is discarded too.
        let refs = staged.iter().map(|id| format!("{chain}:{id}")).collect();
        match self.confirm_batch_entries(wallet, number, refs).await {
            Err(error) if !matches!(error, HandlerError::ApprovalPending(_)) => Err(self
                .discard_staged(wallet, chain, from, policy, &staged, number, error)
                .await),
            result => result,
        }
    }

    /// Discard the still-pending, provably unsigned entries of a `send.tx`
    /// that failed with `error`, and name any left behind. An entry that may
    /// have been signed is refused by the discard and stays put.
    #[allow(clippy::too_many_arguments)]
    async fn discard_staged(
        &self,
        wallet: &str,
        chain: &str,
        from: alloy::primitives::Address,
        policy: &Policy,
        staged: &[String],
        number: u32,
        error: HandlerError,
    ) -> HandlerError {
        let mut left = Vec::new();
        let mut all_discarded = true;
        for id in staged {
            let cancel = ["pending".to_owned(), id.clone(), "confirm".to_owned()];
            let discarded = self
                .write_outbox_from(wallet, chain, from, policy, &cancel, b"cancel", number)
                .await;
            let pending = self
                .tx_engine
                .outbox
                .read_in_state(wallet, chain, id, OutboxState::Pending)
                .is_ok();
            all_discarded &= discarded.is_ok();
            if discarded.is_err() && pending {
                left.push(format!("pending/{id}"));
            }
        }
        if left.is_empty() {
            let discarded = all_discarded && !staged.is_empty();
            return if discarded {
                reworded(error, |m| format!("{m}; nothing was staged"))
            } else {
                error
            };
        }
        HandlerError::backend(format!(
            "{error}; still staged, cancel before retrying: {}",
            left.join(", ")
        ))
    }

    pub(super) fn solana_sender(family: &FamilyKey) -> SolanaSender<'_> {
        SolanaSender {
            fingerprint: &family.fingerprint,
            address: family.address(),
        }
    }

    /// The EVM key account `number` stages and confirms from on `chain`.
    pub(super) async fn account_evm_family(
        &self,
        wallet: &str,
        number: u32,
        chain: &str,
    ) -> Result<FamilyKey, HandlerError> {
        let view = self.account_view(wallet, number).await?;
        Self::evm_family(&view, chain).cloned()
    }

    /// Whether an EVM entry's staged sender is this account's key.
    fn evm_entry_belongs(family: &FamilyKey, from: &str) -> bool {
        family
            .address()
            .is_some_and(|address| from.eq_ignore_ascii_case(address))
    }

    // ----- EVM -----

    async fn lookup_account_evm_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
        if let [leaf] = rest {
            crate::handlers::balances::require_native_asset(client.spec(), leaf)?;
        }
        match rest {
            [] => Ok(Entry::dir(chain)),
            [leaf]
                if matches!(
                    leaf.as_str(),
                    "balance" | "balance.raw" | "balance.json" | "nonce"
                ) || (leaf == "holdings.json" && has_evm_chain_holdings(client.spec()))
                    || EVM_MEMPOOL_LEAVES.contains(&leaf.as_str()) =>
            {
                Ok(Entry::file(leaf))
            }
            [dir] if dir == "outbox" => Ok(Entry::dir("outbox")),
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.evm_outbox_lookup(wallet, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    async fn read_account_evm_chain(
        &self,
        wallet: &str,
        number: u32,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
        let address = Self::evm_address(family)?;
        if let [leaf] = rest {
            crate::handlers::balances::require_native_asset(client.spec(), leaf)?;
        }
        match rest {
            [leaf] if leaf == "balance" => {
                let balance = client.balance(address).await.map_err(err_be)?;
                let spec = client.spec();
                Ok(crate::handlers::balances::display_line(
                    balance,
                    spec.native_decimals,
                    &spec.native_symbol,
                ))
            }
            [leaf] if leaf == "balance.raw" => {
                let balance = client.balance(address).await.map_err(err_be)?;
                Ok(crate::handlers::balances::raw_line(balance))
            }
            [leaf] if leaf == "balance.json" => {
                let balance = client.balance(address).await.map_err(err_be)?;
                let spec = client.spec();
                Ok(crate::handlers::balances::balance_json(
                    chain,
                    "native",
                    None,
                    &spec.native_symbol,
                    spec.native_decimals,
                    balance,
                ))
            }
            [leaf] if leaf == "nonce" => {
                let nonce = client.nonce(address).await.map_err(err_be)?;
                Ok(format!("{nonce}\n").into_bytes())
            }
            [leaf] if leaf == "pending_external.jsonl" => {
                self.evm_pending_external(wallet, family, chain, address)
            }
            [leaf] if leaf == "nonce_conflicts.json" => {
                self.evm_nonce_conflicts(wallet, family, chain, address)
            }
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.evm_outbox_read(wallet, number, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    async fn list_account_evm_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        let client = self
            .chains
            .get(chain)
            .ok_or_else(|| HandlerError::not_found(format!("chain '{chain}'")))?;
        match rest {
            [] => {
                let mut entries: Vec<Entry> =
                    crate::handlers::balances::native_balance_leaves(client.spec())
                        .iter()
                        .map(|leaf| Entry::file(leaf))
                        .collect();
                if has_evm_chain_holdings(client.spec()) {
                    entries.push(Entry::file("holdings.json"));
                }
                entries.extend(
                    ["nonce", "pending_external.jsonl", "nonce_conflicts.json"]
                        .into_iter()
                        .map(Entry::file),
                );
                entries.push(Entry::dir("outbox"));
                Ok(entries)
            }
            [dir] if dir == "outbox" => self.evm_outbox_list(wallet, family, chain, &[]).await,
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.evm_outbox_list(wallet, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    /// `<n>/chains/<chain>/outbox/` for an EVM chain, fenced to the entries
    /// `family` staged: artifact opens are NOFOLLOW, the entry listing
    /// filters the writable control names out of the regular files, and
    /// unreadable entries are skipped.
    async fn evm_outbox_lookup(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        match rest {
            [] => Ok(Entry::dir("outbox")),
            [leaf] if leaf == OUTBOX_README => Ok(outbox_readme_entry(EVM_OUTBOX_README)),
            [leaf] if leaf == "new.tx" => Ok(Entry::writable_file("new.tx")),
            [leaf] if leaf == SEND_TX => Ok(Entry::writable_file(SEND_TX)),
            [leaf] if leaf == "latest" => {
                let target = self
                    .evm_latest_target(wallet, family, chain)?
                    .ok_or_else(|| HandlerError::not_found("outbox/latest"))?;
                Ok(Entry::symlink("latest", &target))
            }
            [state] => {
                parse_state_seg(state)?;
                Ok(Entry::dir(state))
            }
            [state, id] => {
                let entry = self.evm_outbox_entry(wallet, family, chain, state, id)?;
                Ok(Entry::dir(id).with_modified_ms(entry.staged.created_ms))
            }
            [state, id, fname] => {
                let entry = self.evm_outbox_entry(wallet, family, chain, state, id)?;
                if entry.state == OutboxState::Pending
                    && EVM_PENDING_CONTROLS.contains(&fname.as_str())
                {
                    return Ok(
                        Entry::writable_file(fname).with_modified_ms(entry.staged.created_ms)
                    );
                }
                if fname == APPROVAL_CHALLENGE {
                    return evm_signing_state(&entry)
                        .map(|_| Entry::file(fname))
                        .ok_or_else(|| HandlerError::not_found(rest.join("/")));
                }
                if is_private_evm_outbox_artifact(fname) {
                    return Err(HandlerError::not_found(rest.join("/")));
                }
                open_regular_outbox_artifact(&entry.dir, fname)?;
                Ok(Entry::file(fname).with_modified_ms(entry.staged.created_ms))
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    async fn evm_outbox_read(
        &self,
        wallet: &str,
        number: u32,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        match rest {
            [leaf] if leaf == OUTBOX_README || leaf == "new.tx" || leaf == SEND_TX => {
                Ok(EVM_OUTBOX_README.as_bytes().to_vec())
            }
            [state, id, fname] => {
                let entry = self.evm_outbox_entry(wallet, family, chain, state, id)?;
                if fname == APPROVAL_CHALLENGE {
                    let signing = evm_signing_state(&entry)
                        .ok_or_else(|| HandlerError::not_found(rest.join("/")))?;
                    let outbox = format!("wallets/{wallet}/{number}/chains/{chain}/outbox");
                    let challenge = evm_approval_challenge(&entry, &signing, &outbox, &|petal| {
                        self.installed_petal_package(petal)
                    })?;
                    return self.live_approval_challenge(wallet, challenge).await;
                }
                if is_private_evm_outbox_artifact(fname) {
                    return Err(HandlerError::not_found(rest.join("/")));
                }
                let mut file = open_regular_outbox_artifact(&entry.dir, fname)?;
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut file, &mut bytes)?;
                // The stored plan says to write this entry's `confirm`, which
                // refuses an entry its Petal must confirm.
                let petal = (fname == "plan.md")
                    .then(|| self.confirming_petal(&entry))
                    .flatten();
                if let Some((petal, can_confirm)) = &petal {
                    let section = b"\n## Confirm\n";
                    if let Some(at) = bytes.windows(section.len()).position(|w| w == section) {
                        bytes.truncate(at + 1);
                    }
                    let control = format!(
                        "wallets/{wallet}/{number}/chains/{chain}/outbox/pending/{id}/confirm"
                    );
                    bytes.extend_from_slice(
                        format!(
                            "\n## Confirm\n\n{}\n",
                            crate::handlers::outbox::confirm_through(petal, *can_confirm, &control)
                        )
                        .as_bytes(),
                    );
                }
                // A write can only fail with an error code on a mount, so the
                // plan says where the owner approves once they were asked.
                let mut link = None;
                if let (true, Some(signing)) = (fname == "plan.md", evm_signing_state(&entry)) {
                    let outbox = format!("wallets/{wallet}/{number}/chains/{chain}/outbox");
                    // Best effort: the plan stays readable when the
                    // approval's state cannot be fetched.
                    let challenge = evm_approval_challenge(&entry, &signing, &outbox, &|petal| {
                        self.installed_petal_package(petal)
                    });
                    if let Ok(challenge) = challenge
                        && let Ok(live) = self.live_approval_challenge(wallet, challenge).await
                        && let Ok(live) = serde_json::from_slice::<serde_json::Value>(&live)
                    {
                        link = live["ceremony_url"].as_str().map(str::to_owned);
                    }
                }
                // An entry asked for with others is sent with them.
                if state == "pending"
                    && let Some((refs, status)) =
                        self.awaited_batch_with(wallet, number, &format!("{chain}:{id}"))
                    && refs.len() > 1
                    && fname == "plan.md"
                {
                    let ids: Vec<&str> = refs
                        .iter()
                        .map(|r| r.split_once(':').map_or(r.as_str(), |(_, id)| id))
                        .collect();
                    bytes.extend_from_slice(
                        format!(
                            "\n## Approval\n\nThis is one of {} entries the owner was asked to approve together, sent in this order: {}. Each has its own `pending/<id>/plan.md`.\nLink: {}\nWrite `y` to `confirm`: it sends them all once the owner has approved.\n",
                            ids.len(),
                            ids.join(", "),
                            status["ceremony_url"].as_str().unwrap_or_default(),
                        )
                        .as_bytes(),
                    );
                } else if let Some(link) = link {
                    let retry = match &petal {
                        Some((petal, _)) => format!(
                            "Once they have approved, confirm again {}.",
                            crate::handlers::outbox::through_staging_petal(petal)
                        ),
                        None => {
                            "Write `y` to `confirm` again: it sends once they have approved.".into()
                        }
                    };
                    bytes.extend_from_slice(
                        format!("\n## Approval\n\nThe owner was asked: {link}\n{retry}\n")
                            .as_bytes(),
                    );
                }
                Ok(bytes)
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    async fn evm_outbox_list(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        match rest {
            [] => {
                let mut entries = vec![
                    outbox_readme_entry(EVM_OUTBOX_README),
                    Entry::writable_file("new.tx"),
                    Entry::writable_file(SEND_TX),
                    Entry::dir("pending"),
                    Entry::dir("sent"),
                    Entry::dir("failed"),
                ];
                // `latest` is the advertised atomic identity of the newest
                // staged intent; an unreadable candidate surfaces here
                // instead of silently pointing at an older transfer.
                if let Some(target) = self.evm_latest_target(wallet, family, chain)? {
                    entries.push(Entry::symlink("latest", &target));
                }
                Ok(entries)
            }
            [state] => {
                let st = parse_state_seg(state)?;
                let ids = self
                    .tx_engine
                    .outbox
                    .list(wallet, chain, st)
                    .map_err(err_be)?;
                let mut entries = Vec::new();
                for id in ids {
                    // Ownership of an unreadable entry cannot be proven, so
                    // it is excluded.
                    let Ok(entry) = self.tx_engine.outbox.read_in_state(wallet, chain, &id, st)
                    else {
                        continue;
                    };
                    if !Self::evm_entry_belongs(family, &entry.staged.from) {
                        continue;
                    }
                    entries.push(Entry::dir(&id).with_modified_ms(entry.staged.created_ms));
                }
                Ok(entries)
            }
            [state, id] => {
                let entry = self.evm_outbox_entry(wallet, family, chain, state, id)?;
                let mut out = Vec::new();
                if let Ok(read_dir) = std::fs::read_dir(&entry.dir) {
                    for item in read_dir.flatten() {
                        if let Some(name) = item.file_name().to_str()
                            && item.file_type().map(|t| t.is_file()).unwrap_or(false)
                            && !EVM_PENDING_CONTROLS.contains(&name)
                            && !is_private_evm_outbox_artifact(name)
                            && name != APPROVAL_CHALLENGE
                        {
                            out.push(Entry::file(name));
                        }
                    }
                }
                if evm_signing_state(&entry).is_some() {
                    out.push(Entry::file(APPROVAL_CHALLENGE));
                }
                if entry.state == OutboxState::Pending {
                    for control in EVM_PENDING_CONTROLS {
                        out.push(Entry::writable_file(control));
                    }
                }
                Ok(out)
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    /// The outbox entry at `state/id`, visible only when `family` is its
    /// staged sender. Another account's entry is not found here, never
    /// exposed.
    fn evm_outbox_entry(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        state: &str,
        id: &str,
    ) -> Result<bloom_tx::outbox::OutboxEntry, HandlerError> {
        let st = parse_state_seg(state)?;
        let entry = self
            .tx_engine
            .outbox
            .read_in_state(wallet, chain, id, st)
            .map_err(outbox_err)?;
        if !Self::evm_entry_belongs(family, &entry.staged.from) {
            return Err(HandlerError::not_found(format!("outbox/{state}/{id}")));
        }
        Ok(entry)
    }

    /// The newest pending entry `family` staged. The fence applies
    /// before the newest entry is chosen, so another account's pending
    /// transfer never pulls `latest`. A read failure surfaces as `Err` —
    /// `latest` is the advertised atomic identity of the newest staged
    /// intent, so silently falling back to an older transfer would lie —
    /// while no visible candidate at all is simply `Ok(None)`. An entry that
    /// left `pending` between listing and reading is no longer a candidate.
    fn evm_latest_target(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
    ) -> Result<Option<String>, HandlerError> {
        let ids = self
            .tx_engine
            .outbox
            .list(wallet, chain, OutboxState::Pending)
            .map_err(err_be)?;
        let mut pending = Vec::new();
        for id in ids {
            let entry =
                match self
                    .tx_engine
                    .outbox
                    .read_in_state(wallet, chain, &id, OutboxState::Pending)
                {
                    Ok(entry) => entry,
                    // Moved to `sent`/`failed` (a rename) or removed after the
                    // listing: no longer a pending candidate.
                    Err(
                        bloom_tx::outbox::OutboxError::NotFound(_)
                        | bloom_tx::outbox::OutboxError::StateMismatch { .. },
                    ) => continue,
                    Err(error) => return Err(err_be(error)),
                };
            if !Self::evm_entry_belongs(family, &entry.staged.from) {
                continue;
            }
            pending.push((entry.staged.created_ms, id));
        }
        // Once the entry staged last is sent or refused, `latest` follows it,
        // so the path a caller staged and confirmed through still leads to
        // the receipt. Entries are ordered by staging time: the id counter
        // restarts with the Machine, so an id alone does not say which is newer.
        let mut done: Option<(u128, String)> = None;
        for state in [OutboxState::Sent, OutboxState::Failed] {
            for id in self
                .tx_engine
                .outbox
                .list(wallet, chain, state)
                .map_err(err_be)?
            {
                let Ok(entry) = self
                    .tx_engine
                    .outbox
                    .read_in_state(wallet, chain, &id, state)
                else {
                    continue;
                };
                let staged_ms = entry.staged.created_ms;
                let newer = |(ms, target): &(u128, String)| {
                    let current = target.rsplit('/').next().unwrap_or(target);
                    (staged_ms, outbox_id_order(&id)) > (*ms, outbox_id_order(current))
                };
                if Self::evm_entry_belongs(family, &entry.staged.from)
                    && done.as_ref().is_none_or(newer)
                {
                    done = Some((staged_ms, format!("{}/{id}", state.dirname())));
                }
            }
        }
        let newest_pending = pending
            .iter()
            .map(|(ms, id)| (*ms, outbox_id_order(id)))
            .max();
        let newer_done = done.as_ref().is_some_and(|(ms, target)| {
            let id = target.rsplit('/').next().unwrap_or(target);
            newest_pending.is_none_or(|pending| (*ms, outbox_id_order(id)) > pending)
        });
        Ok(if newer_done {
            done.map(|(_, target)| target)
        } else {
            newest_pending_target(pending)
        })
    }

    /// The outbox entries `family` staged on `chain` in `state`, as
    /// `(sorted unique nonces, nonce -> lowercased tx hashes)`. A pending
    /// entry may have no hash yet. Another account's entry never counts,
    /// and an unreadable entry is skipped because its sender cannot be
    /// proven.
    fn evm_outbox_nonces(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        state: OutboxState,
    ) -> Result<EvmOutboxNonces, HandlerError> {
        let mut nonces = std::collections::BTreeSet::new();
        let mut by_nonce: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        let ids = self
            .tx_engine
            .outbox
            .list(wallet, chain, state)
            .map_err(err_be)?;
        for id in ids {
            let Ok(entry) = self
                .tx_engine
                .outbox
                .read_in_state(wallet, chain, &id, state)
            else {
                continue;
            };
            if !Self::evm_entry_belongs(family, &entry.staged.from) {
                continue;
            }
            nonces.insert(entry.staged.nonce);
            if let Some(hash) = entry.staged.tx_hash.as_deref() {
                by_nonce
                    .entry(entry.staged.nonce)
                    .or_default()
                    .push(hash.to_lowercase());
            }
        }
        Ok((nonces.into_iter().collect(), by_nonce))
    }

    /// `pending_external.jsonl`: the mempool txs from `address` that none of
    /// this account's pending or sent outbox entries produced, one JSON
    /// object per line. Empty when the chain has no mempool index.
    fn evm_pending_external(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        address: alloy::primitives::Address,
    ) -> Result<Vec<u8>, HandlerError> {
        let Some(index) = self.mempool_indexes.get(chain) else {
            return Ok(Vec::new());
        };
        let mut own_hashes = std::collections::HashSet::new();
        for state in [OutboxState::Pending, OutboxState::Sent] {
            let (_, by_nonce) = self.evm_outbox_nonces(wallet, family, chain, state)?;
            own_hashes.extend(by_nonce.into_values().flatten());
        }
        let mut out = Vec::new();
        for tx in index.snapshot().into_iter().filter(|tx| tx.from == address) {
            if own_hashes.contains(&format!("{:?}", tx.hash).to_lowercase()) {
                continue;
            }
            serde_json::to_writer(&mut out, &tx).map_err(err_be)?;
            out.push(b'\n');
        }
        Ok(out)
    }

    /// `nonce_conflicts.json`: the nonces the mempool observed for
    /// `address`, this account's pending and sent outbox nonces, and every
    /// mempool hash that occupies one of those nonces without being one of
    /// this account's own hashes.
    fn evm_nonce_conflicts(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        address: alloy::primitives::Address,
    ) -> Result<Vec<u8>, HandlerError> {
        // The mempool may hold several txs at one nonce (replacements);
        // each is a candidate until it matches one of this account's hashes.
        let mut mempool_by_nonce: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        let observed = match self.mempool_indexes.get(chain) {
            Some(index) => {
                for tx in index.snapshot().into_iter().filter(|tx| tx.from == address) {
                    mempool_by_nonce
                        .entry(tx.nonce)
                        .or_default()
                        .push(format!("{:?}", tx.hash).to_lowercase());
                }
                index.observed_nonces(address)
            }
            None => Vec::new(),
        };
        let (pending_nonces, pending_by_nonce) =
            self.evm_outbox_nonces(wallet, family, chain, OutboxState::Pending)?;
        let (sent_nonces, sent_by_nonce) =
            self.evm_outbox_nonces(wallet, family, chain, OutboxState::Sent)?;
        let mut outbox_by_nonce: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        for (nonce, hashes) in pending_by_nonce.into_iter().chain(sent_by_nonce) {
            outbox_by_nonce.entry(nonce).or_default().extend(hashes);
        }
        let mut conflicts = Vec::new();
        for (nonce, mempool_hashes) in &mempool_by_nonce {
            let Some(outbox_hashes) = outbox_by_nonce.get(nonce) else {
                continue;
            };
            for mempool_hash in mempool_hashes {
                if outbox_hashes.contains(mempool_hash) {
                    continue;
                }
                conflicts.push(serde_json::json!({
                    "nonce": nonce,
                    "mempool_hash": mempool_hash,
                    "outbox_hash": outbox_hashes.first(),
                }));
            }
        }
        serde_json::to_vec_pretty(&serde_json::json!({
            "address": bloom_proto::checksum_address(&address),
            "observed_nonces": observed,
            "outbox_pending_nonces": pending_nonces,
            "outbox_sent_nonces": sent_nonces,
            "conflicts": conflicts,
        }))
        .map_err(err_be)
    }

    // ----- Solana -----

    async fn lookup_account_solana_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        match rest {
            [] => Ok(Entry::dir(chain)),
            [leaf]
                if Self::SOLANA_ACCOUNT_LEAVES.contains(&leaf.as_str())
                    || leaf == "holdings.json" =>
            {
                Ok(Entry::file(leaf))
            }
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.solana_outbox_lookup(wallet, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    async fn read_account_solana_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        account: &SolanaAccount,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        match rest {
            [leaf] if leaf == "address" => Ok(format!("{}\n", account.address).into_bytes()),
            [leaf] if matches!(leaf.as_str(), "balance" | "balance.raw" | "balance.json") => {
                let lamports = self.solana_balance(chain, &account.address).await?;
                Ok(Self::solana_balance_bytes(leaf, chain, account, lamports))
            }
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.solana_outbox_read(wallet, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    async fn list_account_solana_chain(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        let engine = self.solana_engine(chain);
        match rest {
            [] => {
                let mut entries: Vec<Entry> = Self::SOLANA_ACCOUNT_LEAVES
                    .iter()
                    .chain(&["holdings.json"])
                    .map(|leaf| Entry::file(leaf))
                    .collect();
                if engine.is_some() {
                    entries.push(Entry::dir("outbox"));
                }
                Ok(entries)
            }
            [dir] if dir == "outbox" => self.solana_outbox_list(wallet, family, chain, &[]).await,
            [dir, outbox_rest @ ..] if dir == "outbox" => {
                self.solana_outbox_list(wallet, family, chain, outbox_rest)
                    .await
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    fn lookup_account_session(
        sessions: &[AccountSessionEntry],
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        match rest {
            [mount] => sessions
                .iter()
                .any(|session| session.petal_mount == *mount)
                .then(|| Entry::dir(mount))
                .ok_or_else(|| HandlerError::not_found(rest.join("/"))),
            [mount, slot] => sessions
                .iter()
                .find(|session| session.petal_mount == *mount && session.key_slot == *slot)
                .map(|_| Entry::dir(slot))
                .ok_or_else(|| HandlerError::not_found(rest.join("/"))),
            [mount, slot, leaf] if leaf == "session.json" => sessions
                .iter()
                .find(|session| session.petal_mount == *mount && session.key_slot == *slot)
                .map(|_| Entry::file("session.json"))
                .ok_or_else(|| HandlerError::not_found(rest.join("/"))),
            [mount, slot, leaf] if leaf == "stop" => sessions
                .iter()
                .find(|session| session.petal_mount == *mount && session.key_slot == *slot)
                .filter(|session| session.stoppable)
                .map(|_| Entry::writable_file("stop"))
                .ok_or_else(|| HandlerError::not_found(rest.join("/"))),
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    /// `<n>/chains/<chain>/outbox/` for a Solana chain, fenced to the
    /// entries pinned to `family`: artifact opens are NOFOLLOW, the entry
    /// listing applies the public-artifact filter, and unreadable entries
    /// are skipped.
    async fn solana_outbox_lookup(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Entry, HandlerError> {
        // A read-only chain has no outbox at all, matching its listing.
        self.solana_engine(chain).ok_or_else(|| {
            HandlerError::not_found(format!(
                "chain '{chain}' is configured for reads only; staging is unavailable"
            ))
        })?;
        match rest {
            [] => Ok(Entry::dir("outbox")),
            [leaf] if leaf == OUTBOX_README => Ok(outbox_readme_entry(SOLANA_OUTBOX_README)),
            [leaf] if leaf == "new.tx" => Ok(Entry::writable_file("new.tx")),
            [leaf] if leaf == SEND_TX => Ok(Entry::writable_file(SEND_TX)),
            [leaf] if leaf == "latest" => {
                let target = self
                    .solana_latest_target(wallet, family, chain)?
                    .ok_or_else(|| HandlerError::not_found("outbox/latest"))?;
                Ok(Entry::symlink("latest", &target))
            }
            [state] => {
                solana_state(state)
                    .ok_or_else(|| HandlerError::not_found(format!("outbox state '{state}'")))?;
                Ok(Entry::dir(state))
            }
            // A late confirm. Once Bloom sends the entry, `latest` follows it
            // into `sent/` and `pending/<id>/` is gone, but a confirm written
            // to either still has to reach the write, which answers with the
            // send's outcome. A mount looks each component up before it
            // writes, `pending/<id>` included; were either not found, the
            // write would never arrive.
            [state, id] if state == "pending" => {
                let (entry, _) = self.solana_pending_or_sent_entry(wallet, family, chain, id)?;
                Ok(Entry::dir(id).with_modified_ms(entry.staged.created_ms))
            }
            [state, id] => {
                let entry = self.solana_outbox_entry(wallet, family, chain, state, id)?;
                Ok(Entry::dir(id).with_modified_ms(entry.staged.created_ms))
            }
            [state, id, fname] if fname == "confirm" && state == "pending" => {
                let (entry, _) = self.solana_pending_or_sent_entry(wallet, family, chain, id)?;
                Ok(Entry::writable_file(fname).with_modified_ms(entry.staged.created_ms))
            }
            [state, id, fname] if fname == "confirm" && state == "sent" => {
                let entry = self.solana_outbox_entry(wallet, family, chain, state, id)?;
                Ok(Entry::writable_file(fname).with_modified_ms(entry.staged.created_ms))
            }
            [state, id, fname] => {
                let entry = self.solana_outbox_entry(wallet, family, chain, state, id)?;
                let pending_control = solana_state(state)
                    == Some(bloom_solana_tx::outbox::SolanaOutboxState::Pending)
                    && SOLANA_PENDING_CONTROLS.contains(&fname.as_str());
                // The listing advertises `restage` on an expired `failed`
                // entry; the lookup must resolve it or a mounted write dies
                // before it reaches the sink.
                let expired_restage = fname == "restage"
                    && solana_state(state)
                        == Some(bloom_solana_tx::outbox::SolanaOutboxState::Failed)
                    && entry.staged.status == bloom_solana_tx::SolanaTxStatus::Expired;
                if pending_control || expired_restage {
                    return Ok(
                        Entry::writable_file(fname).with_modified_ms(entry.staged.created_ms)
                    );
                }
                if !is_public_solana_outbox_artifact(fname) {
                    return Err(HandlerError::not_found(fname));
                }
                open_regular_outbox_artifact(&entry.dir, fname)?;
                Ok(Entry::file(fname).with_modified_ms(entry.staged.created_ms))
            }
            _ => Err(HandlerError::not_found(rest.join("/"))),
        }
    }

    async fn solana_outbox_read(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<u8>, HandlerError> {
        match rest {
            [leaf] if leaf == OUTBOX_README || leaf == "new.tx" || leaf == SEND_TX => {
                Ok(SOLANA_OUTBOX_README.as_bytes().to_vec())
            }
            [state, id, fname] => {
                if !is_public_solana_outbox_artifact(fname) {
                    return Err(HandlerError::not_found(fname));
                }
                let entry = self.solana_outbox_entry(wallet, family, chain, state, id)?;
                let mut file = open_regular_outbox_artifact(&entry.dir, fname)?;
                if fname == "intent.json" {
                    // Serve the status the outbox itself uses. A crash between
                    // a state move and the intent rewrite leaves stale bytes.
                    let mut public = entry.staged;
                    public.signature = None;
                    return serde_json::to_vec_pretty(&public).map_err(err_be);
                }
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut file, &mut bytes)?;
                if fname == APPROVAL_CHALLENGE {
                    let challenge = serde_json::from_slice(&bytes).map_err(err_be)?;
                    return self.live_approval_challenge(wallet, challenge).await;
                }
                Ok(bytes)
            }
            _ => Err(HandlerError::NotAFile(rest.join("/"))),
        }
    }

    async fn solana_outbox_list(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        rest: &[String],
    ) -> Result<Vec<Entry>, HandlerError> {
        match rest {
            [] => {
                let mut entries = vec![
                    outbox_readme_entry(SOLANA_OUTBOX_README),
                    Entry::writable_file("new.tx"),
                    Entry::writable_file(SEND_TX),
                    Entry::dir("pending"),
                    Entry::dir("sent"),
                    Entry::dir("failed"),
                ];
                if let Some(target) = self.solana_latest_target(wallet, family, chain)? {
                    entries.push(Entry::symlink("latest", &target));
                }
                Ok(entries)
            }
            [state] => {
                let st = solana_state(state)
                    .ok_or_else(|| HandlerError::not_found(format!("outbox state '{state}'")))?;
                let engine = self.solana_engine(chain).ok_or_else(|| {
                    HandlerError::not_found(format!(
                        "chain '{chain}' is configured for reads only; staging is unavailable"
                    ))
                })?;
                let ids = engine
                    .outbox()
                    .list(wallet, chain, st)
                    .map_err(solana_outbox_err)?;
                let mut entries = Vec::new();
                for id in ids {
                    // Ownership of an unreadable entry cannot be proven, so
                    // it is excluded.
                    let Ok(entry) = engine.outbox().read_in_state(wallet, chain, &id, st) else {
                        continue;
                    };
                    if !solana_entry_belongs(&entry.staged, &Self::solana_sender(family)) {
                        continue;
                    }
                    entries.push(Entry::dir(&id).with_modified_ms(entry.staged.created_ms));
                }
                Ok(entries)
            }
            [state, id] => {
                let entry = if state == "pending" {
                    let (entry, moved) =
                        self.solana_pending_or_sent_entry(wallet, family, chain, id)?;
                    // Sent since: only the late `confirm` still resolves here.
                    if moved {
                        return Ok(vec![Entry::writable_file("confirm")]);
                    }
                    entry
                } else {
                    self.solana_outbox_entry(wallet, family, chain, state, id)?
                };
                let mut out = Vec::new();
                if let Ok(read_dir) = std::fs::read_dir(&entry.dir) {
                    for item in read_dir.flatten() {
                        if let Some(name) = item.file_name().to_str()
                            && item.file_type().map(|t| t.is_file()).unwrap_or(false)
                            && is_public_solana_outbox_artifact(name)
                        {
                            out.push(Entry::file(name));
                        }
                    }
                }
                if solana_state(state) == Some(bloom_solana_tx::outbox::SolanaOutboxState::Pending)
                {
                    for control in SOLANA_PENDING_CONTROLS {
                        out.push(Entry::writable_file(control));
                    }
                } else if solana_state(state)
                    == Some(bloom_solana_tx::outbox::SolanaOutboxState::Failed)
                    && entry.staged.status == bloom_solana_tx::SolanaTxStatus::Expired
                {
                    // An expired entry is restageable from the terminal
                    // `failed` projection; advertise the recovery sink.
                    out.push(Entry::writable_file("restage"));
                }
                Ok(out)
            }
            _ => Err(HandlerError::NotADir(rest.join("/"))),
        }
    }

    /// The outbox entry at `state/id`, visible only when it is pinned to
    /// `family`. Another account's entry is not found here, never exposed.
    fn solana_outbox_entry(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        state: &str,
        id: &str,
    ) -> Result<bloom_solana_tx::outbox::SolanaOutboxEntry, HandlerError> {
        let st = solana_state(state)
            .ok_or_else(|| HandlerError::not_found(format!("outbox state '{state}'")))?;
        let engine = self.solana_engine(chain).ok_or_else(|| {
            HandlerError::not_found(format!(
                "chain '{chain}' is configured for reads only; staging is unavailable"
            ))
        })?;
        let entry = engine
            .outbox()
            .read_in_state(wallet, chain, id, st)
            .map_err(solana_outbox_err)?;
        if !solana_entry_belongs(&entry.staged, &Self::solana_sender(family)) {
            return Err(HandlerError::not_found(format!("outbox/{state}/{id}")));
        }
        Ok(entry)
    }

    /// `pending/<id>`, or the entry it became once Bloom sent it, for a late
    /// confirm; `true` when it is in `sent/`. An id never in either is
    /// reported with the `pending/` error.
    fn solana_pending_or_sent_entry(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
        id: &str,
    ) -> Result<(bloom_solana_tx::outbox::SolanaOutboxEntry, bool), HandlerError> {
        match self.solana_outbox_entry(wallet, family, chain, "pending", id) {
            Ok(entry) => Ok((entry, false)),
            Err(error) => self
                .solana_outbox_entry(wallet, family, chain, "sent", id)
                .map(|entry| (entry, true))
                .map_err(|_| error),
        }
    }

    /// The Solana twin of `evm_latest_target`: fenced before the newest
    /// entry is chosen, fail-closed on unreadable candidates, skipping an
    /// entry that left `pending` mid-listing, `Ok(None)` when nothing is
    /// visible. It follows the entry staged last into `sent`/`failed` too.
    /// Solana ids are random, so staging time orders them and every finished
    /// entry is read.
    fn solana_latest_target(
        &self,
        wallet: &str,
        family: &FamilyKey,
        chain: &str,
    ) -> Result<Option<String>, HandlerError> {
        let engine = self.solana_engine(chain).ok_or_else(|| {
            HandlerError::not_found(format!(
                "chain '{chain}' is configured for reads only; staging is unavailable"
            ))
        })?;
        let ids = engine
            .outbox()
            .list(
                wallet,
                chain,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            )
            .map_err(solana_outbox_err)?;
        let mut pending = Vec::new();
        for id in ids {
            let entry = match engine.outbox().read_in_state(
                wallet,
                chain,
                &id,
                bloom_solana_tx::outbox::SolanaOutboxState::Pending,
            ) {
                Ok(entry) => entry,
                Err(
                    bloom_solana_tx::outbox::OutboxError::NotFound(_)
                    | bloom_solana_tx::outbox::OutboxError::StateMismatch { .. },
                ) => continue,
                Err(error) => return Err(solana_outbox_err(error)),
            };
            if !solana_entry_belongs(&entry.staged, &Self::solana_sender(family)) {
                continue;
            }
            pending.push((entry.staged.created_ms, id));
        }
        let mut done: Option<(u128, String)> = None;
        for state in [
            bloom_solana_tx::outbox::SolanaOutboxState::Sent,
            bloom_solana_tx::outbox::SolanaOutboxState::Failed,
        ] {
            for id in engine
                .outbox()
                .list(wallet, chain, state)
                .map_err(solana_outbox_err)?
            {
                let Ok(entry) = engine.outbox().read_in_state(wallet, chain, &id, state) else {
                    continue;
                };
                let staged_ms = entry.staged.created_ms;
                if solana_entry_belongs(&entry.staged, &Self::solana_sender(family))
                    && done.as_ref().is_none_or(|(ms, _)| staged_ms > *ms)
                {
                    done = Some((staged_ms, format!("{}/{id}", state.dirname())));
                }
            }
        }
        let newest_pending = pending.iter().map(|(ms, _)| *ms).max();
        Ok(match done {
            Some((ms, target)) if newest_pending.is_none_or(|pending| ms > pending) => Some(target),
            _ => newest_pending_target(pending),
        })
    }
}

/// One persisted `wallets/<w>/new` request: the identity a retry must match,
/// the ceremony it launched, and, once Signer has numbered it, the account
/// the returned paths encode.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountCreationRecord {
    schema: String,
    wallet_id: String,
    request_id: String,
    operation_id: bloom_broker_api::OperationId,
    ceremony_url: String,
    ceremony_expires_at_ms: bloom_broker_api::DecimalU64,
    state: AccountCreationState,
    /// Set only from the authenticated custody receipt's derivation paths,
    /// never guessed before Signer numbers the account.
    number: Option<u32>,
    #[serde(default)]
    bitcoin_only: bool,
    created_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccountCreationState {
    Pending,
    Created,
    Failed,
    Expired,
    Cancelled,
}

const ACCOUNT_CREATION_SCHEMA: &str = "bloom.machine.account-creation.v1";
const ACCOUNT_CREATIONS_SCHEMA: &str = "bloom.machine.account-creations.v1";

/// Build one of the fixed family requests supported for account allocation.
fn family_request(family: &str) -> Result<bloom_broker_api::DerivedAccountRequest, HandlerError> {
    let (profile, role) = match family {
        "evm" => (
            bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1,
            "primary-evm",
        ),
        "solana" => (
            bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            "solana-account",
        ),
        "bitcoin" => (
            bloom_broker_api::DerivationProfile::Bip84BitcoinSecp256k1V1,
            "bitcoin-account",
        ),
        other => {
            return Err(HandlerError::invalid(format!(
                "unknown family '{other}'; supported families are \"evm\", \"solana\", and \"bitcoin\""
            )));
        }
    };
    Ok(bloom_broker_api::DerivedAccountRequest {
        derivation_profile: profile,
        requested_role: bloom_broker_api::Token::new(role)
            .map_err(|error| HandlerError::invalid(error.to_string()))?,
        account: None,
    })
}

/// The same request id must always mean the same request, so the id a shell
/// writes has to be a safe single path segment before it reaches storage.
fn validate_request_id(request_id: &str) -> Result<(), HandlerError> {
    let valid = !request_id.is_empty()
        && request_id.len() <= 64
        && request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !request_id.starts_with('.');
    if valid {
        Ok(())
    } else {
        Err(HandlerError::invalid(
            "request_id must be 1-64 characters of [A-Za-z0-9._-] and not start with '.'",
        ))
    }
}

impl WalletsHandler {
    /// The Machine-local storage root for one wallet's creation requests.
    /// The wallet id is hashed into the directory name: ids may contain `/`,
    /// and a request id is never interpolated next to an unhashed id.
    fn account_creation_root(&self, wallet: &str) -> std::path::PathBuf {
        let digest = sha2::Sha256::digest(wallet.as_bytes());
        self.policy_projection_root
            .join("account-creations")
            .join(bloom_broker_api::Digest32::from_bytes(digest.into()).as_str())
    }

    fn account_creation_path(&self, wallet: &str, request_id: &str) -> std::path::PathBuf {
        self.account_creation_root(wallet)
            .join(format!("{request_id}.json"))
    }

    /// `wallets/<w>/new` write: start or resume one account-creation
    /// ceremony. The custody operation id is derived from the wallet and the
    /// request id, so a retry with the same `request_id` returns the same
    /// pending ceremony or, after success, the same account; Signer chooses
    /// the number.
    pub(super) async fn create_account(
        &self,
        wallet: &str,
        data: &[u8],
    ) -> Result<(), HandlerError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct AccountCreationRequest {
            request_id: String,
            #[serde(default)]
            bitcoin_only: bool,
        }

        let request: AccountCreationRequest = serde_json::from_slice(data)
            .map_err(|error| HandlerError::invalid(format!("bad creation request: {error}")))?;
        let request_id = request.request_id.as_str();
        validate_request_id(request_id)?;
        let requests = if request.bitcoin_only {
            vec![family_request("bitcoin")?]
        } else {
            vec![
                family_request("evm")?,
                family_request("solana")?,
                family_request("bitcoin")?,
            ]
        };

        let path = self.account_creation_path(wallet, request_id);
        if path.exists() {
            let record: AccountCreationRecord = read_json(&path)?;
            if record.wallet_id != wallet {
                return Err(HandlerError::backend(
                    "stored account-creation record names a different wallet",
                ));
            }
            self.refresh_and_render_record(record, &path).await?;
            return Ok(());
        }

        // Allocation terms bind policy and revocation versions; display cache
        // freshness is not authority to prepare a new custody operation.
        let projection = self.wallet_projection_authority(wallet).await?;
        if projection.wallet.root_key_ref.is_some() {
            return Err(HandlerError::invalid(
                "account creation requires a BIP-39 wallet; imported and legacy wallets have no \
                 derivation capability",
            ));
        }
        let broker = self.custody_broker()?;
        let operation_id = bloom_broker_api::OperationId::from_bytes(
            sha2::Sha256::digest(
                format!("bloom-account-creation/v1\0{wallet}\0{request_id}").as_bytes(),
            )
            .into(),
        );
        let wallet_id = bloom_broker_api::Token::new(wallet.to_owned())
            .map_err(|error| HandlerError::invalid(error.to_string()))?;
        let anchor = requests
            .iter()
            .find(|request| {
                request.derivation_profile
                    == bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
            })
            .unwrap_or(&requests[0]);
        let profile = anchor.derivation_profile;
        let expires_at_ms = now_ms_u64().saturating_add(30 * 60 * 1_000);
        let terms = bloom_broker_api::AccountTerms {
            schema: bloom_broker_api::Token::new(bloom_broker_api::ACCOUNT_TERMS_SCHEMA)
                .map_err(|error| HandlerError::invalid(error.to_string()))?,
            wallet_id: wallet_id.clone(),
            seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
            derivations: requests.clone(),
            retire_key_fingerprint: None,
            path_template: profile.path_template().to_owned(),
            key_spec: profile.key_spec(),
            allowed_crypto_suites: profile.frozen_crypto_suites().to_vec(),
            policy_version: projection.policy.version.clone(),
            revocation_epoch: projection.wallet.wallet_revocation_epoch.clone(),
            replay_id: operation_id.clone(),
            expires_at_ms: bloom_broker_api::DecimalU64::new(expires_at_ms),
            audit_purpose: bloom_broker_api::Token::new("allocate-derived-account")
                .map_err(|error| HandlerError::invalid(error.to_string()))?,
        };
        let prepared = broker
            .account_allocate(bloom_broker_api::CustodyPrepareRequest {
                surface_selection: bloom_broker_api::CeremonySurfaceSelection::Default,
                ceremony_kind: bloom_broker_api::CeremonyKind::AccountAllocate,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id),
                key_ref: None,
                exact_terms_digest: terms
                    .request_digest()
                    .map_err(|error| HandlerError::backend(error.to_string()))?,
                expected_input_class: bloom_broker_api::Token::new("generic-custody-v1")
                    .map_err(|error| HandlerError::invalid(error.to_string()))?,
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: requests,
                account_terms: Some(terms),
            })
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        let record = AccountCreationRecord {
            schema: ACCOUNT_CREATION_SCHEMA.to_owned(),
            wallet_id: wallet.to_owned(),
            request_id: request_id.to_owned(),
            operation_id,
            ceremony_url: prepared.ceremony_url.clone(),
            ceremony_expires_at_ms: prepared.ceremony_expires_at_ms,
            state: AccountCreationState::Pending,
            number: None,
            bitcoin_only: request.bitcoin_only,
            created_at_ms: now_ms_u64(),
        };
        std::fs::create_dir_all(self.account_creation_root(wallet))?;
        write_atomic_json(&path, &record)?;
        // The caller reads `new` back for the status document: the ceremony
        // URL now, and the assigned number once Signer has committed it.
        Ok(())
    }

    /// Re-check a pending ceremony and render the record. Completion is read
    /// only from the authenticated receipt: every returned child must belong
    /// to this wallet, include both fixed profiles, and share one number.
    async fn refresh_and_render_record(
        &self,
        mut record: AccountCreationRecord,
        path: &std::path::Path,
    ) -> Result<Vec<u8>, HandlerError> {
        if record.state != AccountCreationState::Pending {
            return Self::render_record(&record, record.state == AccountCreationState::Created);
        }
        let broker = self.custody_broker()?;
        let status = broker
            .ceremony_status(record.operation_id.clone())
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        if status.state != bloom_broker_api::CeremonyState::Succeeded {
            record.state = match status.state {
                bloom_broker_api::CeremonyState::Failed => AccountCreationState::Failed,
                bloom_broker_api::CeremonyState::Expired => AccountCreationState::Expired,
                bloom_broker_api::CeremonyState::Cancelled => AccountCreationState::Cancelled,
                _ => AccountCreationState::Pending,
            };
            if record.state != AccountCreationState::Pending {
                write_atomic_json(path, &record)?;
            }
            return Self::render_record(&record, false);
        }
        let receipt = broker
            .custody_result(bloom_broker_api::OperationRequest {
                operation_id: record.operation_id.clone(),
            })
            .await
            .map_err(|error| HandlerError::backend(error.to_string()))?;
        let expected_len = if record.bitcoin_only {
            receipt.public_key_refs.len() == 1
        } else {
            matches!(receipt.public_key_refs.len(), 2 | 3)
        };
        if receipt
            .wallet_id
            .as_ref()
            .is_none_or(|wallet| wallet.as_str() != record.wallet_id)
            || !expected_len
        {
            return Err(HandlerError::backend(
                "account-creation receipt contradicts the stored request",
            ));
        }
        let mut number: Option<u32> = None;
        let mut seen = std::collections::HashSet::new();
        for child in &receipt.public_key_refs {
            let Some(bloom_broker_api::DerivationRef::Bip39Multicurve {
                wallet_seed_ref,
                profile,
                path: derivation_path,
            }) = child.derivation.clone()
            else {
                return Err(HandlerError::backend(
                    "account-creation receipt carries a non-derived child",
                ));
            };
            if wallet_seed_ref.as_str() != record.wallet_id
                || !seen.insert(profile)
                || (record.bitcoin_only
                    && profile != bloom_broker_api::DerivationProfile::Bip84BitcoinSecp256k1V1)
                || !matches!(
                    profile,
                    bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1
                        | bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1
                        | bloom_broker_api::DerivationProfile::Bip84BitcoinSecp256k1V1
                )
            {
                return Err(HandlerError::backend(
                    "account-creation receipt family set contradicts the stored request",
                ));
            }
            let digits = match profile {
                bloom_broker_api::DerivationProfile::Bip44EvmSecp256k1V1 => derivation_path
                    .strip_prefix("m/44'/60'/0'/0/")
                    .ok_or_else(|| HandlerError::backend("unexpected EVM path in receipt"))?,
                bloom_broker_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1 => derivation_path
                    .strip_prefix("m/44'/501'/")
                    .and_then(|rest| rest.strip_suffix("'/0'"))
                    .ok_or_else(|| HandlerError::backend("unexpected Solana path in receipt"))?,
                bloom_broker_api::DerivationProfile::Bip84BitcoinSecp256k1V1 => derivation_path
                    .strip_prefix("m/84'/0'/")
                    .and_then(|rest| rest.strip_suffix("'/0/0"))
                    .ok_or_else(|| HandlerError::backend("unexpected Bitcoin path in receipt"))?,
            };
            let child_number: u32 = digits
                .parse()
                .map_err(|error| HandlerError::backend(format!("bad account path: {error}")))?;
            match number {
                Some(previous) if previous != child_number => {
                    return Err(HandlerError::backend(
                        "account-creation receipt families disagree on the account number",
                    ));
                }
                None => number = Some(child_number),
                _ => {}
            }
        }
        record.state = AccountCreationState::Created;
        record.number = number;
        write_atomic_json(path, &record)?;
        // Navigation may reuse a projection observed before the ceremony
        // finished. Refresh it now so the reported account is readable at
        // once. A failed refresh leaves the old view to age out normally.
        let _ = self.wallet_projection_authority(&record.wallet_id).await;
        Self::render_record(&record, true)
    }

    fn render_record(
        record: &AccountCreationRecord,
        already_created: bool,
    ) -> Result<Vec<u8>, HandlerError> {
        let mut out = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": ACCOUNT_CREATIONS_SCHEMA,
            "request_id": record.request_id,
            "state": record.state,
            "ceremony_url": (record.state == AccountCreationState::Pending).then_some(&record.ceremony_url),
            "retry": match record.state {
                AccountCreationState::Failed | AccountCreationState::Expired | AccountCreationState::Cancelled =>
                    Some("Write a new request_id to start a new ceremony; reusing this request_id returns this terminal result."),
                _ => None,
            },
            "ceremony_expires_at_ms": record.ceremony_expires_at_ms,
            "number": record.number,
            "already_created": already_created,
        }))
        .map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }

    /// `wallets/<w>/new` read: every stored creation request for the wallet,
    /// pending ones re-checked against the ceremony.
    pub(super) async fn account_creation_status(
        &self,
        wallet: &str,
    ) -> Result<Vec<u8>, HandlerError> {
        let root = self.account_creation_root(wallet);
        let mut requests: Vec<serde_json::Value> = Vec::new();
        let Ok(entries) = std::fs::read_dir(&root) else {
            // No creation request has ever been stored for this wallet.
            let mut out = serde_json::to_vec_pretty(&serde_json::json!({
                "schema": ACCOUNT_CREATIONS_SCHEMA,
                "wallet": wallet,
                "requests": requests,
            }))
            .map_err(err_be)?;
            out.push(b'\n');
            return Ok(out);
        };
        let mut paths: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().map(|ext| ext == "json").unwrap_or(false))
            .collect();
        paths.sort();
        for path in paths {
            let record: AccountCreationRecord = read_json(&path)?;
            if record.wallet_id != wallet {
                continue;
            }
            let rendered = self.refresh_and_render_record(record, &path).await?;
            requests.push(
                serde_json::from_slice(&rendered)
                    .map_err(|error| HandlerError::backend(error.to_string()))?,
            );
        }
        let mut out = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": ACCOUNT_CREATIONS_SCHEMA,
            "wallet": wallet,
            "requests": requests,
        }))
        .map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }
}

/// The virtual write sinks a pending EVM entry advertises.
const EVM_PENDING_CONTROLS: [&str; 4] = ["confirm", "confirm.override", "replace", "cancel"];

/// The owner-visible approval projection every outbox exposes under one name.
const APPROVAL_CHALLENGE: &str = "approval_challenge.json";

/// The transaction engine's private signing state for one EVM entry. It holds
/// durable operation identities and digests, not a public contract, so it is
/// never mounted; `approval_challenge.json` projects its public part.
const EVM_SIGNING_STATE: &str = "ceremony.json";

fn is_private_evm_outbox_artifact(name: &str) -> bool {
    name == EVM_SIGNING_STATE || name.starts_with('.')
}

/// The entry's signing state, when it is waiting on or holds an owner
/// approval: a pending entry's own, or a cancellation of a sent entry that
/// has not been submitted yet (`bloom wallet cancel`). Other sent entries and
/// failed entries project no challenge.
fn evm_signing_state(entry: &bloom_tx::outbox::OutboxEntry) -> Option<serde_json::Value> {
    let bytes = std::fs::read(entry.dir.join(EVM_SIGNING_STATE)).ok()?;
    let state: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let cancelling =
        state.get("action_id").and_then(|id| id.as_str()) == Some(&evm_cancel_action(entry));
    // A broadcast cancel is no longer awaiting approval, even when its
    // possibly-signed original stays in pending/.
    let cancel_sent = cancelling && entry.dir.join("cancel_tx_hash").exists();
    let live = match entry.state {
        OutboxState::Pending => !cancel_sent,
        OutboxState::Sent => cancelling && !cancel_sent,
        OutboxState::Failed => false,
    };
    (live
        && state
            .get("approval_id")
            .and_then(|id| id.as_str())
            .is_some_and(|id| !id.is_empty()))
    .then_some(state)
}

fn evm_cancel_action(entry: &bloom_tx::outbox::OutboxEntry) -> String {
    bloom_tx::tx_engine::cancel_action_id(&entry.staged)
}

/// The public approval challenge for a pending EVM entry, in the same shape
/// as a Solana transfer's: identities to verify, the ceremony link, and the
/// exact paths to review and retry.
fn evm_approval_challenge(
    entry: &bloom_tx::outbox::OutboxEntry,
    signing: &serde_json::Value,
    outbox: &str,
    installed: &dyn Fn(&str) -> Option<(String, bool)>,
) -> Result<serde_json::Value, HandlerError> {
    use sha2::Digest as _;
    let mut staged = entry.staged.clone();
    let mut retry_body = serde_json::Value::String("confirm".into());
    // A warning-bearing entry only ever reaches approval through
    // `confirm.override`; plain `confirm` is refused before signing.
    let mut control = if bloom_tx::policy_engine::has_warning(&staged.policy_checks) {
        "confirm.override"
    } else {
        "confirm"
    };
    let mut plan = "plan.md";
    let replacement_action = format!("{}:{}:replace", staged.chain_id, staged.id);
    if signing.get("action_id").and_then(|value| value.as_str()) == Some(&replacement_action)
        && entry.dir.join("replacement_request.json").exists()
    {
        let replacement: bloom_proto::StagedTx =
            read_json(entry.dir.join("replacement_intent.json"))?;
        let mut expected = staged.clone();
        expected.max_fee_per_gas = replacement.max_fee_per_gas.clone();
        expected.max_priority_fee_per_gas = replacement.max_priority_fee_per_gas.clone();
        let canonical = serde_jcs::to_vec(&replacement).map_err(err_be)?;
        let digest = hex::encode(sha2::Sha256::digest(&canonical));
        if serde_jcs::to_vec(&expected).map_err(err_be)? != canonical
            || signing
                .get("canonical_plan_facts_digest")
                .and_then(|value| value.as_str())
                != Some(&digest)
        {
            return Err(HandlerError::backend(
                "fee replacement differs from the exact signing plan",
            ));
        }
        let request: serde_json::Value = read_json(entry.dir.join("replacement_request.json"))?;
        if request.as_object().is_none_or(|fields| fields.len() != 2)
            || request
                .get("max_fee_per_gas")
                .and_then(|value| value.as_str())
                != replacement.max_fee_per_gas.as_deref()
            || request
                .get("max_priority_fee_per_gas")
                .and_then(|value| value.as_str())
                != replacement.max_priority_fee_per_gas.as_deref()
        {
            return Err(HandlerError::backend(
                "fee replacement retry body differs from its signing plan",
            ));
        }
        staged = replacement;
        retry_body = request;
        control = "replace";
        plan = "replacement_plan.md";
    } else if signing.get("action_id").and_then(|value| value.as_str())
        == Some(&evm_cancel_action(entry))
    {
        // A same-nonce self-send of nothing that replaces the original; the
        // plan is the original's, which is what gets cancelled.
        staged = bloom_tx::tx_engine::cancellation_candidate(&staged).map_err(err_be)?;
        retry_body = serde_json::Value::String("y".into());
        control = "cancel";
    }
    let expiry_ms = signing.get("ceremony_expires_at_ms").and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
    });
    let mut challenge = serde_json::json!({
        "schema": "bloom.evm-approval-challenge/1",
        "action_id": signing.get("action_id"),
        "tx_id": staged.id,
        "wallet": staged.wallet,
        "chain": staged.chain,
        "chain_id": staged.chain_id,
        "from": staged.from,
        "to": staged.to,
        "value_wei": staged.value_wei,
        "nonce": staged.nonce,
        "approval_id": signing.get("approval_id"),
        "ceremony_url": signing.get("ceremony_url"),
        "expiry_ms": expiry_ms,
        "plan_path": format!("{outbox}/{}/{}/{plan}", entry.state.dirname(), staged.id),
        "retry_path": format!("{outbox}/pending/{}/{control}", staged.id),
        "retry_body": retry_body,
    });
    let petal = staged
        .execution_origin
        .as_ref()
        .and_then(|origin| crate::handlers::outbox::staging_petal(origin, installed));
    if let (Some((petal, can_confirm)), "confirm" | "confirm.override") = (petal, control) {
        challenge["staged_by"] = petal.into();
        if !can_confirm {
            challenge["restage"] = true.into();
        }
        if let Some(object) = challenge.as_object_mut() {
            object.remove("retry_path");
            object.remove("retry_body");
        }
    }
    // IPC and the mount refuse writes to `pending/<id>/cancel`, so the only
    // retry that reaches this approval is the command that started it.
    if control == "cancel" {
        let account = outbox.split('/').nth(2).unwrap_or("0");
        let command = format!(
            "bloom wallet cancel {} {} {} --account {account}",
            staged.wallet, staged.chain, staged.id
        );
        if let Some(object) = challenge.as_object_mut() {
            object.remove("retry_path");
            object.remove("retry_body");
            object.insert("retry_command".into(), command.into());
        }
    }
    Ok(challenge)
}

/// Applies Broker's live approval status to a projected challenge. While the
/// approval awaits its ceremony, Broker's link and expiry replace the cached
/// ones: Broker omits the link once the hosted page has exchanged its one-use
/// capability, so republishing the cached copy would hand out a dead link.
/// Any other live state withdraws the link. Without a live status the cached
/// link stays, since nothing shows it was used.
fn reconcile_approval_challenge(
    challenge: &mut serde_json::Value,
    live: Option<&bloom_broker_api::ApprovalPublicStatus>,
) {
    let petal = challenge["staged_by"].as_str().map(str::to_owned);
    let command = challenge["retry_command"].as_str().map(str::to_owned);
    let retry = match (&petal, &command) {
        (Some(petal), _) => format!(
            "retry {}",
            crate::handlers::outbox::through_staging_petal(petal)
        ),
        (None, Some(command)) => format!("run `{command}` again"),
        (None, None) => "write retry_body to retry_path".into(),
    };
    let direct = petal.is_none() && command.is_none();
    // A native Solana transfer is signed and sent by Bloom itself once the
    // owner approves, so its challenge says so instead of asking for a retry.
    // Only while a watch runs: `is_solana` holds for its challenge after.
    let sends_on_approval = challenge["sends_on_approval"] == true;
    let is_solana = challenge["schema"].as_str() == Some("bloom.solana-approval-challenge/1");
    let (state, mut next) = match live {
        Some(status) => {
            approval_next_step(status.state, &retry, direct, sends_on_approval, is_solana)
        }
        None => (
            "unknown",
            format!(
                "Bloom could not read this approval's state. It is safe to {retry}; that reports it."
            ),
        ),
    };
    // Approval cannot help an entry its Petal can no longer confirm.
    let restage = challenge["restage"] == true && !matches!(state, "exhausted" | "refused");
    if let (true, Some(petal)) = (restage, &petal) {
        next = crate::handlers::outbox::restage_through(petal);
    }
    let Some(object) = challenge.as_object_mut() else {
        return;
    };
    object.insert("state".into(), state.into());
    object.insert("next".into(), next.into());
    let Some(status) = live else {
        return;
    };
    if state == "awaiting_ceremony" && !restage {
        object.insert("ceremony_url".into(), status.ceremony_url.clone().into());
        object.insert(
            "expiry_ms".into(),
            status
                .ceremony_expires_at_ms
                .as_ref()
                .map(|expiry| expiry.get())
                .into(),
        );
    } else {
        object.insert("ceremony_url".into(), serde_json::Value::Null);
    }
}

/// What the approval's live Broker state means for the agent holding the
/// challenge, as `(state, next)`. `retry` says how to retry the confirm;
/// `direct` means it is the entry's own confirm, which waits over IPC;
/// `sends_on_approval` means Bloom itself signs and sends the entry as soon
/// as the approval is active, so no retry is needed to finish it;
/// `is_solana` means a native Solana transfer, watched or not.
fn approval_next_step(
    state: bloom_broker_api::ApprovalLifecycleState,
    retry: &str,
    direct: bool,
    sends_on_approval: bool,
    is_solana: bool,
) -> (&'static str, String) {
    use bloom_broker_api::ApprovalLifecycleState as S;
    match state {
        S::Prepared | S::AwaitingCeremony => (
            "awaiting_ceremony",
            if sends_on_approval {
                "Show ceremony_url to the owner. Bloom signs and sends this transfer itself the moment they approve, so nothing more has to be written. The entry then moves to sent/: submitted.json there means the transaction was submitted, and receipt.json follows once it is finalized; broadcast_error.json there instead says why it stopped and whether it may have been submitted. To block until then, write retry_body to retry_path (on a mount that write is denied until they approve). Neither starts a new ceremony. Stop when ceremony_expires_at_ms passes and tell the owner.".into()
            } else if direct {
                "Show ceremony_url to the owner. Write retry_body to retry_path right away, without waiting for their reply: it waits for their approval and sends. It starts no new ceremony. Stop when ceremony_expires_at_ms passes and tell the owner.".into()
            } else {
                format!("Give ceremony_url to the owner. As soon as they approve, {retry}. Until then a retry only reports the approval as still pending. If the owner declines, this state becomes cancelled; at ceremony_expires_at_ms it becomes expired. Either way, stop and tell the owner.")
            },
        ),
        S::Active => (
            "active",
            if sends_on_approval {
                format!("The owner approved and Bloom is signing and sending it now. Once the entry is in sent/, its submitted.json means it was submitted and receipt.json follows; broadcast_error.json there instead says why it stopped. If it stays pending, last_error.json beside it says why; then {retry}.")
            } else {
                format!("The owner approved. Now {retry} to sign and broadcast.")
            },
        ),
        S::Exhausted => (
            "exhausted",
            "This approval has been used. Read the transaction's outbox state before doing anything else.".into(),
        ),
        // A Solana confirm is not asked again under the same entry: its
        // approval binds the entry's blockhash, so a retry is a restage. The
        // watch has ended by now, so this keys on the chain, not on it.
        S::Expired if is_solana => (
            "expired",
            "This approval expired unused, and this transfer is not asked for again: its approval binds its blockhash. Ask the owner whether to retry; if so, write y to restage beside this entry (or run bloom wallet restage), which stages it again once its blockhash has expired, then write y to the replacement's confirm.".into(),
        ),
        S::Expired => (
            "expired",
            format!("This approval expired unused. Ask the owner whether to retry; if so, {retry}, which starts over or says why it cannot."),
        ),
        S::Cancelled => (
            "cancelled",
            if is_solana {
                "The owner declined this approval, or Bloom cancelled it. Tell the owner.".into()
            } else {
                format!("The owner declined this approval, or Bloom cancelled it. Tell the owner. Writing it again only reports the decline: a confirm also discards the staged transaction; a cancel or fee replacement asks the owner again on the write after that, if they want it ({retry}).")
            },
        ),
        S::Orphaned | S::Revoked | S::Failed => (
            "refused",
            "This approval can no longer authorize the transaction. Tell the owner; do not retry it.".into(),
        ),
    }
}
/// The virtual write sinks a pending Solana entry advertises.
const SOLANA_PENDING_CONTROLS: [&str; 3] = ["confirm", "cancel", "restage"];

impl WalletsHandler {
    /// Render an approval challenge with its approval's current Broker state.
    ///
    /// The stored challenge is written only while a confirm write runs, so on
    /// its own it keeps advertising the ceremony link after the owner has
    /// approved. Each read therefore asks Broker, adds `state` and `next`, and
    /// withdraws `ceremony_url` once the ceremony can no longer be used. When
    /// Broker cannot answer, the stored challenge is returned with
    /// `state: "unknown"` rather than failing the read.
    pub(super) async fn live_approval_challenge(
        &self,
        wallet: &str,
        mut challenge: serde_json::Value,
    ) -> Result<Vec<u8>, HandlerError> {
        let approval_id = challenge
            .get("approval_id")
            .and_then(|id| id.as_str())
            .map(str::to_owned);
        let live = match &approval_id {
            Some(id) => self.approval_status_for_wallet(wallet, id).await.ok(),
            None => None,
        };
        // Bloom sends a native Solana transfer on approval only while this
        // Machine watches the approval. The watch is in-memory, so after a
        // restart the challenge asks for the confirm that starts it again
        // instead of promising a send nobody will make.
        if challenge["sends_on_approval"] == true {
            let watched = match (
                &approval_id,
                challenge["chain"].as_str(),
                challenge["tx_id"].as_str(),
            ) {
                (Some(approval), Some(chain), Some(id)) => {
                    self.solana_approval_watched(wallet, chain, id, approval)
                }
                _ => false,
            };
            if !watched {
                challenge["sends_on_approval"] = false.into();
            }
        }
        reconcile_approval_challenge(&mut challenge, live.as_ref());
        let mut out = serde_json::to_vec_pretty(&challenge).map_err(err_be)?;
        out.push(b'\n');
        Ok(out)
    }
}

/// `error` with its message rewritten, keeping its kind; kinds without a
/// free-text message pass through unchanged.
fn reworded(error: HandlerError, f: impl Fn(&str) -> String) -> HandlerError {
    match error {
        HandlerError::Invalid(m) => HandlerError::Invalid(f(&m)),
        HandlerError::Backend(m) => HandlerError::Backend(f(&m)),
        HandlerError::Refused(m) => HandlerError::Refused(f(&m)),
        error => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A batch line the policy refused keeps its kind (`Operation not
    /// permitted`) and still names its line and that nothing was staged.
    #[test]
    fn a_policy_refusal_in_a_batch_names_its_line() {
        let refused = HandlerError::Refused("policy denied: allowlists.recipients: 0xdead".into());
        let refused = reworded(refused, |m| format!("line 2 of 2: {m}"));
        let refused = reworded(refused, |m| format!("{m}; nothing was staged"));
        assert_eq!(
            refused.to_string(),
            "operation not permitted: line 2 of 2: policy denied: allowlists.recipients: 0xdead; nothing was staged"
        );
        assert!(matches!(
            reworded(HandlerError::OperationNotPermitted, |m| m.to_owned()),
            HandlerError::OperationNotPermitted
        ));
    }

    /// bloom#285: `bloom wallet cancel` on a broadcast entry waits on an owner
    /// approval. Its challenge is projected from `sent/` and describes the
    /// cancellation, not the original, until the cancel is submitted.
    #[test]
    fn a_waiting_cancel_of_a_sent_entry_projects_a_cancel_challenge() {
        let directory = tempfile::tempdir().unwrap();
        let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
            "id": "0005-72611", "wallet": "main", "chain": "base", "chain_id": 8453,
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "value_wei": "7", "data_hex": "0x12345678", "nonce": 4,
            "gas_limit": 84000, "max_fee_per_gas": "50000000000",
            "max_priority_fee_per_gas": "2500000000", "policy_checks": [],
            "created_ms": 1, "expires_ms": 10000, "status": "sent",
            "action_kind": "contract_call"
        }))
        .unwrap();
        let entry = bloom_tx::outbox::OutboxEntry {
            state: OutboxState::Sent,
            staged,
            dir: directory.path().to_path_buf(),
        };
        let write_signing = |action: &str| {
            std::fs::write(
                directory.path().join(EVM_SIGNING_STATE),
                serde_json::to_vec(&serde_json::json!({
                    "action_id": action, "approval_id": "ap-1",
                    "ceremony_url": "https://approve.example/c", "ceremony_expires_at_ms": "99"
                }))
                .unwrap(),
            )
            .unwrap();
        };

        // The original's completed confirm approval projects nothing once sent.
        write_signing("8453:0005-72611:confirm");
        assert!(evm_signing_state(&entry).is_none());

        write_signing("8453:0005-72611:cancel");
        let signing = evm_signing_state(&entry).expect("waiting cancel is projected");
        let root = "wallets/main/0/chains/base/outbox";
        let challenge = evm_approval_challenge(&entry, &signing, root, &|_| None).unwrap();
        // IPC and the mount refuse cancel writes, so no write is advertised.
        assert!(challenge.get("retry_path").is_none(), "{challenge}");
        assert!(challenge.get("retry_body").is_none(), "{challenge}");
        assert_eq!(
            challenge["retry_command"],
            format!(
                "bloom wallet cancel {} {} 0005-72611 --account 0",
                entry.staged.wallet, entry.staged.chain
            )
        );
        assert_eq!(
            challenge["plan_path"],
            format!("{root}/sent/0005-72611/plan.md")
        );
        assert_eq!(challenge["to"], entry.staged.from.as_str());
        assert_eq!(challenge["value_wei"], "0");
        assert_eq!(challenge["nonce"], 4);
        assert_eq!(challenge["ceremony_url"], "https://approve.example/c");

        // Once the cancellation is submitted, nothing waits on the owner.
        std::fs::write(directory.path().join("cancel_tx_hash"), b"0xabc").unwrap();
        assert!(evm_signing_state(&entry).is_none());
        // The same holds for a possibly-signed original kept in pending/.
        let pending = bloom_tx::outbox::OutboxEntry {
            state: OutboxState::Pending,
            ..entry.clone()
        };
        assert!(evm_signing_state(&pending).is_none());
        std::fs::remove_file(directory.path().join("cancel_tx_hash")).unwrap();
        assert!(evm_signing_state(&pending).is_some());

        // Failed entries never project a challenge.
        let failed = bloom_tx::outbox::OutboxEntry {
            state: OutboxState::Failed,
            ..entry
        };
        assert!(evm_signing_state(&failed).is_none());
    }

    #[test]
    fn fee_repair_challenge_binds_the_retry_body_and_unchanged_call() {
        use sha2::Digest as _;
        let directory = tempfile::tempdir().unwrap();
        let outbox = bloom_tx::Outbox::new(directory.path().join("outbox")).unwrap();
        let original: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
            "id": "fee-repair", "wallet": "main", "chain": "polygon", "chain_id": 137,
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "value_wei": "0", "data_hex": "0x12345678", "nonce": 1,
            "gas_limit": 84000, "max_fee_per_gas": "50000000000",
            "max_priority_fee_per_gas": "2500000000", "policy_checks": [],
            "created_ms": 1, "expires_ms": 10000, "status": "pending",
            "action_kind": "contract_call"
        }))
        .unwrap();
        outbox.write_pending(&original, "original plan").unwrap();
        let entry = outbox.read("main", "polygon", "fee-repair").unwrap();
        let mut replacement = original.clone();
        replacement.max_fee_per_gas = Some("60000000000".into());
        replacement.max_priority_fee_per_gas = Some("30000000000".into());
        let request = serde_json::json!({
            "max_fee_per_gas": "60000000000", "max_priority_fee_per_gas": "30000000000"
        });
        outbox
            .write_artefact(
                &entry.dir,
                "replacement_intent.json",
                &serde_json::to_vec(&replacement).unwrap(),
            )
            .unwrap();
        outbox
            .write_artefact(
                &entry.dir,
                "replacement_request.json",
                &serde_json::to_vec(&request).unwrap(),
            )
            .unwrap();
        let signing = serde_json::json!({
            "action_id": "137:fee-repair:replace",
            "canonical_plan_facts_digest": hex::encode(sha2::Sha256::digest(serde_jcs::to_vec(&replacement).unwrap())),
        });
        let root = "wallets/main/0/chains/polygon/outbox";
        let challenge = evm_approval_challenge(&entry, &signing, root, &|_| None).unwrap();
        assert_eq!(
            challenge["retry_path"],
            format!("{root}/pending/fee-repair/replace")
        );
        assert_eq!(challenge["retry_body"], request);
        assert_eq!(
            challenge["plan_path"],
            format!("{root}/pending/fee-repair/replacement_plan.md")
        );
        assert_eq!(challenge["to"], original.to.as_ref().unwrap().as_str());

        // An ordinary approval of a warning-bearing entry retries through
        // confirm.override, the only control that can sign it.
        let mut warned = original.clone();
        warned.id = "warned".into();
        warned.policy_checks = vec![bloom_proto::PolicyCheck {
            rule: "caps.per_tx_usd".into(),
            outcome: bloom_proto::PolicyOutcome::Warn,
            class: bloom_proto::PolicyRuleClass::Soft,
            message: "over cap".into(),
        }];
        outbox.write_pending(&warned, "warned plan").unwrap();
        let warned_entry = outbox.read("main", "polygon", "warned").unwrap();
        let ordinary = serde_json::json!({ "action_id": "137:warned:confirm" });
        let challenge = evm_approval_challenge(&warned_entry, &ordinary, root, &|_| None).unwrap();
        assert_eq!(
            challenge["retry_path"],
            format!("{root}/pending/warned/confirm.override")
        );

        let mut altered = request.clone();
        altered["max_priority_fee_per_gas"] = "25000000000".into();
        outbox
            .write_artefact(
                &entry.dir,
                "replacement_request.json",
                &serde_json::to_vec(&altered).unwrap(),
            )
            .unwrap();
        assert!(evm_approval_challenge(&entry, &signing, root, &|_| None).is_err());
        outbox
            .write_artefact(
                &entry.dir,
                "replacement_request.json",
                &serde_json::to_vec(&request).unwrap(),
            )
            .unwrap();
        replacement.value_wei = "1".into();
        outbox
            .write_artefact(
                &entry.dir,
                "replacement_intent.json",
                &serde_json::to_vec(&replacement).unwrap(),
            )
            .unwrap();
        let changed_signing = serde_json::json!({
            "action_id": "137:fee-repair:replace",
            "canonical_plan_facts_digest": hex::encode(sha2::Sha256::digest(serde_jcs::to_vec(&replacement).unwrap())),
        });
        assert!(evm_approval_challenge(&entry, &changed_signing, root, &|_| None).is_err());
    }

    #[test]
    fn petal_staged_challenge_retries_through_its_petal() {
        let directory = tempfile::tempdir().unwrap();
        let outbox = bloom_tx::Outbox::new(directory.path().join("outbox")).unwrap();
        let staged = |id: &str, origin: Option<serde_json::Value>| {
            let staged: bloom_proto::StagedTx = serde_json::from_value(serde_json::json!({
                "id": id, "wallet": "main", "chain": "arbitrum", "chain_id": 42161,
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value_wei": "0", "data_hex": "0x12345678", "nonce": 1,
                "gas_limit": 84000, "max_fee_per_gas": "50000000000",
                "max_priority_fee_per_gas": "2500000000", "policy_checks": [],
                "created_ms": 1, "expires_ms": 10000, "status": "pending",
                "action_kind": "contract_call", "execution_origin": origin
            }))
            .unwrap();
            outbox.write_pending(&staged, "plan").unwrap();
            outbox.read("main", "arbitrum", id).unwrap()
        };
        let root = "wallets/main/0/chains/arbitrum/outbox";
        let active = |challenge: &mut serde_json::Value| {
            let status = bloom_broker_api::ApprovalPublicStatus {
                approval_id: bloom_broker_api::Digest32::from_bytes([7; 32]),
                wallet_id: bloom_broker_api::Token::new("main").unwrap(),
                state: bloom_broker_api::ApprovalLifecycleState::Active,
                effective_claim_assurance: None,
                ceremony_url: None,
                ceremony_expires_at_ms: None,
            };
            reconcile_approval_challenge(challenge, Some(&status));
            challenge["next"].as_str().unwrap().to_owned()
        };

        // Confirming the raw entry would skip the Petal's confirm-time checks.
        let petal = staged(
            "buy",
            Some(serde_json::json!({
                "petal_id": "petal:pendle", "petal_digest": "ab".repeat(32),
                "petal_version": "v1-package", "route_id": "r000003"
            })),
        );
        let signing = serde_json::json!({ "action_id": "42161:buy:confirm" });
        let installed = |petal: &str| (petal == "pendle").then(|| ("ab".repeat(32), true));
        let mut challenge = evm_approval_challenge(&petal, &signing, root, &installed).unwrap();
        assert!(challenge.get("retry_path").is_none(), "{challenge}");
        assert!(challenge.get("retry_body").is_none(), "{challenge}");
        assert_eq!(challenge["staged_by"], "petals/pendle/");
        let next = active(&mut challenge);
        assert!(
            next.contains("retry through the Petal that staged this entry (petals/pendle/"),
            "{next}"
        );
        assert!(!next.contains("retry_path"), "{next}");

        // After an upgrade the Petal's confirm rejects the old origin, and an
        // origin without a route never had one: no approval can send either.
        let legacy = staged(
            "legacy",
            Some(serde_json::json!({
                "petal_id": "petal:pendle", "petal_digest": "ab".repeat(32),
                "petal_version": "v1-package"
            })),
        );
        let upgraded = |_: &str| Some(("cd".repeat(32), true));
        for (entry, installed) in [
            (&petal, &upgraded as &dyn Fn(&str) -> Option<(String, bool)>),
            (&legacy, &installed),
        ] {
            let mut challenge = evm_approval_challenge(entry, &signing, root, installed).unwrap();
            assert!(challenge.get("retry_path").is_none(), "{challenge}");
            let next = active(&mut challenge);
            assert!(
                next.contains("petals/pendle/ can no longer confirm this entry")
                    && !next.contains("retry through"),
                "{next}"
            );
        }

        // An entry staged directly through the wallet outbox keeps its
        // control, and so does one a Petal staged but does not confirm.
        let direct = staged("send", None);
        let safe = staged(
            "deploy",
            Some(serde_json::json!({
                "petal_id": "petal:safe", "petal_digest": "ef".repeat(32),
                "petal_version": "v1-package", "route_id": "r000001"
            })),
        );
        let stages_only = |petal: &str| (petal == "safe").then(|| ("ef".repeat(32), false));
        for (entry, id) in [(&direct, "send"), (&safe, "deploy")] {
            let signing = serde_json::json!({ "action_id": format!("42161:{id}:confirm") });
            let mut challenge =
                evm_approval_challenge(entry, &signing, root, &stages_only).unwrap();
            assert_eq!(
                challenge["retry_path"],
                format!("{root}/pending/{id}/confirm")
            );
            assert!(challenge.get("staged_by").is_none(), "{challenge}");
            let next = active(&mut challenge);
            assert!(next.contains("write retry_body to retry_path"), "{next}");
        }
    }

    #[test]
    fn challenge_follows_brokers_live_ceremony_link() {
        use bloom_broker_api::{ApprovalLifecycleState, ApprovalPublicStatus, DecimalU64};
        let cached = || {
            serde_json::json!({
                "ceremony_url": "https://example.relay.bloom.directory/ceremony/#cap=old",
                "expiry_ms": 1_000,
            })
        };
        let status = |state, url: Option<&str>, expiry: Option<u64>| ApprovalPublicStatus {
            approval_id: bloom_broker_api::Digest32::from_bytes([7; 32]),
            wallet_id: bloom_broker_api::Token::new("main").unwrap(),
            state,
            effective_claim_assurance: None,
            ceremony_url: url.map(str::to_owned),
            ceremony_expires_at_ms: expiry.map(DecimalU64::new),
        };

        // The hosted page exchanged the capability: Broker omits the link.
        let mut challenge = cached();
        reconcile_approval_challenge(
            &mut challenge,
            Some(&status(
                ApprovalLifecycleState::AwaitingCeremony,
                None,
                None,
            )),
        );
        assert_eq!(challenge["state"], "awaiting_ceremony");
        assert!(challenge["ceremony_url"].is_null());
        assert!(challenge["expiry_ms"].is_null());

        // A live link and expiry come from Broker, not the cache.
        let mut challenge = cached();
        reconcile_approval_challenge(
            &mut challenge,
            Some(&status(
                ApprovalLifecycleState::AwaitingCeremony,
                Some("http://localhost:18734/ceremony/new"),
                Some(2_000),
            )),
        );
        assert_eq!(
            challenge["ceremony_url"],
            "http://localhost:18734/ceremony/new"
        );
        assert_eq!(challenge["expiry_ms"], 2_000);

        // Past the ceremony, the link is withdrawn.
        let mut challenge = cached();
        reconcile_approval_challenge(
            &mut challenge,
            Some(&status(ApprovalLifecycleState::Active, None, None)),
        );
        assert!(challenge["ceremony_url"].is_null());

        // Without a live status, the cached link stays.
        let mut challenge = cached();
        reconcile_approval_challenge(&mut challenge, None);
        assert_eq!(challenge["state"], "unknown");
        assert_eq!(
            challenge["ceremony_url"],
            "https://example.relay.bloom.directory/ceremony/#cap=old"
        );

        // Solana detection uses the challenge schema, not the chain name, so a
        // custom-named Solana chain does not claim that confirm discards it.
        let mut solana_custom = serde_json::json!({
            "schema": "bloom.solana-approval-challenge/1",
            "retry_path": "wallets/main/0/chains/sol-custom/outbox/pending/tx-1/confirm",
        });
        reconcile_approval_challenge(
            &mut solana_custom,
            Some(&status(ApprovalLifecycleState::Cancelled, None, None)),
        );
        assert_eq!(solana_custom["state"], "cancelled");
        let next = solana_custom["next"].as_str().unwrap();
        assert!(!next.contains("discard"), "{next}");
    }

    #[test]
    fn account_segments_are_canonical_decimal_numbers() {
        assert_eq!(parse_account_segment("0"), Some(0));
        assert_eq!(parse_account_segment("17"), Some(17));
        assert_eq!(parse_account_segment("2147483647"), Some(2_147_483_647));
        for rejected in ["", "01", "-1", "1a", "2147483648", "chains", "00"] {
            assert_eq!(parse_account_segment(rejected), None, "{rejected:?}");
        }
    }

    fn derived(profile: DerivationProfile, path: &str) -> DerivedAccountPublic {
        let (key_spec, encoding, public_key) = match profile {
            DerivationProfile::Bip44EvmSecp256k1V1 | DerivationProfile::Bip84BitcoinSecp256k1V1 => {
                (
                    bloom_broker_api::KeySpec::Secp256k1,
                    bloom_broker_api::PublicKeyEncoding::Secp256k1SpkiDer,
                    vec![2u8; 88],
                )
            }
            DerivationProfile::Bip44SolanaSlip10Ed25519V1 => (
                bloom_broker_api::KeySpec::Ed25519,
                bloom_broker_api::PublicKeyEncoding::Ed25519SpkiDer,
                vec![3u8; 44],
            ),
        };
        DerivedAccountPublic {
            key_ref: bloom_broker_api::KeyRef {
                backend: bloom_broker_api::Token::new("local").unwrap(),
                backend_instance: bloom_broker_api::Token::new("w").unwrap(),
                locator: path.to_owned(),
                key_spec,
                public_key_fingerprint: bloom_broker_api::Digest32::from_bytes([7; 32]),
                derivation: None,
            },
            wallet_seed_profile: bloom_broker_api::WalletSeedProfile::Bip39MulticurveV1,
            derivation_profile: profile,
            path: path.to_owned(),
            canonical_public_key: bloom_broker_api::Base64UrlBytes::from_bytes(&public_key),
            public_key_encoding: encoding,
            public_key_fingerprint: bloom_broker_api::Digest32::from_bytes([7; 32]),
            supported_crypto_suites: profile.frozen_crypto_suites().to_vec(),
            chain_projections: Vec::new(),
            lifecycle: AccountLifecycleState::Active,
        }
    }

    #[test]
    fn account_numbers_come_from_the_default_paths_only() {
        let evm = DerivationProfile::Bip44EvmSecp256k1V1;
        let solana = DerivationProfile::Bip44SolanaSlip10Ed25519V1;
        assert_eq!(account_number(&derived(evm, "m/44'/60'/0'/0/0")), Some(0));
        assert_eq!(account_number(&derived(evm, "m/44'/60'/0'/0/12")), Some(12));
        assert_eq!(
            account_number(&derived(solana, "m/44'/501'/0'/0'")),
            Some(0)
        );
        assert_eq!(
            account_number(&derived(solana, "m/44'/501'/12'/0'")),
            Some(12)
        );
        // A different hardened account is a different tree, not a number.
        assert_eq!(account_number(&derived(evm, "m/44'/60'/1'/0/0")), None);
        assert_eq!(account_number(&derived(solana, "m/44'/501'/1'/1'")), None);
    }

    #[test]
    fn holdings_tokens_includes_lido_steth_on_ethereum() {
        let eth = holdings_tokens(1);
        assert!(
            eth.iter().any(|(a, s, d)| s == "stETH"
                && *d == 18
                && *a
                    == "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84"
                        .parse::<alloy::primitives::Address>()
                        .unwrap()),
            "Ethereum holdings_tokens must include canonical stETH"
        );
    }

    /// A Solana approval that expired unused is not asked again under the
    /// same entry, so its next step is a restage, never a retry that "starts
    /// over", whether or not a watch still runs. Others still start over.
    #[test]
    fn an_expired_solana_approval_points_at_restage() {
        use bloom_broker_api::ApprovalLifecycleState as S;
        for watched in [true, false] {
            let (_, next) =
                super::approval_next_step(S::Expired, "write y to confirm", true, watched, true);
            assert!(
                next.contains("restage") && !next.contains("starts over"),
                "{next}"
            );
        }
        let (_, next) =
            super::approval_next_step(S::Expired, "write y to confirm", true, false, false);
        assert!(next.contains("starts over"), "{next}");
    }
}
