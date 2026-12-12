//! Key-free advisory planning views derived from authenticated Broker policy.

use bloom_broker_api::CanonicalWalletPolicy;
use bloom_machine_client::WalletProjection;
use bloom_proto::Policy;

/// Translate the canonical Broker policy fields understood by the legacy EVM
/// planner into a conservative, non-authorizing view. Broker independently
/// enforces the canonical snapshot again before any final signature.
pub fn advisory_evm_policy(projection: &WalletProjection, chain: &str) -> Result<Policy, String> {
    let canonical: CanonicalWalletPolicy =
        serde_json::from_slice(&projection.policy.canonical_policy.decode())
            .map_err(|error| format!("parse canonical Broker policy projection: {error}"))?;
    if canonical.wallet_id != projection.wallet.wallet_id {
        return Err("canonical Broker policy projection names a different wallet".into());
    }

    let mut policy = Policy::default();
    for destination in canonical
        .allowed_destinations
        .iter()
        .filter(|destination| destination.chain.as_str() == chain)
    {
        policy
            .allowlists
            .recipients
            .insert(destination.destination.clone());
    }
    if policy.allowlists.recipients.is_empty() {
        // An empty canonical allow-set denies every declared destination in
        // Broker. Preserve that fail-closed meaning in advisory planning.
        policy
            .allowlists
            .recipients
            .insert("__broker_policy_denies_all_destinations__".into());
    }
    Ok(policy)
}

/// The chain token a Solana destination is allowed under. Policy allows
/// Solana recipients per family, not per cluster: the same token covers
/// devnet and mainnet, and the native transfer's claim declares it.
pub const SOLANA_POLICY_CHAIN: &str = "solana";

/// Prefix of a policy destination that names a Petal class rather than an
/// account. A hand-staged transfer can never match one.
const PETAL_DESTINATION_PREFIX: &str = "petal:";

/// The Solana destinations the canonical Broker policy allows, read from the
/// wallet projection. Advisory only: Broker enforces the same list when it
/// signs, so this can refuse earlier but never allow more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolanaDestinationPreflight {
    /// Allowed accounts, as the policy spells them and as decoded keys.
    allowed: Vec<(String, Option<[u8; 32]>)>,
    /// Petal classes the policy allows; they admit no hand-staged transfer.
    petal_classes: Vec<String>,
}

/// What the policy says about one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolanaDestinationVerdict {
    Allowed,
    /// The policy allows other Solana accounts, not this one.
    NotListed {
        allowed: Vec<String>,
    },
    /// The policy allows no Solana account at all.
    NoneAllowed {
        petal_classes: Vec<String>,
    },
}

impl SolanaDestinationVerdict {
    /// The refusal to report when staging, or `None` when the destination is
    /// allowed. Names the fix: the policy document the owner approves changes to.
    pub fn refusal(&self, destination: &str, wallet: &str) -> Option<String> {
        self.refusal_for_stage(destination, wallet, true)
    }

    /// The refusal to report, tailored to whether the check ran at staging
    /// (`staging = true`) or at confirm (`staging = false`).
    pub fn refusal_for_stage(
        &self,
        destination: &str,
        wallet: &str,
        staging: bool,
    ) -> Option<String> {
        let (not_done, retry) = if staging {
            ("nothing was staged", "stage again")
        } else {
            ("nothing was sent", "confirm again")
        };
        let fix = format!(
            "To allow it, add {{\"chain\":\"{SOLANA_POLICY_CHAIN}\",\"destination\":\"{destination}\"}} to \
             allowed_destinations in wallets/{wallet}/policy.json (the owner approves the \
             change; it allows the address on every Solana cluster), then {retry}."
        );
        match self {
            Self::Allowed => None,
            Self::NotListed { allowed } => Some(format!(
                "destination {destination} is not allowed by the wallet policy for chain \
                 \"{SOLANA_POLICY_CHAIN}\" (allowed: {}); the Broker would refuse the approval, \
                 so {not_done}. {fix}",
                allowed.join(", ")
            )),
            Self::NoneAllowed { petal_classes } if petal_classes.is_empty() => Some(format!(
                "the wallet policy allows no Solana destination, so the Broker would refuse the \
                 approval; {not_done}. {fix}"
            )),
            Self::NoneAllowed { petal_classes } => Some(format!(
                "the wallet policy allows no Solana account, only the Petal classes {}; a \
                 transfer staged by hand cannot match those, and the Broker would refuse the \
                 approval; {not_done}. {fix}",
                petal_classes.join(", ")
            )),
        }
    }
}

impl SolanaDestinationPreflight {
    /// Whether `destination` (base58) is allowed. Accounts compare by their
    /// decoded 32-byte key, as Broker compares them, so a different base58
    /// spelling of the same key matches; anything that does not decode
    /// compares literally.
    pub fn verdict(&self, destination: &str) -> SolanaDestinationVerdict {
        let wanted = solana_key(destination);
        let matches = self
            .allowed
            .iter()
            .any(|(spelling, key)| match (key, &wanted) {
                (Some(key), Some(wanted)) => key == wanted,
                _ => spelling == destination,
            });
        if matches {
            SolanaDestinationVerdict::Allowed
        } else if self.allowed.is_empty() {
            SolanaDestinationVerdict::NoneAllowed {
                petal_classes: self.petal_classes.clone(),
            }
        } else {
            SolanaDestinationVerdict::NotListed {
                allowed: self
                    .allowed
                    .iter()
                    .map(|(spelling, _)| spelling.clone())
                    .collect(),
            }
        }
    }
}

fn solana_key(destination: &str) -> Option<[u8; 32]> {
    bs58::decode(destination)
        .into_vec()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
}

/// Read the Solana destinations the canonical Broker policy allows.
pub fn advisory_solana_destinations(
    projection: &WalletProjection,
) -> Result<SolanaDestinationPreflight, String> {
    let canonical: CanonicalWalletPolicy =
        serde_json::from_slice(&projection.policy.canonical_policy.decode())
            .map_err(|error| format!("parse canonical Broker policy projection: {error}"))?;
    if canonical.wallet_id != projection.wallet.wallet_id {
        return Err("canonical Broker policy projection names a different wallet".into());
    }
    let mut preflight = SolanaDestinationPreflight {
        allowed: Vec::new(),
        petal_classes: Vec::new(),
    };
    for destination in canonical
        .allowed_destinations
        .iter()
        .filter(|destination| destination.chain.as_str() == SOLANA_POLICY_CHAIN)
    {
        match destination
            .destination
            .strip_prefix(PETAL_DESTINATION_PREFIX)
        {
            Some(class) => preflight.petal_classes.push(class.to_owned()),
            None => preflight.allowed.push((
                destination.destination.clone(),
                solana_key(&destination.destination),
            )),
        }
    }
    Ok(preflight)
}

/// Advisory opt-in for native exact transactions, scoped to numeric chain ID.
/// Broker still checks the policy and decodes the exact payload for owner review.
/// Reusable Petal planning must continue using `advisory_evm_policy`.
///
/// The opt-in permits contract creation, which has no recipient address.
/// The engine applies that exemption only to creation. All addressed
/// transactions keep the canonical recipient allowlist.
pub fn advisory_exact_evm_policy(
    projection: &WalletProjection,
    chain: &str,
    chain_id: u64,
) -> Result<Policy, String> {
    let canonical: CanonicalWalletPolicy =
        serde_json::from_slice(&projection.policy.canonical_policy.decode())
            .map_err(|error| format!("parse canonical Broker policy projection: {error}"))?;
    if canonical.wallet_id != projection.wallet.wallet_id {
        return Err("canonical Broker policy projection names a different wallet".into());
    }
    let mut policy = advisory_evm_policy(projection, chain)?;
    if canonical.allowed_destinations.iter().any(|destination| {
        destination.chain.as_str() == format!("evm-{chain_id}")
            && destination.destination == "exact"
    }) {
        policy.allow_contract_creation = true;
    }
    Ok(policy)
}

/// Produce a non-authorizing paid-request planning view. Canonical policy has
/// no legacy HTTP cap fields; Broker evaluates the exact payload and canonical
/// policy before signing, so Machine must not invent persistent local limits.
pub fn advisory_paid_http_policy(projection: &WalletProjection) -> Result<Policy, String> {
    let mut policy = advisory_evm_policy(projection, "paid-http")?;
    policy.payments.enabled = true;
    policy.payments.sessions.enabled = true;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use bloom_broker_api::{
        Base64UrlBytes, CryptoSuite, DecimalU64, Digest32, KeyPublic, KeyRef, KeyRole, KeySpec,
        PolicyDestination, SignedPolicySnapshot, Token, WalletPublic,
    };
    use bloom_machine_client::{ProjectionFreshness, ProjectionVerification};
    use sha2::Digest as _;

    use super::*;

    fn projection(destinations: Vec<PolicyDestination>) -> WalletProjection {
        let wallet_id = Token::new("alice").unwrap();
        let root_key_ref = KeyRef {
            backend: Token::new("test").unwrap(),
            backend_instance: Token::new("projection").unwrap(),
            locator: "alice/root".into(),
            key_spec: KeySpec::Secp256k1,
            public_key_fingerprint: Digest32::from_bytes([1; 32]),
            derivation: None,
        };
        let canonical = serde_jcs::to_vec(&CanonicalWalletPolicy {
            clear_signing: None,
            wallet_id: wallet_id.clone(),
            maximum_approval_lifetime_ms: 60_000,
            allowed_petal_packages: Vec::new(),
            allowed_destinations: destinations,
            required_verifiers: Vec::new(),
        })
        .unwrap();
        WalletProjection {
            wallet: WalletPublic {
                wallet_id: wallet_id.clone(),
                wallet_kind: Token::new("passkey").unwrap(),
                root_key_ref: Some(root_key_ref.clone()),
                key_refs: vec![root_key_ref.clone()],
                policy_version: DecimalU64::new(1),
                policy_digest: Digest32::from_bytes(sha2::Sha256::digest(&canonical).into()),
                wallet_revocation_epoch: DecimalU64::new(0),
            },
            keys: vec![KeyPublic {
                key_ref: root_key_ref,
                role: KeyRole::WalletRoot,
                canonical_public_key: Base64UrlBytes::from_bytes(&[2; 33]),
                addresses: vec!["0x0000000000000000000000000000000000000001".into()],
                supported_crypto_suites: vec![CryptoSuite::Secp256k1Keccak256Recoverable],
            }],
            credentials: Vec::new(),
            policy: SignedPolicySnapshot {
                wallet_id,
                version: DecimalU64::new(1),
                canonical_policy: Base64UrlBytes::from_bytes(&canonical),
                policy_digest: Digest32::from_bytes(sha2::Sha256::digest(&canonical).into()),
                policy_signing_key_id: Token::new("policy-key").unwrap(),
                policy_verifying_key: Base64UrlBytes::from_bytes(&[1; 32]),
                signer_signature: Base64UrlBytes::from_bytes(&[2; 64]),
            },
            accounts: bloom_machine_client::empty_wallet_accounts(
                bloom_broker_api::Token::new("planning").unwrap(),
            ),
            accounts_unavailable: None,
            source_protocol: "bloom.machine-broker.v1".into(),
            response_digest: Digest32::from_bytes([3; 32]),
            observed_at_ms: 1,
            freshness: ProjectionFreshness::Fresh,
            verification: ProjectionVerification::AuthenticatedBroker,
        }
    }

    fn solana_destination(chain: &str, destination: &str) -> PolicyDestination {
        PolicyDestination {
            chain: Token::new(chain).unwrap(),
            destination: destination.to_owned(),
        }
    }

    /// Solana destinations are allowed under the family token `solana`, as
    /// the transfer's claim declares them; an entry under a configured
    /// cluster name does not count, and a Petal class admits no hand-staged
    /// transfer. Accounts compare by decoded key.
    #[test]
    fn solana_destination_preflight_matches_broker_policy_semantics() {
        let allowed = bs58::encode([0xbbu8; 32]).into_string();
        let other = bs58::encode([0xccu8; 32]).into_string();
        let preflight = advisory_solana_destinations(&projection(vec![
            solana_destination("solana", &allowed),
            solana_destination("solana-devnet", &other),
            solana_destination("solana", "petal:pumpfun"),
        ]))
        .unwrap();
        assert_eq!(
            preflight.verdict(&allowed),
            SolanaDestinationVerdict::Allowed
        );
        assert!(
            preflight
                .verdict(&allowed)
                .refusal(&allowed, "alice")
                .is_none()
        );
        let verdict = preflight.verdict(&other);
        assert_eq!(
            verdict,
            SolanaDestinationVerdict::NotListed {
                allowed: vec![allowed.clone()]
            },
            "an entry under the cluster name is not a family permission"
        );
        let refusal = verdict.refusal(&other, "alice").unwrap();
        assert!(
            refusal.contains(&other) && refusal.contains(&allowed),
            "{refusal}"
        );
        assert!(
            refusal.contains("wallets/alice/policy.json")
                && refusal.contains("every Solana cluster"),
            "{refusal}"
        );

        // No Solana account at all, only a Petal class.
        let petal_only = advisory_solana_destinations(&projection(vec![solana_destination(
            "solana",
            "petal:pumpfun",
        )]))
        .unwrap();
        let verdict = petal_only.verdict(&allowed);
        assert_eq!(
            verdict,
            SolanaDestinationVerdict::NoneAllowed {
                petal_classes: vec!["pumpfun".into()]
            }
        );
        assert!(
            verdict
                .refusal(&allowed, "alice")
                .unwrap()
                .contains("Petal classes pumpfun")
        );

        // Nothing for Solana.
        let none = advisory_solana_destinations(&projection(vec![solana_destination(
            "base",
            "0x00000000000000000000000000000000000000bb",
        )]))
        .unwrap();
        assert_eq!(
            none.verdict(&allowed),
            SolanaDestinationVerdict::NoneAllowed {
                petal_classes: Vec::new()
            }
        );
        assert!(
            none.verdict(&allowed)
                .refusal(&allowed, "alice")
                .unwrap()
                .contains("allows no Solana destination")
        );
    }

    #[test]
    fn a_petal_destination_entry_reaches_the_planner_unchanged() {
        // `petal:<name>` is not an address: the planner passes it through and
        // the policy engine matches it against the Petal that staged the
        // transaction. It must also stop the deny-all sentinel being added.
        let policy = advisory_evm_policy(
            &projection(vec![PolicyDestination {
                chain: Token::new("arbitrum").unwrap(),
                destination: "petal:near-intents".into(),
            }]),
            "arbitrum",
        )
        .unwrap();
        assert!(policy.allowlists.recipients.contains("petal:near-intents"));
        assert!(
            !policy
                .allowlists
                .recipients
                .contains("__broker_policy_denies_all_destinations__")
        );
        // It is scoped to its chain like any other destination.
        let elsewhere = advisory_evm_policy(
            &projection(vec![PolicyDestination {
                chain: Token::new("arbitrum").unwrap(),
                destination: "petal:near-intents".into(),
            }]),
            "base",
        )
        .unwrap();
        assert!(
            elsewhere
                .allowlists
                .recipients
                .contains("__broker_policy_denies_all_destinations__")
        );
    }

    #[test]
    fn exact_opt_in_is_numeric_chain_scoped_and_does_not_broaden_petal_planning() {
        let projection = projection(vec![PolicyDestination {
            chain: Token::new("evm-31337").unwrap(),
            destination: "exact".into(),
        }]);
        assert!(
            advisory_exact_evm_policy(&projection, "anvil", 31337)
                .unwrap()
                .allow_contract_creation
        );
        assert!(
            !advisory_exact_evm_policy(&projection, "anvil", 1)
                .unwrap()
                .allowlists
                .recipients
                .is_empty()
        );
        assert!(
            !advisory_evm_policy(&projection, "anvil")
                .unwrap()
                .allowlists
                .recipients
                .is_empty()
        );
    }

    /// The opt-in lifts the recipient allowlist, which is the one rule a
    /// contract creation cannot satisfy. It must not discard the rest of the
    /// advisory policy on the way: a bare `Policy::default()` returned
    /// whatever `Policy` happens to default to today, so any field the
    /// canonical projection later contributes would be dropped here without
    /// anyone deciding to drop it.
    #[test]
    fn the_exact_opt_in_lifts_the_recipient_rule_and_nothing_else() {
        let allowed = "0x0000000000000000000000000000000000000001";
        let opted_in = projection(vec![
            PolicyDestination {
                chain: Token::new("evm-31337").unwrap(),
                destination: "exact".into(),
            },
            PolicyDestination {
                chain: Token::new("anvil").unwrap(),
                destination: allowed.into(),
            },
        ]);

        let lifted = advisory_exact_evm_policy(&opted_in, "anvil", 31337).unwrap();
        assert!(lifted.allow_contract_creation);
        assert!(lifted.allowlists.recipients.contains(allowed));

        // Everything else is whatever `advisory_evm_policy` produced, field
        // for field, so the two cannot drift apart.
        let base = advisory_evm_policy(&opted_in, "anvil").unwrap();
        assert!(base.allowlists.recipients.contains(allowed));
        assert_eq!(
            serde_json::to_value(bloom_proto::Policy {
                allowlists: Default::default(),
                ..base
            })
            .unwrap(),
            serde_json::to_value(bloom_proto::Policy {
                allowlists: Default::default(),
                ..lifted
            })
            .unwrap(),
            "the opt-in must change only the recipient allowlist"
        );

        // Without the opt-in for this chain, nothing is lifted.
        let other = advisory_exact_evm_policy(&opted_in, "anvil", 1).unwrap();
        assert!(!other.allow_contract_creation);
        assert!(other.allowlists.recipients.contains(allowed));
    }

    #[test]
    fn canonical_destinations_become_chain_scoped_advisory_allowlist() {
        let allowed = "0x0000000000000000000000000000000000000001";
        let policy = advisory_evm_policy(
            &projection(vec![PolicyDestination {
                chain: Token::new("ethereum").unwrap(),
                destination: allowed.into(),
            }]),
            "ethereum",
        )
        .unwrap();
        assert!(policy.allowlists.recipients.contains(allowed));
        let other_chain = advisory_evm_policy(
            &projection(vec![PolicyDestination {
                chain: Token::new("ethereum").unwrap(),
                destination: allowed.into(),
            }]),
            "base",
        )
        .unwrap();
        assert!(
            other_chain
                .allowlists
                .recipients
                .contains("__broker_policy_denies_all_destinations__")
        );
    }
}
