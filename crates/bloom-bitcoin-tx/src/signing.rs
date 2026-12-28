use std::future::Future;
use std::pin::Pin;

use bloom_broker_api::{
    ApprovalLifecycleState, AssetId, BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES,
    BITCOIN_SYSTEM_TRANSFER_VERIFIER_ID, ClaimAssurance, CryptoSuite, DecimalU64, DecimalU256,
    DeclaredDebit, DeclaredDestination, DeclaredFee, Digest32, KeyRef, OperationId,
    ProtocolErrorCode, ProvenanceCatalog, ProvenanceSubject, RequestNonce, SystemChainContext,
    SystemUseClaim, Token, ValueLimit,
};
use bloom_machine_client::{
    ExactPayloadBatchSignRequest, ExactPayloadSignOutcome, MachineBrokerClient,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

pub const BITCOIN_CONFIRM_ACTION_CLASS: &str = "bitcoin.transfer.confirm";
const BITCOIN_APPROVAL_OPERATION_DOMAIN: &[u8] = b"bloom-bitcoin-approval-operation/v1";
const BITCOIN_SIGNING_OPERATION_DOMAIN: &[u8] = b"bloom-bitcoin-signing-operation/v1";
const BITCOIN_REQUEST_NONCE_DOMAIN: &[u8] = b"bloom-bitcoin-request-nonce/v1";

#[derive(Serialize)]
struct BitcoinTransferEvidence<'a> {
    unsigned_tx_hex: &'a str,
    prev_txs_hex: &'a [String],
}

#[derive(Debug, Clone)]
pub enum BitcoinSignOutcome {
    /// One 65-byte recoverable secp256k1 signature `(r, s, v)` per input.
    Signed { signatures: Vec<[u8; 65]> },
    /// Owner passkey approval is required before signing.
    ApprovalRequired {
        approval_id: Digest32,
        ceremony_url: String,
        ceremony_expires_at_ms: u64,
    },
}

pub struct SignBitcoinTransferRequest<'a> {
    pub entry_id: &'a str,
    pub wallet_id: &'a str,
    pub account_key_ref: KeyRef,
    pub unsigned_tx_hex: &'a str,
    pub prev_txs_hex: &'a [String],
    pub preimage_sha256s: &'a [[u8; 32]],
    pub destination: &'a str,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub genesis_hash: &'a str,
    pub approval_id: Option<Digest32>,
    pub approval_attempt: u32,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub canonical_plan_facts_digest: Digest32,
}

#[derive(Debug, Clone)]
pub enum BitcoinApprovalStatus {
    Pending {
        ceremony_url: Option<String>,
        ceremony_expires_at_ms: Option<u64>,
    },
    Active,
    /// Approval was consumed by a signing request; Broker may already hold the
    /// completed signing result under the current `signing_operation_id`.
    Exhausted,
    Cancelled,
    Terminal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitcoinSignError {
    Conflict(String),
    Permanent(String),
    Transient(String),
}

impl BitcoinSignError {
    pub fn from_protocol(err: bloom_broker_api::ProtocolError) -> Self {
        let message = format!("Broker signing failed: {err}");
        match err.code {
            ProtocolErrorCode::OperationIdConflict => Self::Conflict(message),
            ProtocolErrorCode::MalformedFrame
            | ProtocolErrorCode::LimitExceededFrame
            | ProtocolErrorCode::UnknownField
            | ProtocolErrorCode::UnknownMethod
            | ProtocolErrorCode::SelectorMismatch
            | ProtocolErrorCode::SuiteNotAllowed
            | ProtocolErrorCode::KeyrefMismatch
            | ProtocolErrorCode::LimitExceededOperations
            | ProtocolErrorCode::LimitExceededSignatures
            | ProtocolErrorCode::LimitExceededValue
            | ProtocolErrorCode::LimitExceededRate
            | ProtocolErrorCode::SignerRateBackstopDenied
            | ProtocolErrorCode::ClaimInvalid
            | ProtocolErrorCode::ProvenanceMismatch
            | ProtocolErrorCode::CeremonyKindMismatch
            | ProtocolErrorCode::QuotaExceeded
            | ProtocolErrorCode::BackendUnsupported
            | ProtocolErrorCode::BackendInvalidRequest => Self::Permanent(message),
            _ => Self::Transient(message),
        }
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }

    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Permanent(_))
    }
}

impl std::fmt::Display for BitcoinSignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(m) | Self::Permanent(m) | Self::Transient(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for BitcoinSignError {}

pub trait BitcoinSigningBackend: Send + Sync {
    fn sign_transfer<'a>(
        &'a self,
        request: SignBitcoinTransferRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<BitcoinSignOutcome, BitcoinSignError>> + Send + 'a>>;

    fn approval_status<'a>(
        &'a self,
        approval_id: Digest32,
    ) -> Pin<Box<dyn Future<Output = Result<BitcoinApprovalStatus, String>> + Send + 'a>>;

    /// Recover a completed signing result for a previous `signing_operation_id`
    /// when approval is already `Exhausted` or Broker reports an operation ID
    /// conflict after a lost response.
    #[allow(clippy::type_complexity)]
    fn recover_signed_transfer<'a>(
        &'a self,
        _operation_id: OperationId,
        _expected_inputs: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<[u8; 65]>>, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    /// Best-effort cancellation of an open owner approval ceremony when a
    /// pending transfer is discarded.
    fn cancel_ceremony<'a>(
        &'a self,
        _operation_id: OperationId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

pub fn bitcoin_approval_operation_id(
    entry_id: &str,
    unsigned_tx_hex: &str,
    prev_txs_hex: &[String],
    approval_attempt: u32,
) -> Result<OperationId, String> {
    let evidence = BitcoinTransferEvidence {
        unsigned_tx_hex,
        prev_txs_hex,
    };
    let evidence_bytes = serde_json::to_vec(&evidence).map_err(|e| e.to_string())?;
    let attempt_bytes = approval_attempt.to_le_bytes();
    Ok(deterministic_op_id(
        BITCOIN_APPROVAL_OPERATION_DOMAIN,
        entry_id.as_bytes(),
        &evidence_bytes,
        &attempt_bytes,
    ))
}

pub fn bitcoin_signing_operation_id(
    entry_id: &str,
    unsigned_tx_hex: &str,
    prev_txs_hex: &[String],
    approval_attempt: u32,
) -> Result<OperationId, String> {
    let evidence = BitcoinTransferEvidence {
        unsigned_tx_hex,
        prev_txs_hex,
    };
    let evidence_bytes = serde_json::to_vec(&evidence).map_err(|e| e.to_string())?;
    let attempt_bytes = approval_attempt.to_le_bytes();
    Ok(deterministic_op_id(
        BITCOIN_SIGNING_OPERATION_DOMAIN,
        entry_id.as_bytes(),
        &evidence_bytes,
        &attempt_bytes,
    ))
}

pub struct BitcoinTransferSigner {
    broker: MachineBrokerClient,
    subject: ProvenanceSubject,
    provenance_digest: Digest32,
}

impl BitcoinTransferSigner {
    pub fn from_catalog(
        broker: MachineBrokerClient,
        catalog: &ProvenanceCatalog,
    ) -> Result<Self, String> {
        let record = catalog
            .records
            .iter()
            .find(|record| {
                matches!(
                    &record.subject,
                    ProvenanceSubject::System { operation_class, .. }
                        if operation_class.as_str() == BITCOIN_CONFIRM_ACTION_CLASS
                )
            })
            .ok_or_else(|| {
                format!("installer provenance does not authorize {BITCOIN_CONFIRM_ACTION_CLASS}")
            })?;
        let provenance_digest = record.digest().map_err(|e| e.to_string())?;
        Ok(Self {
            broker,
            subject: record.subject.clone(),
            provenance_digest,
        })
    }

    pub async fn sign_transfer(
        &self,
        request: SignBitcoinTransferRequest<'_>,
    ) -> Result<BitcoinSignOutcome, BitcoinSignError> {
        let evidence = BitcoinTransferEvidence {
            unsigned_tx_hex: request.unsigned_tx_hex,
            prev_txs_hex: request.prev_txs_hex,
        };
        let evidence_bytes = serde_json::to_vec(&evidence)
            .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?;
        let evidence_digest = Digest32::from_bytes(Sha256::digest(&evidence_bytes).into());

        let ordered_hashes: Vec<Digest32> = request
            .preimage_sha256s
            .iter()
            .map(|p| Digest32::from_bytes(Sha256::digest(p).into()))
            .collect();
        let preimages: Vec<Vec<u8>> = request
            .preimage_sha256s
            .iter()
            .map(|p| p.to_vec())
            .collect();

        let maximum_native_debit = request
            .amount_sats
            .checked_add(request.fee_sats)
            .ok_or_else(|| {
                BitcoinSignError::Permanent("Bitcoin transfer amount plus fee overflows u64".into())
            })?;

        let attempt_bytes = request.approval_attempt.to_le_bytes();
        let entry_id_bytes = request.entry_id.as_bytes();
        let request_nonce = deterministic_nonce(
            BITCOIN_REQUEST_NONCE_DOMAIN,
            entry_id_bytes,
            &evidence_bytes,
            &attempt_bytes,
        );
        let approval_operation_id = bitcoin_approval_operation_id(
            request.entry_id,
            request.unsigned_tx_hex,
            request.prev_txs_hex,
            request.approval_attempt,
        )
        .map_err(BitcoinSignError::Permanent)?;
        let signing_operation_id = bitcoin_signing_operation_id(
            request.entry_id,
            request.unsigned_tx_hex,
            request.prev_txs_hex,
            request.approval_attempt,
        )
        .map_err(BitcoinSignError::Permanent)?;

        let system_use_claim = SystemUseClaim {
            component_id: Token::new("bloom-machine")
                .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            action_class: Token::new(BITCOIN_CONFIRM_ACTION_CLASS)
                .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            operation_class: Token::new("bitcoin.native-transfer")
                .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
            payload_digest: evidence_digest.clone(),
            ordered_hashes: ordered_hashes.clone(),
            declared_debits: vec![DeclaredDebit {
                asset: AssetId {
                    chain: Token::new("bitcoin")
                        .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                    asset: "native".to_owned(),
                },
                amount: DecimalU256::parse(request.amount_sats.to_string())
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            }],
            declared_destinations: vec![DeclaredDestination {
                chain: Token::new("bitcoin")
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                destination: request.destination.to_owned(),
            }],
            declared_fee: DeclaredFee::Fee {
                chain: Token::new("bitcoin")
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                asset: "native".to_owned(),
                amount: DecimalU256::parse(request.fee_sats.to_string())
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            },
            nonce: request_nonce.clone(),
            chain_context: SystemChainContext {
                chain_family: Token::new("bitcoin")
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                genesis_hash: request.genesis_hash.to_owned(),
                recent_blockhash: String::new(),
                last_valid_block_height: DecimalU64::new(0),
            },
            claim_assurance: ClaimAssurance::ProofVerified {
                verifier_id: Token::new(BITCOIN_SYSTEM_TRANSFER_VERIFIER_ID)
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                verifier_digest: Digest32::from_bytes(
                    BITCOIN_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES,
                ),
                proof_digest: evidence_digest,
            },
        };

        let value_limit = ValueLimit {
            asset: AssetId {
                chain: Token::new("bitcoin")
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                asset: "native".to_owned(),
            },
            lifetime: DecimalU256::parse(maximum_native_debit.to_string())
                .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
            rolling_windows: Vec::new(),
        };

        let outcome = self
            .broker
            .sign_exact_payload_batch_recovering(ExactPayloadBatchSignRequest {
                message_review_payload: None,
                wallet_id: Token::new(request.wallet_id)
                    .map_err(|e| BitcoinSignError::Permanent(e.to_string()))?,
                preimages,
                claimed_hashes: ordered_hashes,
                crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
                provenance: self.subject.clone(),
                provenance_digest: self.provenance_digest.clone(),
                activation_mode: None,
                approval_operation_id,
                signing_operation_id,
                request_nonce,
                issued_at_ms: DecimalU64::new(request.issued_at_ms),
                expires_at_ms: DecimalU64::new(request.expires_at_ms),
                canonical_plan_facts_digest: request.canonical_plan_facts_digest,
                approval_id: request.approval_id,
                petal_use_claim: None,
                system_use_claim: Some(system_use_claim),
                claim_assurance_evidence: Some(evidence_bytes),
                approval_value_limits: vec![value_limit],
                account_key_ref: Some(request.account_key_ref),
            })
            .await
            .map_err(BitcoinSignError::from_protocol)?;

        match outcome {
            ExactPayloadSignOutcome::Signed(signed) => {
                if signed.signatures.len() != request.preimage_sha256s.len() {
                    return Err(BitcoinSignError::Transient(format!(
                        "Signer returned {} signatures for {} inputs",
                        signed.signatures.len(),
                        request.preimage_sha256s.len()
                    )));
                }
                let mut sigs = Vec::with_capacity(signed.signatures.len());
                for (i, sig) in signed.signatures.iter().enumerate() {
                    let raw = sig.bytes.decode();
                    let arr: [u8; 65] = raw.try_into().map_err(|_| {
                        BitcoinSignError::Transient(format!("input {i} signature is not 65 bytes"))
                    })?;
                    sigs.push(arr);
                }
                Ok(BitcoinSignOutcome::Signed { signatures: sigs })
            }
            ExactPayloadSignOutcome::ApprovalRequired(prepared) => {
                Ok(BitcoinSignOutcome::ApprovalRequired {
                    approval_id: prepared.approval_id,
                    ceremony_url: prepared.ceremony_url,
                    ceremony_expires_at_ms: prepared.ceremony_expires_at_ms.get(),
                })
            }
        }
    }

    pub async fn approval_status(
        &self,
        approval_id: Digest32,
    ) -> Result<BitcoinApprovalStatus, String> {
        match self.broker.approval_status(approval_id).await {
            Ok(status) => match status.state {
                ApprovalLifecycleState::Prepared | ApprovalLifecycleState::AwaitingCeremony => {
                    Ok(BitcoinApprovalStatus::Pending {
                        ceremony_url: status.ceremony_url,
                        ceremony_expires_at_ms: status.ceremony_expires_at_ms.map(|v| v.get()),
                    })
                }
                ApprovalLifecycleState::Active => Ok(BitcoinApprovalStatus::Active),
                ApprovalLifecycleState::Exhausted => Ok(BitcoinApprovalStatus::Exhausted),
                ApprovalLifecycleState::Cancelled => Ok(BitcoinApprovalStatus::Cancelled),
                ApprovalLifecycleState::Orphaned
                | ApprovalLifecycleState::Expired
                | ApprovalLifecycleState::Revoked
                | ApprovalLifecycleState::Failed => Ok(BitcoinApprovalStatus::Terminal),
            },
            Err(err) => Err(format!("Broker approval_status failed: {err}")),
        }
    }

    pub async fn recover_signed_transfer(
        &self,
        operation_id: OperationId,
        expected_inputs: usize,
    ) -> Result<Option<Vec<[u8; 65]>>, String> {
        let status = match self.broker.operation_status(operation_id.clone()).await {
            Ok(status) => status,
            Err(err) if err.code == bloom_broker_api::ProtocolErrorCode::ApprovalNotFound => {
                return Ok(None);
            }
            Err(err) => return Err(format!("Broker operation_status failed: {err}")),
        };
        if status.operation_id != operation_id {
            return Err("Broker operation_status returned mismatched operation_id".to_owned());
        }
        let Some(signed) = status.result else {
            return Ok(None);
        };
        if signed.signatures.len() != expected_inputs {
            return Err(format!(
                "Signer returned {} signatures for {} inputs",
                signed.signatures.len(),
                expected_inputs
            ));
        }
        let mut sigs = Vec::with_capacity(signed.signatures.len());
        for (i, sig) in signed.signatures.iter().enumerate() {
            let raw = sig.bytes.decode();
            let arr: [u8; 65] = raw
                .try_into()
                .map_err(|_| format!("input {i} signature is not 65 bytes"))?;
            sigs.push(arr);
        }
        Ok(Some(sigs))
    }

    pub async fn cancel_ceremony(&self, operation_id: OperationId) -> Result<(), String> {
        self.broker
            .cancel_ceremony(operation_id)
            .await
            .map(|_| ())
            .map_err(|err| format!("Broker cancel_ceremony failed: {err}"))
    }
}

impl BitcoinSigningBackend for BitcoinTransferSigner {
    fn sign_transfer<'a>(
        &'a self,
        request: SignBitcoinTransferRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<BitcoinSignOutcome, BitcoinSignError>> + Send + 'a>>
    {
        Box::pin(BitcoinTransferSigner::sign_transfer(self, request))
    }

    fn approval_status<'a>(
        &'a self,
        approval_id: Digest32,
    ) -> Pin<Box<dyn Future<Output = Result<BitcoinApprovalStatus, String>> + Send + 'a>> {
        Box::pin(BitcoinTransferSigner::approval_status(self, approval_id))
    }

    fn recover_signed_transfer<'a>(
        &'a self,
        operation_id: OperationId,
        expected_inputs: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<[u8; 65]>>, String>> + Send + 'a>> {
        Box::pin(BitcoinTransferSigner::recover_signed_transfer(
            self,
            operation_id,
            expected_inputs,
        ))
    }

    fn cancel_ceremony<'a>(
        &'a self,
        operation_id: OperationId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(BitcoinTransferSigner::cancel_ceremony(self, operation_id))
    }
}

fn deterministic_op_id(
    domain: &[u8],
    entry_id_bytes: &[u8],
    evidence_bytes: &[u8],
    attempt_bytes: &[u8],
) -> OperationId {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(entry_id_bytes);
    h.update([0u8]);
    h.update(evidence_bytes);
    h.update(attempt_bytes);
    OperationId::new(hex::encode(h.finalize())).expect("64-hex sha256 is a valid OperationId")
}

fn deterministic_nonce(
    domain: &[u8],
    entry_id_bytes: &[u8],
    evidence_bytes: &[u8],
    attempt_bytes: &[u8],
) -> RequestNonce {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(entry_id_bytes);
    h.update([0u8]);
    h.update(evidence_bytes);
    h.update(attempt_bytes);
    let digest = hex::encode(h.finalize());
    RequestNonce::new(&digest[..32]).expect("32-hex sha256 prefix is a valid RequestNonce")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_ids_and_nonces_are_valid_wire_types() {
        let op = deterministic_op_id(b"op:", b"btc-1", b"ev", &0u64.to_be_bytes());
        assert_eq!(op.as_str().len(), 64);
        let nonce = deterministic_nonce(b"nonce:", b"btc-1", b"ev", &0u64.to_be_bytes());
        assert_eq!(nonce.as_str().len(), 32);
        let nonce2 = deterministic_nonce(b"nonce:", b"btc-2", b"ev", &0u64.to_be_bytes());
        assert_ne!(nonce.as_str(), nonce2.as_str());
    }
}
