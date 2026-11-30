# Durable-nonce design for native SOL transfers

**Status:** design for owner review. Nothing here is implemented in this
checkout. No Signer change is proposed; the Signer keeps exact-byte matching
and signs exactly the approved bytes.

**Decides against:** the blockhash-normalization drafts (bloom#299,
bloom-broker#72, bloom-signer#56, closed unmerged) and the five-minute
"blockhash-independent Exact" proposal on bloom#259. pm#58 paused that line
pending Solana-team guidance and leans toward preserving exact-byte approval.

**Read first:** pm#58 (the decision record), bloom#259 (mainnet evidence and
the normalization proposal), bloom#231 (the ~11-minute ceremony that
settled on restage-carry), `docs/specs/2026-08-18-solana-confirmation-and-fee-advisory.md`
(which lists durable nonces as out of scope for v1) and
`docs/specs/2026-08-18-solana-provenance-catalog.md` (how a Machine action
class is authorized).

## 0. A fact that bounds everything below

Solana is retiring durable nonces. The Solana Foundation's upgrade page,
"Durable Nonce Deprecation", says durable-nonce transactions are to be
replaced by on-chain offline-signer programs and removed about six months after
a replacement is audited and live on mainnet. Anza's draft SIMD-0723
(filed 2026-11-05) disables the nonce *create*, *advance* and *upgrade*
instructions, keeps *withdraw* and *authorize* so funds can be recovered, and
states it will not activate on mainnet-beta before 2027-05-05. The draft is
under review and its timeline is not yet aligned with the Foundation page.
The trigger was the Drift exploit (~$270M), where pre-signed nonce
transactions were executed long after signing.

Consequences for this design:

- Anything built here has a service life measured in months, and its core
  instruction (`AdvanceNonceAccount`) is the one being disabled.
- The exploit pattern Solana is removing is exactly the property this design
  relies on: a signed transaction that stays executable until someone advances
  the nonce. Section 6 treats that as the primary risk, not a footnote.
- The Solana-team question pm#58 wants asked (section 8) now has a sharper
  form: whether Bloom should build on nonces at all, or wait for the
  offline-signer program and shape its approval to that.

The rest of this document is the complete design as requested, so the owner
can compare it against the alternatives with the costs visible.

## 1. What the current code does, and why 60 s is the ceiling

A native transfer is one legacy message built by
`build_transfer_message` in `crates/bloom-solana-tx/src/message.rs`
(`account_keys = [fee_payer, destination, system_program]`, one transfer
instruction, header `{1, 0, 1}`, 150 bytes). The staged record
`StagedSolanaTransfer` (`crates/bloom-solana-tx/src/types.rs`) is
write-once and pins `blockhash`, `last_valid_block_height`, `message_b64`
and `payload_digest_hex`; its doc comment says "there is no nonce".

In `crates/bloom-solana-tx/src/engine.rs`:

- `stage_with_id` fetches `get_latest_blockhash`, builds the message, quotes
  the fee with `get_fee_for_message`, deduplicates by message bytes
  (`find_by_message`) and sets `expires_ms` from `blockhash_expiry_ms`.
- `sign` calls `require_fresh_blockhash` first, then
  `SolanaTransferSigner::sign_transfer` with
  `expires_at_ms = now + SIGN_TTL_MS` (`SIGN_TTL_MS = 60_000`, line 39).
- `broadcast` re-verifies the recorded signature, calls
  `require_fresh_blockhash` again, writes the broadcast attempt before any
  network effect, simulates, then sends.
- `restage_expired` refuses while `current <= last_valid_block_height`, then
  stages a replacement that needs a new approval.
- `cancel` is legal until a broadcast attempt exists.

In `crates/bloom-solana-tx/src/signing.rs`, `sign_transfer` builds the
`SystemUseClaim` with `chain_context.recent_blockhash` and
`last_valid_block_height`, `claim_assurance: ProofVerified { verifier_id:
solana-system-transfer-v1, verifier_digest, proof_digest = sha256(message) }`,
and derives `approval_operation_id`, `signing_operation_id` and the request
nonce from the message bytes. The approval therefore binds the exact bytes,
blockhash included.

The Broker's compiled verifier (`SolanaSystemTransferVerifier::verify_system`,
`bloom-broker/crates/bloom-broker/src/assurance_verifiers.rs`) re-parses the
message with `bloom_solana_verify::verify_native_transfer`
(`bloom-broker/crates/bloom-solana-verify/src/verifier.rs`), which admits
only the three-account single-instruction shape, and then requires
`verified.recent_blockhash == claim.chain_context.recent_blockhash` and the
declared fee to equal `signer_count × 5_000`. The verifier's identity is
`SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES` in
`bloom-broker/crates/bloom-broker-api/src/claims.rs`, recomputed from the
crate's sources by `artifact.rs`, and pinned by wallet policy through
`RequiredVerifier` (`bloom-broker-api/src/policy.rs`), enforced at
`authority.rs` (`POLICY_VERIFIER_UNAVAILABLE`).

The VFS `confirm` arm in `write_solana_outbox`
(`crates/bloom-vfs/src/handlers/wallets.rs`) reads the `approval_id` from
`approval_challenge.json`, calls `engine.sign`, writes the challenge on
`ApprovalRequired`, and on `Signed` clears it and calls `engine.broadcast`.
The daemon's sweep (`crates/bloom-daemon/src/lib.rs`, `solana_outbox.sweep_expired`)
uses `SolanaOutbox::sweep_expired_with_statuses`, which expires a pending
entry only when `now >= expires_ms` **and** the live height has passed
`last_valid_block_height`. The reconciler (`reconcile_one` in
`crates/bloom-solana-tx/src/reconcile.rs`) probes every endpoint once the
height passes `last_valid_block_height` and writes `unresolved.md` if no
endpoint has seen the signature.

The "sign and broadcast the moment the owner approves" completer
(`spawn_solana_approval_completer`) referenced in the task is not present in
this checkout, on any local branch, or in any sibling worktree (checked
2026-11-27, `fix/audit-journal-ctime` at `75e29051`, which pins Broker
`220fe8de` in `Cargo.toml` and Signer `ea1f7bc9` in
`crates/bloom-it/Cargo.toml`; the sibling Broker checkout sits at `94c4222`).
Section 5.6 designs the interaction against the `confirm` arm that is present
and names what a completer must additionally do.

Two independent clocks limit the owner today: the blockhash (~60 s of block
production) and the approval TTL (`SIGN_TTL_MS`). Durable nonces remove the
first. The second is Bloom's to set either way.

## 2. Nonce account lifecycle per wallet account

### 2.1 Facts about the account (verify on devnet before implementation)

- A nonce account is owned by the System Program, holds 80 bytes
  (version `u32`, state `u32`, authority `[u8;32]`, durable nonce `[u8;32]`,
  `lamports_per_signature u64`), and must stay rent-exempt. pm#58 measured
  `getMinimumBalanceForRentExemption(80)` = **1,056,640 lamports** on mainnet
  on 2026-09-15; re-measure at implementation time.
- The stored nonce is a domain-separated hash of a blockhash
  (`DURABLE_NONCE` prefix), so it can never collide with a recent blockhash.
  It changes only when advanced.
- `AdvanceNonceAccount` (System instruction 4) takes
  `[nonce_account (writable), RecentBlockhashes sysvar
  SysvarRecentB1ockHashes11111111111111111111, nonce_authority (signer)]`.
  It must be instruction 0 and the message's `recent_blockhash` field must
  equal the stored nonce, or the runtime treats the transaction as an ordinary
  one and the stale-blockhash check applies. SIMD-0242 (activated) also
  requires the nonce account to be a static account key.
- When a nonce transaction passes validation and then fails in execution, the
  nonce is still advanced and the fee charged (Anza, "Durable Transaction
  Nonces"). SIMD-0297 (in review, not activated) changes how *invalid* nonce
  transactions are recorded in blocks, not this.
- `WithdrawNonceAccount` (5) and `AuthorizeNonceAccount` (7) require the
  authority; these remain after the SIMD-0723 deprecation.

### 2.2 Who creates and funds it

The wallet account itself: the derived Solana child that is already the fee
payer and signer for transfers (the `KeyRef` pinned by
`account_fingerprint`/`account_derivation_path` on every staged entry). It
pays the rent-exempt balance (≈ 0.00106 SOL) plus the 5,000-lamport fee from
its own balance. No other key is introduced.

**Nonce authority = the same wallet account key.** This keeps the Signer
unchanged (one Ed25519 key, one signature per message) and keeps the
verifier's single-signer rule (`num_required_signatures == 1`).

### 2.3 Address: derive it, do not store a keypair

`CreateAccount` requires the new account to co-sign, which would need a
second key the Signer does not hold. Use `CreateAccountWithSeed`
(System instruction 3): `address = sha256(base ‖ seed ‖ owner)` with
`base = wallet account key`, `owner = System Program`,
`seed = "bloom-nonce-<n>"`. Only `base` signs. The Machine can recompute the
address from the public key alone, so no new durable Machine state names
it; `getAccountInfo` on the derived address tells whether it exists.

### 2.4 The one-time creation transaction

Shape (legacy, single signer, two instructions, recent blockhash):

```
account_keys = [wallet_key (signer, writable), nonce_account (writable),
                system_program, RecentBlockhashes sysvar, Rent sysvar]
ix0 = CreateAccountWithSeed { base: wallet_key, seed, lamports: rent, space: 80, owner: system }
ix1 = InitializeNonceAccount { authority: wallet_key }   // accounts [nonce, recent_blockhashes, rent]
```

It is a recent-blockhash transaction, so its approval has exactly today's
60-second problem. Options, in order of preference:

1. **Accept it.** Creation happens once per wallet account, is not
   time-sensitive, and can be retried with a fresh blockhash and a new
   approval until it lands. The agent-facing doc should say so plainly.
2. Create the nonce account as part of a *first transfer* under one approval.
   Rejected: it needs a three-instruction shape with two debits and makes the
   first transfer the one that cannot be slow.

Approval path: a new Machine action class, provisionally
`solana.nonce.create`, in the provenance catalog
(`packaging/triad/linux/config/provenance-catalog.unsigned.json` holds the
template; spec `2026-08-18-solana-provenance-catalog.md`), with
`operation_classes = [{ operation_class: "solana.nonce-account-create",
fee_asset: solana:native }]`. Its `SystemUseClaim` declares one debit (the
rent, asset `solana:native`) to one destination (the derived nonce account),
and the fee. The Broker verifier gains a third admitted shape for it
(section 4). The catalog is installer-signed, so this is a packaging change
with release conformance implications (`crates/bloom-it/tests/triad_release.rs`
already checks the Solana record).

### 2.5 How many nonce accounts

One nonce value admits one landed transaction; the second transfer signed on
the same value is dead the moment the first lands. Policy for v1:

- **One nonce account per wallet account** (`bloom-nonce-0`).
- **One nonce-carried transfer in flight per wallet account.** Staging a
  second one while one is pending and signed is refused with a pointer to
  the in-flight entry (the per-wallet staging lane lock in `stage`,
  `operation_lock(wallet, "")`, already serializes staging). Unsigned pending
  entries may coexist; whichever is signed first takes the nonce value, and
  the others are re-read against the account before signing (section 3.4).
- More concurrency = more accounts (`bloom-nonce-1`, …), each costing rent,
  each needing its own creation ceremony. Not in v1; listed as a decision.

### 2.6 Teardown

`WithdrawNonceAccount` of the full balance closes the account and returns
rent. Needed when a wallet account is retired, and as the escape hatch when
SIMD-0723 lands. It is an owner-approved transaction with its own small
verifier shape, or it can be left to the operator via the Solana CLI since
the authority is the wallet key the Signer holds. Decision for the owner.

## 3. Transfer shape and Machine construction

### 3.1 The message

The preserved experiment already defines it
(`nonce_transfer_message` in
`bloom-broker/crates/bloom-solana-verify/src/system_transfer.rs` on
`origin/nonce-verifier`):

```
header         = { num_required_signatures: 1, num_readonly_signed: 0, num_readonly_unsigned: 2 }
account_keys   = [fee_payer, nonce_account, destination, system_program, RecentBlockhashes sysvar]
recent_blockhash = <stored nonce value read from the nonce account>
ix0 = { program 3, accounts [1, 4, 0], data = AdvanceNonceAccount (4u32 LE) }
ix1 = { program 3, accounts [0, 2],    data = Transfer { 2u32, lamports u64 } }
```

224 bytes on the wire. The experiment's reference vector was produced by
`solana transfer --nonce` and settled on a local validator; its SHA-256
`623f1d88…0206` is pinned in that branch's tests.

The fee is still `signer_count × 5_000 = 5_000` lamports (one signer, no
compute-budget instruction), so `verify_fee` is unchanged. Note the
transfer debits `lamports + fee`; the nonce account's balance is untouched
by an advance.

### 3.2 Machine construction (`crates/bloom-solana-tx/src/message.rs`)

Add `build_nonce_transfer_message(fee_payer, nonce_account, destination,
lamports, nonce_value)` beside `build_transfer_message`, using the pinned
Anza crates (`solana-system-interface 3.3.0`,
`crates/bloom-solana-tx/Cargo.toml`): `instruction::advance_nonce_account`
and `instruction::transfer`, then `Message::new_with_blockhash(&[advance,
transfer], Some(&from), &Hash(nonce_value))`. The construction parser and
the Broker's verifier must keep separate parsers, as the module comment
demands. For creation (2.4) the same crate's
`instruction::create_nonce_account_with_seed` emits the
`CreateAccountWithSeed` + `InitializeNonceAccount` pair; the derived address
comes from `Address::create_with_seed` (`solana-pubkey 4.3.0`, re-exported
through `solana-message`). Golden tests: reproduce the experiment's 224-byte
vector byte for byte.

`assemble_transaction` and `verify_signature` are unchanged (one signature
over the raw message).

### 3.3 What `StagedSolanaTransfer` gains

```rust
/// Present when the message is carried on a durable nonce. Entries without
/// it keep recent-blockhash semantics everywhere.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub nonce: Option<StagedNonce>,

pub struct StagedNonce {
    pub account: String,        // base58, derived from fee_payer + seed
    pub seed: String,           // "bloom-nonce-0"
    pub value: String,          // base58 stored nonce the message carries
    pub observed_slot: u64,     // slot of the getAccountInfo read
}
```

For a nonce entry, `blockhash` holds the nonce value (it *is* the
`recent_blockhash` field, which `validate_staged_message` rebuilds from) and
`last_valid_block_height` is **not meaningful**. Rather than overload it,
set it to `u64::MAX` and make every reader branch on `nonce.is_some()`
(section 5). `expires_ms` becomes the approval horizon (section 4), not a
blockhash estimate.

### 3.4 Staging reads and verifies the nonce account

`stage_with_id` for a nonce entry:

1. `verify_genesis` (unchanged).
2. New `SolanaClient::get_account_info(address)` in
   `crates/bloom-solana/src/lib.rs` (the transport's `call_raw` and the
   genesis-checked wrapper `call_raw_after_genesis_check` already exist),
   requesting base64 data with `commitment: finalized`. Decode the 80 bytes
   locally: version == 1, state == 1 (initialized), authority == fee payer,
   lamports ≥ rent-exempt minimum. Any other result fails closed with a
   message naming the creation route.
3. Take `value` from the account data, build the message, quote the fee
   with `get_fee_for_message` as today (the quote is for the exact bytes).
4. Dedup by message bytes as today; two entries for the same intent on the
   same nonce value are the same transaction.
5. Persist. No `require_fresh_blockhash`.

Before `sign`, re-read the account and refuse if the stored value no longer
equals `staged.nonce.value` ("nonce advanced; restage"). This is the
nonce-world analogue of `require_fresh_blockhash` and should be the same
function slot (`require_live_nonce`).

## 4. Broker verifier: a second (and third) admitted shape, no Signer change

### 4.1 Transfer shape

Reuse the preserved experiment: commits `9eb0c56` ("Admit strict
nonce-carried native transfer in solana verifier") and `703df30` ("Roll
experimental verifier digest to cover nonce admission") on
`origin/nonce-verifier`, based on `dd2add2`. Verified present on this machine
as remote-tracking refs and loose commits; the `worktrees/vdirect/...`
checkout pm#58 names does not exist here. `dd2add2` is an ancestor of both
the Broker this branch pins (`220fe8de`) and the sibling checkout
(`94c4222`), so the commits rebase, but the base verifier digest has since
moved (`749e1879…` at `dd2add2`, `6c58f2e9…` at both later commits), so
`703df30`'s constant is stale and must be recomputed.

What the experiment admits (`verify_nonce_transfer` in `verifier.rs`):
exactly five account keys with header `{1,0,2}`, `account_keys[3] ==
System Program`, `account_keys[4] == RecentBlockhashes sysvar`, three
distinct roles, instruction 0 = advance with accounts `[1, 4, 0]` (authority
is the fee payer), instruction 1 = transfer with accounts `[0, 2]`, lamports
and destination equal to the claim, digest equal to the claim. It returns
`VerifiedTransfer { recent_blockhash = <nonce value> }`, so the adapter's
existing check `verified.recent_blockhash == claim.chain_context.recent_blockhash`
binds the nonce value into the reviewed claim with no adapter change. Legacy
three-account behaviour is unchanged. Rejections are explicit
(`NonceAdvanceNotFirst`, `NonceAuthorityMismatch`, `UnexpectedNonceLayout`).

What the verifier deliberately does not establish: that the nonce account
exists, is initialized, is authorized to the payer, or still holds this
value. Those are Machine-side live checks (section 3.4), exactly as
blockhash freshness is today. `SystemChainContext.last_valid_block_height`
for a nonce claim should carry `u64::MAX` and the claim doc comment should
say so; the verifier never reads it.

### 4.2 Creation shape (new, not in the experiment)

A third admitted layout for `solana.nonce-account-create`: five account keys
`[payer, nonce_account, system_program, RecentBlockhashes sysvar, Rent
sysvar]`, header `{1,0,3}`, instruction 0 = `CreateAccountWithSeed { base =
payer, seed, lamports, space = 80, owner = system }`, instruction 1 =
`InitializeNonceAccount { authority = payer }`. The verifier recomputes the
seed-derived address and requires `account_keys[1]` to equal it, establishes
`declared_debits = [rent lamports]`, `declared_destinations = [nonce
account]`, and the fee. The seed is a fixed Bloom string so the owner's
review can name it. This shape runs under its own action class, so the
existing `solana.transfer.confirm` contract is untouched.

### 4.3 Cancel shape (advance only)

Section 5 needs a transaction that advances the nonce without paying anyone:
`[payer, nonce_account, system_program, RecentBlockhashes sysvar]`, header
`{1,0,2}`, one `AdvanceNonceAccount` instruction, `recent_blockhash = stored
nonce value` (so it is itself durable and competes fairly with the transfer
it cancels). Zero debit, fee only. The provenance-catalog spec already
anticipates a `solana.transfer.cancel` action class.

### 4.4 Identity rollover and pin coordination

Every one of these changes edits files covered by
`bloom-solana-verify/src/artifact.rs`, so `SOLANA_SYSTEM_TRANSFER_VERIFIER_DIGEST_BYTES`
rolls. Consequences, all of which pm#58 flagged:

- Wallets that pinned the old digest in `required_verifiers` refuse the new
  Broker (`POLICY_VERIFIER_UNAVAILABLE`) until the policy is updated through
  a ceremony. Today the Machine's default policy sets `required_verifiers:
  Vec::new()` (`crates/bloom-machine-client/src/projection.rs`), so this
  mostly affects explicit pins and tests.
- The Machine mirrors the constant through `bloom-broker-api` and sends it in
  the claim (`signing.rs`), so Broker lands first, Machine repins
  (`Cargo.toml:138`), then `packaging/triad/release/compatibility-v1.toml`
  records the pair. Order per DEVELOPMENT.md "Cross-repository changes".
- Consider splitting the verifier identity per shape
  (`solana-system-transfer-v1` unchanged, `solana-nonce-transfer-v1` new) so
  existing pins keep working. Cost: a second verifier registration in
  `AssuranceRegistry` and a second `required_verifiers` entry per wallet.
  Benefit: no forced policy migration for wallets that never use nonces.
  Recommended.

### 4.5 Signer

Unchanged. `validate_against_approval` in
`bloom-signer/crates/bloom-signer/src/engine.rs` keeps requiring the
request's `ordered_payload_digests` and `ordered_hashes` to equal the
approval's; the message signed is the message approved, nonce value included.
Single use (`max_operations = 1`) is unchanged. No new selector, no new
suite, no normalizer.

## 5. Approval lifetime, cancellation, recovery

### 5.1 Approval lifetime is now Bloom's choice

With the message valid until the nonce advances, `SIGN_TTL_MS` is no longer
tied to anything on chain. Set a fixed `NONCE_APPROVAL_TTL_MS = 300_000`
(pm#58's target) for nonce entries and keep 60 s for legacy entries. The
Signer clamps the ceremony to the approval expiry
(`bloom-signer/crates/bloom-signer/src/ceremony.rs`:
`now_ms.saturating_add(self.ceremony_ttl_ms).min(request.terms.expires_at_ms.get())`),
so the
owner sees a five-minute window. The Broker's only cap is the wallet policy's
`maximum_approval_lifetime_ms` (production default 30 days), so 300 s passes.
pm#58 is explicit that five minutes is a target, not a measured sufficiency;
instrument first ceremony-visible and last-signable timestamps so the number
can be revisited.

Approval expiry stops *new* signing. It cannot recall a signature already
issued. That is the same statement bloom#259 makes about normalization, but
with nonces the signed bytes do not die a minute later; see 5.3.

### 5.2 Normal path

1. `new.tx` stages a nonce entry (3.4). `expires_ms = created + NONCE_APPROVAL_TTL_MS + grace`
   so the sweep does not reap it during the ceremony.
2. `confirm` → `sign(None)` prepares the approval with the 300 s TTL and
   returns `ApprovalRequired`; the VFS writes `approval_challenge.json`.
3. Owner approves. A retry of `confirm` (agent, or a completer) →
   `sign(Some(id))`: `require_live_nonce`, then the Broker signs the exact
   staged bytes. The signature is recorded privately (`record_signature`).
4. `broadcast`: skip `require_fresh_blockhash` for nonce entries; everything
   else unchanged (attempt marker before network, simulate, send). A failed
   simulation still blocks broadcast, and a simulation that *executes* the
   advance in preflight does not advance on chain (simulation has no state
   effect), so retrying is safe.

### 5.3 The standing-authorization problem

Between step 3 and a landed broadcast, Bloom holds a signed transaction that
any holder of the bytes can submit at any time until the nonce advances. The
bytes live in the private `.signature` sidecar plus the public
`message_b64`, so anyone who can read the Machine home can reconstruct and
submit them. Today the same bytes expire within a minute; with a nonce they
do not expire. This is the exposure the Drift attackers used (pre-signed
nonce transactions executed later), and the reason Solana is removing the
feature. Mitigations, in order:

- **Minimize the window.** Sign only when the broadcaster is ready: the
  completer (5.6) must call `broadcast` in the same operation-lock scope as
  `sign`, and a `Signed` outcome that cannot be broadcast immediately should
  trigger the cancel path rather than wait.
- **Never let a signed nonce transaction sit across a restart without a
  decision.** On startup, every pending nonce entry with a recorded signature
  and no broadcast marker is either broadcast at once (if the nonce still
  holds the value) or marked for cancel.
- **The cancel path is mandatory, not optional**, and must be reachable
  without the signed transfer's approval.

### 5.4 Cancellation

| Entry state | Today | With a nonce |
|---|---|---|
| pending, unsigned | `cancel` moves it to `failed` | same; nothing exists to recall |
| pending, signed, no broadcast marker | `cancel` allowed (sidecar only) | **not sufficient**: the bytes may have leaked; require an on-chain advance (4.3) before marking cancelled, or accept the residual risk explicitly for a Machine-home-only exposure. Decision for the owner. |
| sent (marker exists) | refused; reconciliation owns it | refused; cancel = advance-only transaction, which races the in-flight transfer |

The advance-only cancel is itself an approved transaction (section 4.3): the
owner pays a fee to make a signed transfer dead. It is durable on the same
nonce value, so exactly one of {transfer, cancel} lands; the other becomes
invalid (`BlockhashNotFound`/nonce mismatch) and is dropped by leaders.
Reconciliation (5.5) learns which won. The cancel approval itself can be
slow without harm, because its bytes are also nonce-carried.

Can cancellation avoid an owner ceremony? The Signer requires an approval
for every signature, and fee-only advances still debit the wallet (5,000
lamports) and change chain state, so a MachineAsserted/reusable approval
would be a new authority class. Not proposed; listed as a decision.

### 5.5 Recovery and reconciliation

- **Restart.** Entries are re-read from `intent.json`; the `.signature`
  sidecar is the only signing state. For nonce entries, recovery adds the
  rule in 5.3: signed-and-unsent is acted on immediately, never left idle.
- **Nonce advanced out from under a staged transfer** (another device, the
  cancel path, or a landed sibling). `require_live_nonce` detects it at sign
  time; for signed-but-unsent entries the broadcast's simulation fails with
  a nonce error and the entry must become `failed/expired` with a
  `restage_advice.json` pointing at a fresh stage (which reads the new value).
  `restage_expired` today refuses while `current <= last_valid_block_height`;
  for nonce entries that gate becomes "stored value != staged value".
- **Sent entries.** `reconcile_one` waits for `current_height >
  last_valid_block_height` before probing all endpoints and writing
  `unresolved.md`. With `last_valid_block_height = u64::MAX` that branch never
  fires, so add a nonce branch: once the nonce account's stored value differs
  from `staged.nonce.value`, the transaction either landed (some endpoint
  has the signature) or is permanently dead (nonce consumed by something
  else); probe all endpoints, then write a terminal receipt or an unresolved
  notice. While the value is unchanged, the transaction may still land; keep
  it `sent`.
- **Sweep.** `expired_pending` requires both `now >= expires_ms` and the
  cluster past `last_valid_block_height`. For nonce entries replace the
  height test with "stored value != staged value" (requires a nonce read per
  tick; the daemon already fetches live heights per chain, so add one
  `getAccountInfo` per pending nonce account) **or** make the sweep
  approval-horizon-only for unsigned nonce entries and never sweep a signed
  one without an advance. The second is safer and simpler.

### 5.6 Interaction with a completer

A completer that polls `approval_status_for_wallet` and calls the confirm
path when the approval becomes `Active` fits this design better than it fits
normalization, because there is no blockhash to lose while polling. Its
deadline should be the approval expiry (300 s + grace), never a blockhash
estimate. The requirements it must add for nonce entries: sign and broadcast
under one operation lock, treat a `Signed` that cannot broadcast as a cancel
trigger, and never leave a signed nonce transaction idle. Where that
completer lives (bloom#344 was closed; the parent session's branch is not in
this checkout) is for the implementing session to confirm.

### 5.7 Agent-facing surface

`crates/bloom-vfs/src/docs/outbox-solana.md` currently says only that
`confirm` "sends once they have approved" and that `cancel` discards the
entry; it does not mention the blockhash window. For nonce entries it must
add: the owner has five minutes; a signed transfer stays valid until Bloom
cancels it on chain, so do not stage a second transfer from the same account
while one is pending, and `cancel` after approval costs a fee. Harbor evals
(`evals/harbor/README.md` "Purpose") measure agents against these docs;
change them deliberately and run the embedded-docs tests.

## 6. Cost and risk

| Item | Cost or risk | Notes |
|---|---|---|
| Rent per nonce account | 1,056,640 lamports (≈0.00106 SOL, pm#58 measurement) | recoverable by `WithdrawNonceAccount` |
| Fees | 5,000 lamports each for create, transfer, cancel, withdraw | unchanged per signature |
| Extra RPC calls | `getAccountInfo` at stage, before sign, in sweep and reconcile | new client method; all endpoints should agree (genesis-checked) |
| Verifier identity roll | wallets pinning the old digest refuse the new Broker | mitigate by a separate verifier id per shape (4.4) |
| Catalog change | new installer-signed action class(es) | packaging + `triad_release` conformance |
| Standing authorization | signed bytes executable until advanced; Drift-class exposure | sign late, broadcast immediately, mandatory cancel path (5.3, 5.4) |
| Nonce consumed by failed execution | a transfer that fails on chain still burns the nonce and fee | restage reads the new value; no double payment possible |
| One in-flight transfer per account | concurrency regression vs today | more accounts = more rent and ceremonies |
| Creation is itself a 60-second transaction | first-time setup can hit today's problem | once per account; retryable |
| **Deprecation** | SIMD-0723 disables create/advance; Foundation says ~6 months after a replacement ships | the whole mechanism has a bounded life; withdraw remains for recovery |
| Normalization alternative | Signer + Broker contract change, no on-chain state, no standing authorization | closed drafts exist (bloom#299 and siblings); pm#58 leans against |

## 7. Phased rollout (devnet first)

0. **Verifier admission (Broker).** Rebase `9eb0c56` + `703df30` onto the
   pinned Broker, decide separate-vs-rolled identity (4.4), add the creation
   and cancel shapes, recompute the digest, extend `golden_vectors.rs`.
   Exit: adversarial mutation tests for all three shapes; legacy shape
   bit-identical behaviour.
1. **Machine construction + account read (devnet, behind a per-chain config
   flag `[solana_chains.<name>] durable_nonce = true`, default off).**
   `derive_nonce_account`, `build_nonce_transfer_message`,
   `get_account_info`, `StagedNonce`, `require_live_nonce`, creation flow.
   Exit: one created account, one transfer approved after a deliberately
   slow (>5 min? no: >60 s, <300 s) ceremony, settled once on devnet; the
   exact Machine, Broker and Signer commits recorded.
2. **Cancel and recovery.** Advance-only shape, signed-unsent restart rule,
   nonce-aware restage/sweep/reconcile, the standing-authorization tests
   (signed bytes submitted by a third party after cancel must fail).
   Exit: cancel race demonstrated both ways on devnet.
3. **Agent docs, Harbor eval, release conformance.** Measure usable review
   time (pm#58's unmet gate). Mainnet only after the owner accepts section 6
   with the deprecation timeline known.

## 8. Questions for the Solana team

The question pm#58 wants asked, now with the deprecation in view:

1. For a custody wallet where a human approves exact message bytes and a
   separate signer signs them minutes later: should we build on durable
   nonces now, given SIMD-0723, or wait for the offline-signer program? What
   is that program's shape, and will a single Ed25519 signature over a
   verifier-pinned message still be the authorization model?
2. Timeline: when does the Foundation expect the replacement to be live on
   mainnet, and will `AdvanceNonceAccount` keep working until six months
   after that date? Is the 2027-05-05 floor in SIMD-0723 firm?
3. Is `CreateAccountWithSeed` + `InitializeNonceAccount` in one single-signer
   transaction the recommended way to create a nonce account without a second
   keypair, and will `CreateAccountWithSeed` survive the deprecation?
4. Confirm the failure semantics we rely on: a validated nonce transaction
   that fails in execution always advances the nonce (so a failed transfer
   can never be replayed), and a nonce transaction whose value no longer
   matches is dropped without fee.
5. Cancellation: is an advance-only transaction on the same value the
   intended way to invalidate a signed nonce transaction, and is there any
   leader-side ordering guarantee we can rely on in the race?
6. For the replacement program: can it carry a Bloom-chosen validity window
   (so signed bytes die on a deadline rather than on an advance), which is the
   property we most want and nonces lack?

## 9. Open decisions for the owner

1. **Build on nonces at all**, knowing SIMD-0723, or hold for the
   offline-signer program and ask the Solana team first (section 8). The
   design above is complete either way; its service life is the deciding
   fact.
2. **Verifier identity:** roll `solana-system-transfer-v1` or add
   `solana-nonce-transfer-v1` beside it (recommended).
3. **Cancel of a signed-but-unsent entry:** require an on-chain advance
   (safer, costs a fee and a ceremony) or accept Machine-home-only exposure.
4. **Fee-only advances without an owner ceremony:** new authority class, or
   not.
5. **Nonce account teardown:** Bloom-approved `WithdrawNonceAccount` shape, or
   operator CLI.
6. **Concurrency:** one in-flight nonce transfer per wallet account in v1,
   or a small pool of accounts.
7. **Approval TTL:** fixed 300 s for nonce entries, revisited after measured
   ceremony timing.
8. **Config surface:** per-chain `durable_nonce` opt-in (proposed) or
   global.

## Sources outside the repositories

- Solana Foundation, "Durable Nonce Deprecation", https://solana.com/upgrades/durable-nonce-deprecation
  (page rate-limited automated reads on 2026-11-27; content taken from search
  summaries and should be re-read by a person).
- Anza, "Durable Transaction Nonces", https://docs.anza.xyz/implemented-proposals/durable-tx-nonces
- SIMD-0242 "Static Nonce Account Only" (activated), SIMD-0297 "Relax Invalid
  Nonced Transactions Constraint" (review), SIMD-0723 (draft, 2026-11-05):
  https://github.com/solana-foundation/solana-improvement-documents
- Solana docs, "Durable Nonces", https://solana.com/docs/core/transactions/durable-nonces
- Chainstack, "Solana durable nonces", https://docs.chainstack.com/docs/solana-durable-nonces
- pm#58, bloom#259, bloom#231, bloom#299, bloom-broker#72, bloom-signer#56,
  bloom#344, bloom-petal-pumpfun#12 (Petal limit orders on durable nonces,
  deferred for the same standing-authorization reason).
