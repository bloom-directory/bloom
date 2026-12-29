# Sealed Approvals

**Status:** architecture overview; triad-aligned
**Audience:** Bloom engineers, Petal authors, and implementation agents

Sealed Approval is Bloom's sole signing-authorization concept. It authorizes
wallet-controlled signatures over Machine- or Petal-originated payloads. It
does not authorize custody changes such as wallet registration, credential
replacement, import, export, deletion, recovery, key derivation, or policy
update; those use the shared custody-ceremony framework.

The normative definitions, state machines, and wire methods are in
[`2026-07-23-triad-process-architecture.md`](../specs/2026-07-23-triad-process-architecture.md).

## Authority ownership

- **Machine** owns staging, simulation, execution, broadcast, and public VFS
  projections. It has no wallet keys, approval store, decrypted-key cache, PRF
  decryptor, or direct Signer connection.
- **Broker** is the only Machine-facing authority service. It owns canonical
  Sealed Approval terms and lifecycle, review construction, policy evaluation,
  declared-usage budgets, reservations, ceremony HTTP, and authorization
  audit.
- **Signer** owns wallet and delegated keys, credentials, canonical policy,
  independent approval-enforcement state, replay counters, and cryptographic
  signing.
- **Browser** participates in the Broker-hosted ceremony. Sensitive PRF or
  custody input is HPKE-encrypted to Signer; Broker relays ciphertext and
  Machine never receives it.

Petals cannot contact Broker or Signer directly. Machine cannot request a
signature from Signer or reconstruct authority from cached projections.

## Canonical flow

```text
Petal or client stages an action in Machine
Machine calls sealed_approval.prepare on Broker
Broker validates provenance, policy, selector, limits, and review inputs
Broker calls Signer ceremony.prepare
Broker returns approval_id, ceremony_url, expiry, and review digest
Browser completes Broker's ceremony
Broker verifies and calls Signer ceremony.complete
Signer independently verifies and durably activates enforcement state
Machine later calls Broker signing.sign or signing.sign_batch
Broker evaluates policy and reserves limits
Broker presents a short-lived signed request to Signer
Signer enforces key, approval, selector, suite, counters, expiry, and replay
Machine receives only signatures and public receipts
```

Ceremony completion activates an approval only. Execution and broadcast are
separate Machine operations; there is no combined “approve and execute” or
ceremony-and-broadcast mutation.

## Sealed Approval terms

The immutable approval binds at least:

- approval and wallet identity;
- exact `KeyRef` and permitted cryptographic suite;
- an exact-payload selector or installer-pinned Petal selector;
- operation and signature limits, rate limits, declared-value limits, and
  validity window;
- canonical policy version/digest and revocation epoch; and
- the review manifest and provenance record used at preparation.

An exact selector commits to the exact payload or ordered batch. A reusable
Petal selector commits to one package hash and either its legacy singleton
route or a canonical non-empty list of route grants. Each grant binds one
route to its own allowed operation classes and installer-signed provenance
digest, avoiding Cartesian-product authority across routes and classes.
Suites and usage limits remain shared across the approval. It does not silently
become generic wallet authorization.

The canonical approval is durable in Broker. Signer stores the enforcement
projection it independently needs. Machine stores only public status and
launch projections; deleting or altering them cannot authorize a signature.

## Persona session selectors and shared accounting

Persona metadata never confers authority. The Machine session resolver uses
activated concrete `SealedApprovalTerms` and fresh wallet/key/policy/provenance
bindings, preserving exact one-operation helpers. Unsupported actions continue
through exact review. See [Persona Onboarding](Persona%20Onboarding.md) for the
initial coverage and rollout gates.

`SystemSession` adds typed native/canonical ERC20 transfer scope. Broker decodes
the entire canonical preimage and checks the chain, recipient, token, amount and
maximum encoded fee. Signer independently checks the authenticated projection,
selector and counters without becoming a transaction parser. Current support
is Ethereum1, Polygon137 and local31337. Other fee models and Solana require
exact approval until their full fee/cluster facts can be established.

An optional signed `SessionBudget` descriptor binds wallet, policy, epoch,
member keys, validity, count/rate limits, raw asset ceilings and reviewed nominal
collateral scales. Its canonical digest identifies a shared budget across
member grants. Per-action, rolling and lifetime limits reserve atomically in
both Broker and Signer. Reserved, committed and ambiguous operations remain
charged; only authoritatively released reservations stop counting. Nominal
stablecoin units do not establish fiat value, and unknown assets never count
as free. Signing replays include the accounting digest in operation identity
and recover the same result without another reservation.

Normal SQLite reopening retains the shared ledger. Selective Signer archive
restore disables grouped grants and durably blocks unrecovered budget IDs,
including identical-descriptor renewal. Fresh owner-reviewed authority needs
a new descriptor; cached completed results remain recoverable. Public proposal
journals contain no signing secrets, PRF output or decrypted grants.

## Petal claims and trust boundary

Each reusable Petal signing operation carries a normalized `PetalUseClaim`
binding the installed package and actual executing route, operation class, suite, payload
digest, ordered hashes, declared debits and destinations, fee declaration,
nonce, and claim-assurance mode.

Broker verifies the claim's canonical form, provenance, scope, approval
limits, policy, and any configured proof or attestation verifier. In baseline
`machine_asserted` mode Broker does not decode arbitrary Petal payloads to
prove that economic claims are truthful. A compromised Petal or Machine may
therefore consume the remaining approved capacity by lying within that trust
model. Exact selectors prevent payload substitution; reusable selectors rely
on the documented claim assurance.

The `safe.transaction.confirm` operation has an additional review contract. The
trusted signing registration must declare that class to trigger Safe review.
An arbitrary EIP-712 preimage under another signing class receives that class's
ordinary exact review; Machine cannot identify a Safe transaction from its
hash alone. Correctly registering the Safe Petal is part of this boundary.

The default catalog installs Safe v0.1.1 from its pinned release archive.
Its signed release-lineage record authorizes routes `r000020` (owner
confirmation) and `r000025` (delegate proposal, new in v0.1.1) for
`safe.transaction.confirm`; the v0.1.0 predecessor record keeps only
`r000020`. The installer checks that declaration against the
archive's route metadata. Installation makes the Petal available, while wallet
policy eligibility and an exact owner approval still govern each signature.

The Petal supplies one canonical Safe review envelope alongside the exact EIP-712
preimage. Machine accepts and forwards that envelope only for this operation
class, requires it for that class on the single-payload exact path, and refuses
the class on every other path — the batch request and the reusable
single-payload request both carry no envelope field, so each refuses it in its
own validation rather than relying on the other. Broker independently rebuilds
the Safe transaction hash from the envelope and rejects a malformed envelope or
one whose reconstruction does not equal the exact selector. It then reads the
transaction as the `execTransaction` call the Safe will run, with the same
built-in catalog it uses for every EVM call: inner calls, owner and threshold
changes, batches through Safe's MultiSendCallOnly and deployments through its
CreateCall. A delegatecall is read only when it enters one of those Safe
libraries, and a gas refund is not read at all. Anything Broker cannot read is
shown as exact bytes with the reason, and the owner decides.

A Safe-declaring route is limited to that one operation class for now. Machine
keys the envelope requirement on the claim's class and Broker keys it on the
classes the route's installer provenance declares, so a route that declared the
Safe class alongside a second exact-signing class could not sign the second
one.

Only the EIP-712 members are bound that way, and Broker checks nothing else.
The envelope's account of the Safe's own configuration — owner set, threshold,
guard, enabled modules, fallback handler, singleton, singleton code hash and
version — is not part of the preimage, and Broker holds no chain client, so none
of it can be corroborated. It is therefore not matched against pinned tables
either: both operands of such a check would come from the same Petal message, so
it could only refuse an honest Petal reporting a Safe the table has not heard of.
Approval text does not show it. The one fact Broker establishes about the
signer is that the envelope's owner equals the key this approval will sign
with; `safe_tx.to` is an EIP-712 member, so the selector binds the call that is
read. The exact selector remains the signing authority.

Both sides require the envelope. Machine refuses the class without one; Broker
reads the package's installer-signed provenance record, and a package declaring
the class gets no exact approval without an envelope and no reusable approval
that names the Safe class. A claim sent beside an envelope may not declare amounts, destinations
or fees: the rebuilt transaction is the review.

### Payment, authentication and exchange message reviews

Exact Petal signing can carry a bounded `bloom.message.review.v1` envelope in
the existing `PayloadSignRequest.action` field. Machine binds it into the
persisted exact-operation identity and forwards it to Broker through
`message_review_payloads`; it does not interpret the Petal's prose as facts.
Broker reconstructs EIP-712 or EIP-191 preimages, or supported Hyperliquid
ordered MessagePack actions and their Agent domain, and checks the approved
SHA-256 preimage commitment and Keccak signing hash. Every typed leaf is read
from the signed value. Known ERC-3009 and HyperCore payment claims must match
the signed debit, recipient and value limit. Quoted outputs, available balances,
fees not in the signature, proof validity and settlement remain unverified.

The known exact-message classes in Broker API's
`MESSAGE_REVIEW_OPERATION_CLASSES` require full envelopes and refuse opaque,
batch or reusable downgrades. This does not turn an existing delegated agent
grant into a fresh owner ceremony for each future action. Full per-call
interpretation and reusable scope enforcement are separate properties.

Delegated `hyperliquid.agent_action` uses also forward the full ordered action
witness through the existing `claim_assurance_evidence` channel. Broker
reconstructs and checks the actual signing preimage before reserving authority
or requesting a signature, including uses of older grants. The assurance stays
`MachineAsserted`; local session caps, market identities and venue effects are
not thereby verified. Matching Hyperliquid packages are required because old
hash-only agent callers are refused. No per-trade owner ceremony is added.

Polymarket's current caller uses the batch host API with one prepared record.
Machine forwards that complete record for exact orders, wallet permissions and
relayer batches; Broker reconstructs the ERC-7739 order or DepositWallet Batch.
The outer exact preimage/hash, selected owner and every call remain bound.
Unrecognized call contents remain explicit, and auxiliary draft labels never
become signed facts. pUSD is a separate Polygon token, not Circle USDC.

Polymarket orders currently require exact approvals. A reviewed batch requesting
the reusable selector now steps up to exact approval before Machine derives
its durable request identity or checks an approval hint. It must supply the
same complete prepared record as an exact request. An old reusable approval
hint cannot authorize this exact request. CLOB authentication keeps its separate
one-use scope.

Single and batch exact signing states also bind the review envelope digest
directly, independently of caller-supplied plan facts. Changing or dropping the
envelope on retry fails without changing the saved approval or calling Broker.
Older states without a digest remain usable for requests without an envelope;
reviewed legacy states migrate in place only when their saved facts digest
matches the current facts and those facts contain the envelope's `action_digest`.
A migrated state drops its saved approval and operation IDs, because Broker
cannot show that the earlier ceremony displayed the review. The owner approves
again. The bytes are unchanged, so a second signature cannot create a second
action. Missing or inconsistent evidence fails closed and is retained for
reconciliation.

Bounded persona trading is a separate integration; exact approval does not
require it. Implementation dependencies and future session acceptance criteria
are tracked in [PM #80](https://github.com/bloom-directory/pm/issues/80).

CLOB authentication uses the distinct immutable `polymarket.clob_auth.v1`
permission: one operation/signature, Polygon ClobAuthDomain version 1, selected
owner, nonce zero, fixed wallet attestation and a timestamp within 300 seconds
of Broker's guarded clock at use. The review describes this future profile,
not an invented exact hash. Broker reconstructs the actual 66-byte preimage
before reserving budgets or requesting a signature. Any wider profile needs a
new class; old `polymarket.onboard` reusable grants are refused at preparation
and use. The caller can refresh Polymarket server time after owner approval.
This signature can create or derive API credentials; those credentials confer
account API access and must not be described as harmless read-only login.

Broker's compiled catalog binds token units/artwork to exact chain/address
identities. Mainnet HyperCore USDC uses an explicit venue/asset identity;
test collateral and unknown assets do not borrow its mark. Protocol readers
remain bounded: Enso source inputs do not establish shortcut effects, and a
Privacy Pools direct withdrawal does not establish ZK-proof validity or relay
recipient semantics. Unknown content retains an explicit missing-coverage reason.

Enso Router V2 `safeRouteSingle`/`safeRouteMulti` also expose the actual receiver
and requested token/native balance-increase minimums. Output units come from
their own encoded token identity; native minimums never borrow transaction
value. Empty output checks warn explicitly. These requested constraints do not
prove code, shortcut effects, fees, received funds or settlement.

### Pump Solana transaction review

The four `pumpfun.buy`, `pumpfun.sell`, `pumpfun.close_token_account` and
`pumpfun.launch` classes require one raw Ed25519 message and a one-operation,
one-signature approval. Machine forwards the actual legacy or v0 message from
the existing batch host call. An app-supplied review cannot replace it. Broker
checks the selected Signer-derived fee payer and the actual message commitments,
then reads supported Pump/PumpSwap, System, Compute Budget, ATA and SPL Token
instructions from their bytes. Unknown instructions retain their raw data and
coverage reason. Token amounts without trusted mint metadata stay in raw units;
they never borrow another token's decimals or artwork.

The owner approves the full message with only its recent blockhash excluded
from the approval binding. Broker recovers that binding from the exact durable
review manifest and checks it again before reserving authority or signing.
Changing instructions, accounts, amounts, programs, lookup references or their
order requires a new review. Machine includes the same binding in its durable
request identity, so old opaque grants are replaced and blockhash-only retries
retain the reviewed identity. No SDK ABI or native Solana proof digest changes.

Blockhash refresh is permitted before the single signature is consumed. It is
not permission to sign a second transaction after the first signature exists.
Broker requires `max_operations = 1` and `max_signatures = 1`; the authority
reservation and Signer's counters enforce those limits. A changed blockhash
after signing must not receive another signature under that approval, even if
the first transaction has not expired or its submission outcome is unknown.

This is structural interpretation, with `MachineAsserted` claim assurance.
It does not establish cluster identity, blockhash freshness, address-table
contents, program code/CPI effects, token metadata, execution or settlement.
The requested priority-fee ceiling is derived only when both compute-unit limit
and price are present exactly once; it excludes base and program fees. Pump
launch may include a separate mint cosigner outside this owner-signature call.

Publish matching Gasless, Venice, Hyperliquid and Polymarket packages with the new services.
Old hash-only caller packages cannot satisfy the required exact-message review.
This is a coordinated package compatibility change, not a new SDK signing ABI
or a new wallet clear-signing mode.

### Caller and catalog migration

`reviewMode` no longer selects signing authority. Deploy retains its deprecated
`--review-mode` flag (with a warning) and `reviewMode` request field for one
migration release. Saved deployment `review_mode` values remain part of their
original submission identities; they do not control review. Other unknown
deployment fields are still rejected. There is no replacement opt-in flag. Broker derives the review from
the actual transaction and the registered signing class. Known message
classes and every Keccak signing payload beginning with `0x19` require their
full review envelopes, including messages under otherwise unlisted classes.
Batches that cannot carry a review envelope must use the single-payload exact
path instead. The separately verified CLOB login and Hyperliquid agent scopes
retain their use-time witness contracts.

Symbol lookup uses the pinned Broker catalog and refuses ambiguity. Comparing
the previous five-chain table with this catalog leaves its existing addresses
unchanged; Arbitrum's `USDT` is now named `USDT0` at
`0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9`. Use `USDT0` or the address there.
Existing WBTC and DAI entries still resolve. Symbols such as Ethereum LIT and
Gnosis EURE/JPYC/USDC.E are ambiguous in the expanded catalog: use addresses.
Approval amounts for unknown tokens use raw units, not contract-reported
symbols or decimals.

Before shipping this combination, publish the compatible Petal packages and
update `github_source.rs` release commits, archives, package hashes, lineage
predecessors and authority routes together. Existing wallets must approve the
new package identities. A source branch or local package build is not a
published catalog release. Keep required reviews enforced while those releases
are pending; the old catalog is not compatible merely because Machine CI passes.
Package publication must precede the Machine catalog update: after each Petal's
own changes have landed and its package checks pass, its compatible immutable
release may be tagged and published before Machine #224 merges. Publication
does not install the package, switch the default catalog or deploy services.
Then update the catalog pins, pass the required producer/authority tests and
final-combination conformance, and deploy the coordinated service/package
combination. Do not require #224 to merge before publishing its package inputs;
that creates a circular release dependency. Older installations retain their
pinned packages; upgraded wallets still require owner approval of new identities.
Bloom #224 must remain unmergeable until the default Polymarket and Hyperliquid
catalog pins select compatible published packages. Broker #103 landed as
`e2f55a7e291eff32d3d544f0f94dc770945bafd7`. This branch pins Broker
`217556fb6e0df4e853b2bcf9485b66b593a6b037`, which merges Broker master
`220fe8de0c9afb1b2806dee0c1364c2bc93e58e8` with generic sessions. It carries the
Hyperliquid builder-order fee check (bloom-broker #131), which also bounds
builder orders and agent actions signed under a reusable grant. It also includes
the ceremony page fixes (#128), policy presentation (#134), cancelled-approval
status (#136), the Machine x402 and MPP payment review (#125), the trusted clock
rollback fix that Bloom v0.4.1 ships (#119), and the native SOL fee check (#127).

Machine's own paid-HTTP payments (System subjects `paid-http.x402` and
`paid-http.mpp`) send a message review envelope with every signature. Broker
rebuilds or decodes the signed preimage from it, refuses an approval without it
or with one that differs, and shows the owner what the signature pays
(bloom-directory/pm#89):

- x402 sends EIP-712 typed data: EIP-3009 `TransferWithAuthorization`, or
  Permit2 `PermitWitnessTransferFrom` whose spender is the x402 exact proxy,
  which pays only `witness.to`. The owner sees the token, amount, recipient and
  validity window.
- A Tempo MPP charge or session-open transaction sends its exact signing
  preimage (`tempo_transaction`). The owner sees each recipient and amount, or
  the channel's payee, token and deposit.
- A Tempo MPP voucher (session open, voucher or close) sends `tempo_voucher`:
  chain, escrow, channel ID and cumulative amount. When Machine opened the
  channel it reads the payee, token, salt and authorized signer from the open
  call and records them in Machine-private state (`requests/private/mpp-channels`,
  keyed by channel ID). Later vouchers include them, and Broker checks they hash
  to the channel ID. A channel opened before Machine recorded it has no
  parameters, so the owner sees only the channel ID and amount with a warning.
  Machine refuses MPP topUp, which it never builds.
Polymarket v0.1.6 and Hyperliquid v0.1.7 do not satisfy the package contract.

When combining Bloom #322 and #293 with the compiled token catalog, policy
symbols must resolve uniquely back to the same chain/address. Ambiguous tickers
must not authorize multiple tokens. Typed pUSD funding checks the user's deposit
wallet as recipient, not the pUSD contract. Use a specific recipient approval
or an explicitly approved Petal destination rule; do not widen the default
recipient allowlist to accommodate every deposit wallet.

Petals always submit complete payload bytes through a payload-bearing host
call. Hash-only guest signing is unsupported. Machine may validate guest
capabilities and provenance, but only Broker can authorize and only Signer can
produce the signature.

### Operation-class granularity and `fee_asset`

A provenance operation class may name a `fee_asset`. That field is not a
description of what the class *may* charge; it is a requirement on every
claim in the class. Broker matches the class's `fee_asset` against the
claim's `declared_fee` and denies the mismatches outright: a class with a
`fee_asset` denies a claim declaring no fee (`FEE_REQUIRED`), a class
without one denies a claim declaring a fee (`FEE_NOT_ALLOWED`), and a declared
fee naming any other chain or asset is `FEE_ASSET_MISMATCH` — the chain is
compared as well as the asset, so a right asset on a wrong chain is denied too.

So a `fee_asset` is only correct on a class whose every operation is
fee-bearing, and a class has to be uniformly one or the other. A venue's
ordinary classes are fee-free: Hyperliquid signs cancels, leverage updates,
and plain orders under `hyperliquid.agent_action` (sessions) and
`hyperliquid.order` (owner) with no fee declared, and Polymarket signs plain
CLOB orders under `polymarket.order.poly1271` the same way. Naming a
`fee_asset` on any of those would deny most of that venue's legitimate
traffic.

Fee-bearing operations sign under their own classes (a Hyperliquid builder-coded
order through a dedicated route; Pump.fun Solana writes under their four
Solana classes). Enrollment catalogues the classes in the table below, with the
asset named there — the table is the source of that asset, not the Petal's
manifest — and Broker then counts the declared fee against the approval's value
limits instead of refusing it.

| Fee-bearing class | Fee asset | Fee-free sibling |
|---|---|---|
| `hyperliquid.builder_order` | `hyperliquid` / `usdc` | `hyperliquid.order`, `hyperliquid.agent_action` |
| `pumpfun.buy`, `pumpfun.sell`, `pumpfun.close_token_account`, `pumpfun.launch` | `solana` / `native` | none (every Pump.fun Solana write pays a Solana network fee) |

Polymarket's builder-code class is deliberately not catalogued. Its fee cannot
be bounded from what the owner signs: CLOB V2 removed `feeRateBps`, so the
signed order carries no fee, and the builder's maker and taker rates live
off-chain on the builder's profile with no per-user approval. Cataloguing it
would have Broker count a fee nothing can check. Hyperliquid's is catalogued
because its fee *is* derivable from the signed order: bloom-broker#131 computes
Broker's own bound from each leg's limit price and size and refuses a claim
declaring less. Pump.fun's four Solana classes are catalogued for the same
reason: Broker computes the Solana network fee bound from the signed message's
required-signature count and compute-budget instructions and refuses a claim
declaring less.

Derivable is the precondition; bounded is the requirement. A declared fee that
Broker does not check against the signature is a figure the owner's limits
count and nothing verifies, so a row here is only safe once the pinned Broker
bounds that venue's fee — which is why the row and the pin that bounds it
belong in the same change, and why a Petal emitting the class must not be
released ahead of either. Until something bounds a Polymarket builder fee, that
class stays fee-free and a claim declaring a fee under it is denied
`FEE_NOT_ALLOWED`.

Splitting a fee-bearing operation into its own operation class is what makes
a `fee_asset` safe to assert. Adding one to a shared class is a breaking
change to every non-fee route that signs under it, and leaving it off a class
whose claims declare a fee refuses every one of them.

The class names are deliberately not uniform, because the venues are not.
Hyperliquid identifies a builder by address, charges the fee per order, and
bounds it by a cap the user approved on-chain, so a declared fee can be checked
against something the owner already agreed to. Polymarket identifies a builder
by an opaque `bytes32` code whose maker and taker rates live on the builder's
profile, with no per-user approval and no per-order fee field, so nothing at the
venue bounds it. That difference is why only one of the two is
catalogued, and a reviewer should be able to tell which model a class belongs
to from its name.

A declared fee is not a bound. It is what Broker counts against the approval's
value limits, and on a venue that does not enforce it the two can diverge:
Polymarket's CLOB V2 order carries no fee field, its operator supplies the fee
at settlement, and a review of bloom-petal-polymarket reproduced a signed
50 pUSD buy settling for 550 — a figure from that review rather than from
anything reproducible in this repository. A class whose declared fee nothing
enforces is only honest in the direction the signature does bound, which is why
bloom-petal-polymarket#10 refuses a buy on its builder-code route and signs
only sells, where the outflow is the shares the order commits to. That
reasoning is the evidence behind the precondition stated below, which is the
operative rule: a fee must be derivable from what the owner signs. The shipped
Petal has no builder-code class at all, and #10 is held until something bounds
the fee. Cataloguing a fee asset says what asset a claim must name; it does not
make the amount enforceable.

Adding a venue starts with a precondition, not a row: the fee must be derivable
from what the owner signs, or Broker counts a figure nothing can check. That is
why Polymarket's class is absent above. Given it, a venue is one row in
`FEE_BEARING_OPERATION_CLASSES` (`crates/bloom/src/triad_enrollment.rs`) plus
the Petal-side route split that makes the new class uniformly fee-bearing, and
then the class on that Petal's `PetalAuthorityRoute` row with a pin bump — without which
`validate_release_authority` rejects the release for declaring a class the pin
does not list.

`FEE_BEARING_OPERATION_CLASSES` governs Petal provenance only; System records
come from the shipped catalog template, and the one of them that names a fee
asset — `solana.native-transfer` — gets it from there rather than from this
table. A row is inert until a Petal emits that exact class, and the catalogued
chain and asset must match the Petal's `DeclaredFee::Fee` exactly or Broker
answers `FEE_ASSET_MISMATCH`.

Cataloguing makes the claim authorizable. Whether it is also *reviewed* is not
answered by the two tables, and reading them alone gets it wrong. The pinned
Broker chains a third entry after them
(`service.rs`, `.chain([&message_review::hyperliquid::BUILDER_ORDER_CLASS])`),
in the Petal-subject work shared by both selector arms rather than in the exact
path alone, so an **exact** builder order does require the decoded order review,
exactly as `hyperliquid.order` does, even though the class is registered in
neither table.
Broker's own comment gives the reason: builder orders stay out of the
exact-only list because sessions sign them under reusable grants, "but an exact
one is reviewed". The reusable form is not unreviewed either — its fee is
checked at use time instead of at preparation (`service.rs`, where a
builder-class claim under a Petal selector joins `agent_action`). This is a
property of bloom-broker#131, not of the tables: before it, the exact path
chained the two tables alone. A live claim on the exact path confirms it,
answering `SelectorMismatch`, "This message operation requires a review
envelope; upgrade Bloom Machine and the Petal".

A session-signed builder order is *not* outside Broker's delegated-action
witness. `message_review` selects that witness on
`builder_order || operation_class == "hyperliquid.agent_action"`, and the gate
inside admits a declared fee for the builder class alone
(`!builder_order && claim.declared_fee != DeclaredFee::None` is what refuses).
So such a claim is refused without a use-time witness rather than waved past
one. It still cannot be authorized today, but for the remaining reason only:
the reusable key-scope approval carries empty `value_limits`, and a declared
fee is the first value to reach it. The class is in neither table, and that
does not mean unreviewed: the exact path chains it in separately, as above, and
the reusable path, which does not, is covered by the delegated-action witness.

**Registering a fee-bearing class in those tables is not the remedy, and for
Polymarket it is the opposite of one.** `validate_petal_profile` rejects any
claim in a `POLYMARKET_REVIEW_OPERATION_CLASSES` class that declares debits,
destinations or a fee, so listing the builder-code class would deny every claim
it exists to permit — in practice it would fail even earlier, since
`polymarket::decode` rebuilds the order with a zero builder field and the
preimage comparison runs before that check. On the Hyperliquid side
`message_review_requires_exact` makes prepare refuse a reusable Petal approval
whose scope contains such a class. bloom-petal-hyperliquid#19's manifest declares
the builder class on its `[[key.derive]]` route — the released Petal declares
no builder class at all — but each route grant's classes are
filtered by the scope the Petal actually requests
(`bloom-daemon`), and that request is conditional — only a session created with
a builder bound asks for the builder class. So listing it would make
builder-bound session scopes unpreparable; a plain session, which requests
`hyperliquid.agent_action` alone, is unaffected.

The delegated-action witness already covers the builder class, as above, so a
builder-class claim does not bypass it: without a witness the claim is refused,
`SelectorMismatch`, "Agent action requires its full use-time witness; upgrade
the Hyperliquid package". What the session path still needs is value limits on
the key-scope approval, which Machine's own
`prepare_petal_key_reusable_approval` (`bloom-daemon`, not Broker) leaves empty.

The fee's asset is not Petal-asserted: `validate_builder_fee` requires
`chain == "hyperliquid" && asset == "usdc"` outright, and a declared amount at
or above the bound the review carries, computed from the leg's limit price, size
and the builder's rate, so the catalogued row and Broker's own check must agree
before a claim is authorized. Only core perpetual limit legs are bounded at all;
trigger orders, asset ids at or above 10,000 and non-`Alo` sells are refused
rather than bounded.

What the owner sees of the market is weaker than the fee binding. The
`Market ID (identity unverified)` label is replaced whenever the id parses as a
`u32`, whether or not Broker can name that market: an id outside the bundled
mainnet list renders as `Market <id> (not in this Bloom release's market list)`,
and on any other network as `Market <id> (testnet; Bloom has no testnet market
names)`. So the caveat is dropped precisely where the market cannot be named,
and survives only for a value that is not a number at all.

## Ceremony and public projection

Broker owns the canonical `http://localhost:18734` ceremony application,
review, session token, origin checks, rate limiting, and browser API. Before
returning a launch URL it obtains Signer's signed ceremony contribution and
binds that contribution into the WebAuthn challenge and rendered review.

`sealed_approval.prepare` returns the public preparation fields:

```text
approval_id
state = AWAITING_CEREMONY
ceremony_url
ceremony_expires_at
review_manifest_digest
```

The URL is a single-use owner-readable launch secret. Machine may expose it
only under the originating action or deliberate CLI response; it must not log
it, expose it to a Petal, proxy ceremony HTTP, or rebuild it from local state.
Preparation is idempotent by operation ID and immutable request digest.

Browser returns the raw WebAuthn assertion to Broker. For local encrypted
custody, Browser separately HPKE-encrypts PRF output to Signer. Broker verifies
its part and relays the unchanged assertion and ciphertext through
`ceremony.complete`; Signer independently verifies the assertion, contribution,
scope, RP/origin, user verification, and encrypted-input binding before
activation.

After activation, expiry, cancellation, or failure, Machine clears the URL and
retains only terminal public status. Machine restart reconstructs projections
from Broker rather than local approval artifacts.

## Signing use

For each operation Machine sends Broker the exact payload, operation identity,
approval identity, public key reference, suite, and applicable Petal claim.
Broker loads the active approval and current canonical policy, validates the
operation, durably reserves budgets/counters, and sends Signer a short-lived
Broker-signed request.

Signer independently checks Broker authentication, approval activation,
wallet and `KeyRef`, selector, suite, operation identity, expiry, revocation,
rate backstops, signature counts, and replay. Its signing receipt and Broker's
validation receipt bind the public result to both decisions. Machine never
receives the internal Broker-to-Signer request or any backend credential.

Approval revocation, expiry, counter exhaustion, policy mismatch, Broker
unavailability, or Signer unavailability fails closed. Machine cannot fall
back to a local key, old approval artifact, retired local authorization state,
or hash-only adapter.

## Petal-scoped delegated keys

A Petal that needs a delegated identity uses the generic key-derivation custody
workflow. Signer derives and owns a child `KeyRef` whose immutable scope binds
the wallet, parent key, installer-pinned package hash, route, derivation
purpose, allowed suites, and lifecycle. Petal and Machine receive public key
metadata only. Every use still requires a matching Sealed Approval and is
independently scope-checked by Broker and Signer. Machine may provision one
reusable approval immediately after key derivation, covering only the typed
routes and route-specific classes present in both the immutable derived-key
scope and installer-signed provenance. Machine retains the public approval
binding with the `KeyRef`; the Petal receives neither an approval capability
nor another ceremony for each matching action.

For manifest-scoped Petals, canonical route patterns, operation classes,
crypto suites, and the maximum lifetime are authenticated package bounds. The
component may request narrower classes, suites, or lifetime, but Machine
rejects widening and supplies the resolved route IDs itself. Packages predating
that complete manifest scope retain their legacy request semantics only as a
compatibility path.

Petals construct venue actions through the generic custody/signing interfaces;
Machine and Signer do not implement a native venue account or submission flow.
Broker independently reads supported signing formats before owner approval.
An installed Hyperliquid Petal uses the generic derived-key scope instead of a
native Machine agent-session key.

## By-key revocation and Exact survival

`sealed_approval.revoke_for_key` revokes every Sealed Approval whose terms
bind one key. Broker resolves the set from its own journal, so a caller whose
record of approval ids is stale still stops all of the key's automation, and
the method is idempotent. Prepared and awaiting-ceremony approvals are
cancelled by the same journaled operation; a pre-stop ceremony cannot complete
into a usable approval afterwards. Machine uses it for the session `stop`
write and treats only terminal reports (revoked, failed, exhausted, expired,
cancelled, orphaned) as success.

An Exact approval drops only the scope-expiry comparison: wallet, route,
package, suite, operation class, and lifetime restrictions still bind, and
reusable approvals still expire on the key scope. Consequently a stopped or
expired Petal session can still obtain a fresh payload-specific Exact approval
within the key's remaining restrictions — that is the recovery path its
`eligible_exact_routes` projection points at, not a bypass of the stop.

## Separation from custody and policy updates

Custody ceremonies share Broker's browser origin and common ceremony status,
cancel, expiry, HPKE, and audit mechanisms, but they produce custody receipts
rather than Sealed Approval activation receipts.

Policy update is a `policy_update` custody ceremony. Machine calls
`policy.validate_update`; Broker parses the proposed bytes, verifies the
Signer-authenticated baseline, constructs the exact review, and originates the
Signer ceremony. After completion, `policy.commit_update` calls Signer's
compare-and-swap with the proposed bytes, ceremony receipt, and Broker
validation receipt. There is no direct Machine policy writer or commit path
without a completed receipt.

## Client surfaces

Foreground CLI, foreground VFS facade, and mounted VFS all use these same
Broker and Signer methods. A foreground client may deliberately open the
Broker-provided URL. A mounted write never opens a browser; it projects the URL
for the expecting client to open or forward. See
[`Interaction Modes.md`](./Interaction%20Modes.md).

## Broker-owned persona accounting

Reusable persona authority uses the existing Petal Sealed Approval selector.
Broker alone interprets, reserves and journals session asset amounts, nominal
conversion conventions and shared spending limits. Signer receives its existing
structural enforcement projection; no economic session descriptor, ledger or
native-session selector crosses the south edge. Its existing opaque request
nonce commits the Broker descriptor, and the signed Broker review displays it.

The first compiler covers fee-free Polymarket BUY orders only. Each signing use
carries the complete prepared witness. Broker reconstructs the actual preimage
and matches its gross maker amount to the charged `polygon:pusd` debit before
reserving. SELLs and other actions do not borrow that authority. These checks
establish signing terms, not settlement or economic containment of a compromised
Broker. Machine retains the witness in its immutable retry identity.
