# Solana Native Integration

**Status:** implemented for local, devnet, and explicitly enabled mainnet use
on the unmerged BIP-39/Solana stack. Automated validation and genuine WebAuthn
verification with a virtual authenticator pass; a physical-authenticator
rehearsal remains a release gate.
**Audience:** Bloom engineers, Petal authors, and implementation agents

## The decision

Solana is a first-class part of `bloom` itself — integrated **the same way
EVM is integrated**: in-tree crates (`bloom-solana`, `bloom-solana-tx`), not a
sandboxed, content-addressed Petal package. This supersedes an earlier
approach (`feat/solana-support`, PR #166, the `bloom-petal-solana` repo) that
shipped Solana as a **verified-chain-Petal**: a driver Petal plus a parallel
mini-Machine (`bloom-solana-machine`), a second CLI (`bloom-solana-cli`), a
bespoke signed catalog, and an RPC mediator (`bloom-chain-rpc`).

That work is **parked as reference, not deleted, not developed further** —
it stays available for the reusable pieces it produced (see "What carried
forward" below), but it is not the pattern for adding Solana, or any future
chain, to Bloom.

## Why the Petal shape was rejected

The verified-chain-Petal design duplicated facilities the Bloom Petal
runtime already provides: `bloom:http`'s `net.allow` policy, daemon-mediated
`chain_read`, `bloom:sign@0.2.0`'s `sign_payload_outcome`, durable
`petal_signing_requests`, and `PreinstalledPetal` pinning. Standing up a
parallel mini-Machine and a bespoke signed catalog to reimplement those,
just for one chain, was scope the Petal boundary exists specifically to
avoid. The Petal sandbox is the right shape for domain plugins that need
isolation from Bloom Machine's own trust boundary — one more base-layer
blockchain is not that; it belongs in the same crate family as every other
chain Bloom talks to directly.

## What "native" means concretely

- **Crate shape, not custody mechanism.** `bloom-solana` (read-only chain
  client) and `bloom-solana-tx` (transfer engine, outbox, reconciliation)
  mirror `bloom-evm` and `bloom-tx`'s shape and directory conventions
  exactly: `<home>/.solana-outbox/<wallet>/<chain>/{pending,sent,failed}/<id>/...`,
  a public `intent.json` atomically updated on state transitions, and a
  `receipt.json` sibling once finalized. Pre-broadcast signatures and approval
  proofs remain private host sidecars. While owner action is required, a
  sanitized `approval_challenge.json` exposes only the reviewed transfer facts,
  approval id, expiry, ceremony URL, and exact retry path through the VFS; it is
  removed before broadcast and on every terminal transition. EVM's own
  crates are `alloy`-typed throughout with no chain-agnostic trait to
  implement against, so this is a parallel crate family, not a shared
  abstraction over EVM's — see `crates/bloom-solana-tx/src/outbox.rs` vs
  `crates/bloom-tx/src/outbox.rs` for how close the mirroring is today (real
  duplication, tracked as a deliberate, separately-scoped follow-up rather
  than a bad shared abstraction rushed to avoid it).
- **Custody: the same Signer+Broker triad EVM uses**, not a bespoke Solana
  keystore. Solana keys come from the BIP-39 multicurve derivation
  (`wallet.accounts`, `AccountAllocate`) — the same seed phrase / passkeys
  that produce the EVM address produce the Solana one. Signing goes through
  the same `TriadSigningService`/`MachineBrokerClient` pattern EVM's
  `transaction.confirm` exact-signing already uses; Solana didn't invent a
  parallel signing seam.
- **RPC transport is a parallel, not reused, stack.** `bloom-rpc`'s
  Ethereum-typed layers (`RootProvider<Ethereum>`, the `alloy` transport
  stack) don't fit Solana's JSON-RPC shape. What *is* shared, via
  `bloom-rpc-common` (chain-agnostic by design): `HealthRegistry` (endpoint
  cooldown/scoring) and the retry-classification rule table. Solana's own
  `reqwest`-based transport reimplements alloy's retry/throttle/fallback/probe
  pattern on top of those shared pieces rather than the `alloy` stack itself.
- **Shared indexed mount surface.** Solana chains route through the
  `wallets/<wallet>/<n>/chains/<chain>/...` VFS family alongside EVM chains —
  same outbox route shape (`outbox/new.tx`, `outbox/pending/<id>/{confirm,cancel}`,
  `outbox/{pending,sent,failed}/<id>/...`), dispatched to a Solana transfer
  engine instead of the EVM `TxEngine` when the chain name resolves to one.
  See `crates/bloom-vfs/src/handlers/wallets/accounts.rs`'s
  `lookup_account`/`list_account` for the dispatch point, and `docs/examples-domain/01-chains.md` for the
  general (currently EVM-focused) walkthrough of that surface's read side.

## Registered semantic verifier: authoritative on the native signing path

Broker contains the Anza-based, golden-vector-pinned
`solana-system-transfer-v1` verifier carried forward from the parked Petal
work. The native engine sends a `SystemUseClaim` with `ProofVerified`
assurance and the serialized message as assurance evidence. Broker checks the
evidence digest, selects the digest-pinned compiled verifier, independently
re-parses the message, and requires it to establish the destination, debit,
payload digest, and recent blockhash before policy can authorize signing.
Genesis and last-valid height remain explicit claim context and are rechecked
against the live RPC by Machine; the verifier does not pretend those facts are
encoded in a Solana message. Machine-asserted claims, mismatched evidence, incomplete
verifier results, and destinations outside policy fail closed. Broker
integration tests exercise this complete `authority.authorize()` path.

Machine then rechecks the locally recorded Ed25519 signature, current
blockheight, and live cluster genesis; runs signature-verifying simulation over
the exact transaction bytes; and requires `sendTransaction` to return the
same signature before advancing durable state.

## Approval completion is Machine's job, not the agent's

The approval binds the exact message bytes, blockhash included. Two clocks
bound it: the blockhash it binds is valid for about 150 blocks, roughly a
minute on mainnet-beta and about 36 s on devnet, and the ceremony closes when
that blockhash is estimated to expire, never after the approval TTL
(`SIGN_TTL_MS`, 90 s). An owner therefore cannot approve a transfer whose
blockhash has already gone. The estimate converts the blocks left at the
cluster's recent slot time (`getRecentPerformanceSamples`, at most 400 ms;
200 ms when it cannot be read), read at most once a minute so that `sign`
and `restage` judge a blockhash at the same rate. A sign under an approval
the owner already gave reads no rate at all. A block takes at least a slot,
so the estimate errs short: the page may close a little before the transfer stops
being signable, never after. Broker refuses a sign after the approval's
expiry, so an approval in its last second may be refused. Everything
between the owner's approval and `sendTransaction` competes with the blockhash
window. An agent that has to notice the approval and write `confirm` again
routinely loses that race, and the owner is asked to approve the same transfer
twice (#259 records the mainnet evidence).

Machine therefore finishes the confirm itself. When a `confirm` prepares a
ceremony, the wallets handler writes the public `approval_challenge.json`
(with `sends_on_approval: true`) and starts a completer for that approval id.
The completer polls the Broker's approval status every 500 ms until the
ceremony or the blockhash window closes, the approval reaches a terminal
state, the entry leaves `pending/`, or a later confirm replaced the ceremony
it watches. The moment the Broker reports the approval active it runs the
same sign-and-broadcast path a repeated `confirm` would, so no signing or
broadcast rule is bypassed; it only removes the agent's round trip. It has
no caller to report to, so it records each failure in `last_error.json`
beside the entry. A failure that may pass (Broker or the RPC briefly
unavailable, a status it cannot read) is recorded as `retrying`, and the
completer tries again on its next poll while the approval stays active. A
refusal that stands (a policy limit, a declined or expired approval) stops
it. When the watch ends with the entry still pending, the `retrying` record
is rewritten as `stopped`, so it never promises a retry that will not come.
It writes that `confirm` through the router (`Vfs`),
which hands every mounted handler a non-owning `WeakVfs` when it is built, so
Bloom's own confirm is journalled as a Machine effect and refused while the
journal is unavailable, exactly like an agent's.

Two properties make the repeated `confirm` harmless while a completer runs:
`SolanaTransferEngine::sign` holds the entry's operation lock, and it returns
an already recorded signature instead of asking the Broker to sign a second
time (which the Broker would refuse as a replay of a used approval). A
confirm that arrives after the entry has been sent asked for what already
happened, so it gets that send's answer; `cancel` of a sent entry is refused
with where the entry now is.

`sent/` alone does not mean sent: `broadcast` moves the entry there before
simulating it, so a failed simulation or a failed `sendTransaction` leaves it
there too. The engine therefore records how each broadcast ended beside the
entry: `submitted.json` once the RPC accepted the transaction, or
`broadcast_error.json` with `submitted: false` (stopped before
`sendTransaction`) or `submitted: "unknown"` (the request was made; only
reconciliation by signature can settle it). A late confirm waits on the
entry's operation lock for any broadcast still running, then succeeds only on
a successful receipt or, before one, `submitted.json`. A failed receipt, or
`unresolved.md` once the reconciler gives up on the signature, fails, as does
any other recorded reason.
An IPC confirm that was waiting on the approval applies the same test before
reporting success. A repeated confirm while the owner has not yet approved
is answered as still awaiting approval: Broker refuses to sign under an
inactive approval (`CLAIM_INVALID`), and the handler checks the approval's
status before treating that refusal as a failure. If that status cannot be
read, the answer says Bloom is still trying and not to stage the transfer
again.

The completer is in-memory state. A Machine restart ends every watch, and no
watcher is started for entries already in `pending/`: an entry whose ceremony
is still open is finished by the next `confirm`, and one whose ceremony has
expired is swept and must be staged again, exactly as before the completer.

This does not lengthen the window itself. A multi-minute ceremony still needs
the approval decoupled from the blockhash (durable nonces or a normalized
binding), which is tracked in #259 and pm#58.

## Provenance and operator configuration

The provenance catalog gains a `solana.transfer.confirm` entry
authorizing the native-transfer operation class, documented in
[`2026-08-18-solana-provenance-catalog.md`](../specs/2026-08-18-solana-provenance-catalog.md).
Operator-facing chain configuration lives in `[solana_chains.<name>]`,
parallel to `[chains.<name>]` for EVM — `Config::validate()` refuses a
config where a chain name is configured in both.

## Mainnet posture

Newly generated configuration includes `solana-mainnet` and `solana-devnet`,
using the public `https://api.mainnet.solana.com` and
`https://api.devnet.solana.com` RPC endpoints and the pinned mainnet-beta and
devnet genesis hashes, so a transfer can be rehearsed on devnet with valueless
test SOL. Broadcasting is available on every configured chain. The obsolete
`allow_broadcast` configuration field is ignored and is not emitted into new
configs. Existing network entries retain their endpoints and genesis pins;
missing Arc, `solana-mainnet` and `solana-devnet` entries receive the default
configuration, unless the name is already taken by another network. Local
validators and other custom clusters remain explicitly configured networks.
Unpinned networks can be used for reads, but cannot submit transactions.

Mainnet and test clusters never share an intent. A transfer staged on any
cluster whose proven genesis is not mainnet-beta's must carry
`"test_network": true`, and one staged on mainnet-beta must not; Machine
refuses a mismatch before anything is staged or the Broker is asked. So an
agent cannot send test SOL as a payment, or real SOL as a rehearsal, without
saying which it meant. A transfer staged on a test cluster then says it moves
valueless test SOL in its plan, staging reply and result.

The public endpoint is rate-limited; operators can replace it with their own
RPC endpoint under `[solana_chains.solana-mainnet]`. See Solana's
[public RPC documentation](https://solana.com/docs/references/clusters).

Mainnet uses the ordinary Solana transaction path. Operators must supply a valid
`expected_genesis_base58` pin for existing custom Solana entries; Machine verifies every
configured endpoint against that genesis at staging and again before its
single broadcast attempt. Broker policy and the passkey ceremony remain
mandatory.

### Broadcast eligibility is not a delivery guarantee

`status/chains/<chain>/status.json` reports `broadcast.eligible`. That means
a genesis is pinned and live verification succeeded against **every**
configured endpoint at the moment of
the read. It is not a prediction that a transaction will be accepted or will
land — fees, blockhash expiry, account state and validator admission all
still apply, and none of them are observable from a status read.

Genesis reporting distinguishes three states rather than two:

| `genesis.all_endpoints_verified` | meaning |
| --- | --- |
| `true` | a genesis is pinned and every configured endpoint matched it |
| `false` | a genesis is pinned and verification failed or could not run |
| `null` | nothing is pinned, so nothing was verified — not an implicit pass |

## Reading Solana state through the VFS

Solana chains appear under `wallets/<wallet>/<n>/chains/` when that account
has a Broker-projected Solana address, and in the global `status/chains/` tree.
Two rules shape the surface.

**Paths select a numbered account; fingerprints identify its key.** Match the
intended Solana key's full fingerprint and derivation path in
`wallets/<wallet>/accounts.json` to the entry's `number`, then verify the key
in `wallets/<wallet>/<n>/account.json`. The canonical read path is
`wallets/<wallet>/<n>/chains/<chain>/`, exposing `address`, `balance`,
`balance.raw` and `balance.json` directly.

Account `0` explicitly selects the canonical initial child; account `n`
selects that numbered child's key even when other children exist. A missing
family or projected address fails instead of substituting another account.
A unique fingerprint prefix is accepted as input convenience in `new.tx`,
but it must identify the same account selected by the numbered outbox path.
Approval and signing bind the exact `KeyRef`, never a list position or number
alone.

**Reads that need the chain are exactly the reads that say so.** Listing an
account directory, stat-ing any leaf, and reading `address` are served from
the Broker's `wallet.accounts` projection alone. Only `balance*` and the
chain status leaves contact a Solana node. A wallet therefore stays
inspectable while a cluster is unreachable, and listing a wallet never fans
out one RPC call per child.

Chain status is published once per chain under
`status/chains/<solana-chain>/`, not repeated beneath every wallet, because
RPC health, cluster identity and broadcast posture are properties of the
chain. Each observation in `status.json` is attempted independently: a failed
call degrades its own field to `null` and records a reason under `errors`
while the rest of the document still renders. Endpoint URLs are redacted
wherever they appear, including inside error text.

Solana chain directories deliberately do not carry `chain_id` or
`block_number`. Solana has neither, and publishing an EVM-shaped view of it
would be a lie of convenience; it exposes `slot` and `block_height` instead.

## What carried forward from the parked Petal work

Not everything from PR #166 was Petal-hosting machinery with nothing left
to host once the shape changed. Reused directly:

- The Anza-based semantic verifier (`solana-system-transfer-v1`) described
  above, now authoritative on the native signing path.
- BIP-39 SLIP-10 Ed25519 derivation — never Petal-shaped; it's the same
  derivation infrastructure EVM's HD wallets use.
- CAIP-2 chain-identity mapping and golden test vectors.

Not reused: the mini-Machine, the second CLI, the bespoke signed catalog,
the `bloom-chain-rpc` mediator, and `bloom-chain-action`'s outbox/artifact
template system — all superseded by mirroring EVM's existing outbox/
reconciliation pattern instead of inventing a Petal-hosting equivalent.
