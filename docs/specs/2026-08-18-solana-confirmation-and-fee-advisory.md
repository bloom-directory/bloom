# Solana confirmation and fee advisory (the `BumpScanner` analogue)

**Status:** core expiry handling implemented; early dwell/congestion advisory
remains deferred.

**Mirrors:** `bloom-tx/src/bump_scanner.rs` in role only — the *mechanism* is
designed from Solana's actual fee and freshness model, not EVM's.

## Why EVM's `BumpScanner` does not transfer

EVM's scanner detects a stuck tx by two triggers — *basefee* (`current_basefee
> original_max_fee * (100 + pct) / 100`) and *dwell* (still pending after
`stuck_after`) — and writes advisory `bump.tx` / `cancel.tx` artefacts. The
bump is meaningful because Ethereum txs are **nonce-replaceable**: resubmitting
the same `(from, nonce)` with a higher fee *replaces* the stuck tx.

Solana has neither a basefee auction nor nonce replacement:

- **No nonce.** There is no `(from, nonce)` to reissue. A transaction is
  content-addressed by its message bytes; changing anything (including the
  blockhash) changes the message, which changes the signature. A "bump" is a
  *new transaction requiring a new signature* — and therefore a new approval
  on Bloom's side.
- **No basefee.** Fees are `base (5,000 lamports/signature) + priority fee`.
  Priority is expressed as a *compute-unit price* (micro-lamports per compute
  unit) via a `SetComputeUnitPrice` instruction, not an auction the miner
  clears. There is no market floor to track.
- **Hard freshness deadline.** Every tx carries a recent blockhash and a
  `lastValidBlockHeight`. Past that height the tx is *permanently* invalid —
  it will never land no matter how long it sits in an RPC queue. This is the
  Solana analogue of EVM's nonce gap / dropped-tx, and it is the primary
  "stuck" condition.

## What "stuck" means on Solana

A sent transfer is stuck when, without a confirmed `receipt.json`, one of:

1. **Blockhash expiring** — `current_block_height` approaches (or has passed)
   the staged `lastValidBlockHeight`. The tx can no longer be confirmed.
2. **Dwell without confirmation** — the tx was sent long ago (relative to the
   cluster's normal confirmation latency) and no signature status is visible,
   indicating it was dropped from RPC queues before any leader processed it.
3. **Congestion** — the tx is landing slowly because the staged priority fee
   (compute-unit price) is below the cluster's current market rate, so leaders
   repeatedly skip it in favour of higher-priced txs.

## The advisory mechanism

A `SolanaConfirmationAdvisor` scans `sent/<id>/` entries that are unmined
(no `receipt.json`), mirroring `BumpScanner`'s posture exactly: **it writes
advisory artefacts only; it never broadcasts and never signs.**

For each stuck entry it writes, next to the entry:

| Artefact | Content |
|---|---|
| `restage_advice.json` | machine-readable: `kind: "restage"`, `replaces` (entry id), `reason` (`blockhash_expiring` \| `dwell` \| `congested`), the staged `destination`/`lamports`/`fee_payer`, the current blockheight vs `lastValidBlockHeight`, and an advisory `priority_fee_micro_lamports_per_cu` (see below) |
| `restage.md` | operator-facing text: *"this transfer's blockhash expires at height N (now M); restage with a fresh blockhash to retry — this requires a new signature and approval"* |

The advice is deliberately **not** a stage-able intent (unlike the EVM
`bump.tx`'s aspirational direction): restaging requires a fresh blockhash
*and* a new signature, both of which demand operator (and owner-approval)
participation through the normal stage → approve → sign path. There is no
safe automatic retry.

### Priority-fee advisory (the "bump" component)

When the trigger is congestion, the advisor suggests a compute-unit price
derived from Solana's own fee signal, not an EVM-style percentage bump:

- read `getRecentPrioritizationFees` (recent per-compute-unit priority fees
  actually paid by landed txs) when the node supports it;
- take a high percentile (e.g. p75–p90) of the recent window, floored at the
  staged price, and capped by the operator-configured
  `max_priority_fee_micro_lamports_per_cu`;
- record the quoted number as an **asserted** observation (it is a network
  reading, never verifier-proven), and render it as such in the advisory.

This mirrors EVM's *role* (bounded, operator-capped fee advice) while using
Solana's actual price signal. If `getRecentPrioritizationFees` is unavailable
or the node is a local validator, the advisor omits the price component and
reports only the blockhash/dwell trigger.

### Implemented freshness and restaging behavior

Bloom never treats a missing signature status as proof that a signed
transfer failed. `getSignatureStatuses` with history search can return `null`
for a landed transaction: a BigTable lookup error reads as `null`, pruned
ledgers drop old blocks, and a ledger stored with transaction history disabled
holds blocks without statuses. Only an observed status changes a signed
transfer's state.

Expiry cleanup acts on pending entries only after every configured endpoint's
finalized height passes the blockhash window; a lagging or unavailable
endpoint retains them. Then:

- An unsigned entry moves to `failed/expired`.
- An entry with a broadcast marker moves to `sent`. Its bytes may be on-chain
  (an older binary could crash between the marker and the move), so
  reconciliation owns it.
- A signed entry that some endpoint reports moves to `sent`.
- Any other signed entry stays `pending`. The operator can `cancel` it or
  `restage` it.

Simulation exposes signed bytes to an RPC, so broadcast writes its marker and
moves the entry to `sent` before simulating. Cancel and restage refuse any
entry with a broadcast marker, in `pending` or `failed`. A state move fsyncs
both the source and destination directories. A broadcast attempt's signature
stays readable in `broadcast_attempted.json` after retirement; a signature
that was never broadcast stays private, and raw signed transactions are
removed. The mounted `intent.json` reports the outbox's current status,
including after an interrupted move. Signing and broadcast also refuse
expired messages.

For an expired pending entry, writing non-empty content to `restage` creates a
new immutable stage with the same destination and lamports but a fresh
blockhash and fee quote. The old entry becomes `failed/expired` and links to
the replacement through `restage_advice.json`; approval and signature state
are not reused. `bloom wallet restage` is the same write from the CLI. A
blockhash too close to expiry for `sign` to ask the owner counts as expired.
Restage refuses while the entry's approval can still send it: its page awaits
the owner, or the owner approved (or Bloom recorded the signature) and Bloom's
watch is sending, and the cluster has not passed the entry's last valid block.
It also refuses, staging no replacement, when the RPC answers with the entry's
own blockhash.

Two paths handle an expired entry without being asked. The expiry sweep does
not restage: it writes `restage.md` beside an unsigned entry it retires,
naming the sink and the command, because nobody is watching an entry the
sweep finds. A `confirm`
of an entry whose blockhash expired before any ceremony was prepared (no
approval challenge, no recorded signature, no broadcast marker) restages it
and asks the owner for the replacement in the same write; the response names
the replacement's challenge. Once a ceremony, signature or broadcast marker
exists, an expired entry is left for the operator exactly as before.

The reconciler polls sent transfers every 2 s. A `processed` or `confirmed`
observation is published as `confirmation.json` beside the entry and
rewritten as the view changes; it is an observation, not an outcome. An
endpoint that stops reporting the signature before expiry does not clear it,
so a view of a fork the cluster dropped can stand until then. At
finality it is brought up to `finalized` just before the receipt, which
supersedes it. `broadcast_attempted.json` and the receipt carry
an `explorer_url` on the clusters Bloom pins (mainnet-beta and devnet).

A `sent` transfer gets a receipt only from a finalized observation, from the
failover endpoint or from any configured endpoint asked directly. If no
endpoint reports it after the blockhash window closes, it stays in `sent`
without a receipt, and Bloom writes `unresolved.md` beside it. The notice
names the signature and tells the operator to look it up in a block explorer
or archival RPC. If it landed, the transfer is done. If it did not, it can no
longer land, and the operator stages a new transfer; the old entry stays in
`sent` as a record.

## Trigger thresholds (frozen defaults, operator-tunable)

| Trigger | Default |
|---|---|
| Blockhash-expiring margin | advise when `current_height >= lastValidBlockHeight - 32` (~half the ~150-slot recent-blockhash window) |
| Dwell | advise after 60 s unconfirmed (`stuck_after`), matching `BumpScanner`'s dwell spirit |
| Scan interval | 30 s |

## Out of scope / deferred

- Auto-approve, and restaging an entry once its owner has been asked: a new
  message needs a new signature, so it needs a new approval. The one
  automatic restage is the `confirm` of an entry that expired before any
  ceremony, described above, and it asks the owner for the replacement.
- Durable nonce accounts / offline signing (the v1 message is legacy,
  single-signer, System Program transfer).
- Estimating compute units for the transfer beyond the verifier-pinned shape.
