# Rehearse a Solana transfer on devnet

Devnet is the same Solana transfer path as mainnet with free SOL: the same
BIP-39 account, the same Broker approval, the same message, the same
reconciliation. Run this once before paying anyone on `solana-mainnet`, and
again after any change to the Solana path. `$BLOOM` is the mount root
(`/bloom` by default); every path below also works with `bloom vfs read` and
`bloom vfs write`.

## 1. The chain is configured and pinned

A fresh or migrated config carries `solana-devnet`, pinned to devnet's genesis
(`EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`). Broadcast is refused on an
unpinned Solana chain, so check the pin and the live view of the cluster:

```sh
cat $BLOOM/status/chains/solana-devnet/status.json
```

`broadcast.eligible: true` means every configured endpoint proved the pinned
genesis at that read. The public `api.devnet.solana.com` endpoint rate-limits;
if `errors` shows throttling, point the entry at your own devnet RPC.

## 2. Pick the account and fund it

```sh
cat $BLOOM/wallets/<wallet>/accounts.json          # the Solana child: number, fingerprint, path
cat $BLOOM/wallets/<wallet>/<n>/chains/solana-devnet/address
```

Fund that address from the devnet faucet. Bloom never airdrops.

```sh
solana airdrop 1 <address> --url devnet            # or https://faucet.solana.com
cat $BLOOM/wallets/<wallet>/<n>/chains/solana-devnet/balance
```

## 3. Allow the destination in the wallet policy

Solana destinations are allowed per **family**, not per cluster: a policy
entry uses `"chain": "solana"`, and an address allowed for this rehearsal is
allowed on mainnet too. Choose a destination you are happy to allow there, or
remove the entry afterwards.

```sh
cat $BLOOM/wallets/<wallet>/policy.json > /tmp/policy.json
# add {"chain":"solana","destination":"<destination address>"} to allowed_destinations
cp /tmp/policy.json $BLOOM/wallets/<wallet>/policy.json
cat $BLOOM/wallets/<wallet>/policy-updates/latest/approval_challenge.json   # approve on the phone
cp /tmp/policy.json $BLOOM/wallets/<wallet>/policy.json                     # commits once approved
```

A destination the policy does not allow is refused when it is staged, with
the reason, the allowed list and the policy change that fixes it; the owner's
phone is never involved. Try one unlisted address first to see it. The paying
account's own address is refused too, allowed or not: a transfer to itself
has a two-account layout the Broker's transfer verifier rejects, so pay a
second account you control, or the incinerator
(`1nc1nerator11111111111111111111111111111111`) if you only want the SOL gone.

## 4. Send once

```sh
cd $BLOOM/wallets/<wallet>/<n>/chains/solana-devnet/outbox
printf '%s' '{"destination":"<destination address>","lamports":10000000,"test_network":true}' > send.tx
cat latest/plan.md
cat latest/approval_challenge.json
```

`"test_network":true` says the body is meant for a test cluster: devnet
refuses a body without it, and `solana-mainnet` refuses one with it, so a
rehearsal body can never move real SOL.

`send.tx` stages and asks the owner in one write; the error carries the
approval link, and `approval_challenge.json` repeats it with `expiry_ms`. Give
the owner the link. **Nothing more has to be written**: Bloom polls the Broker
every half second and signs and broadcasts the moment the approval is active,
because a Solana message is valid for only about a minute of block production
and an agent's second confirm routinely lost that race.

**Devnet gives the owner about 36 s, not a minute.** A blockhash is valid for
150 blocks, and devnet produces blocks faster than mainnet (roughly 250 a
minute against mainnet's 130 to 150), so the approval page closes about 36 s
after staging, when Bloom estimates the blockhash dies. An owner who has not
approved by then finds the page closed, and the entry is swept to `failed/`
with `restage.md`. Have the phone unlocked and the owner ready before you
write `send.tx`; a rehearsal that fails this way has shown you the sweep, not
a bug. Mainnet's window is the minute the agent docs describe.

Watch it happen:

```sh
cat latest/intent.json | grep status                # pending -> sent
cat ../../../../../../status/chains/solana-devnet/status.json | head -3
ls latest/                                          # broadcast_attempted.json appears
```

The Machine log records `solana_outbox.sent_on_approval`. Writing `y` to
`latest/confirm` meanwhile is harmless: over IPC it waits for the approval and
returns when the entry is sent; on a mount it is denied until the owner
approves. The owner is never asked twice for one transfer.

## 5. Read the result

Bloom writes `receipt.json` only at **finality**, about 13 s after the
transfer lands. Its reconciler polls every 2 s and publishes the cluster's
view in the meantime, so expect `confirmation.json` within seconds and the
receipt 15 to 20 s after broadcast:

```sh
cat latest/broadcast_attempted.json                # the signature and explorer_url
cat latest/confirmation.json                       # processed / confirmed, slot
cat latest/receipt.json                            # outcome, slot, confirmation_status, explorer_url
```

Open the `explorer_url` (`https://explorer.solana.com/tx/<signature>?cluster=devnet`).
From the CLI, `bloom wallet confirm <wallet> solana-devnet <id>` reports an
already sent entry by its signature with the explorer link and waits up to
35 s for the finalized receipt; a receipt whose `outcome` is `failed` makes it
exit non-zero.

## 6. Let one expire, then restage it

Stage with `new.tx` (which does not ask the owner) and wait about two minutes
without confirming. The expiry sweep moves the entry to `failed/` with status
`expired` and writes `restage.md` beside it saying what to do; the CLI has
the same restage as a command:

```sh
printf '%s' '{"destination":"<destination address>","lamports":10000000,"test_network":true}' > new.tx
sleep 150
ls failed/
cat failed/<id>/restage.md
bloom wallet restage <wallet> solana-devnet <id> [--account <n>]
```

Then try the other order: stage, wait about 40 s until the blockhash has
expired, and write `y` to `pending/<id>/confirm`. The sweep runs once a
minute and retires an expired entry on its next pass, so if `pending/<id>/`
is already gone, the entry is in `failed/` with `restage.md`: take that path
instead, or stage again and confirm sooner. Nothing was approved or signed,
so the confirm stages the transfer again itself and answers with the replacement's approval link; `bloom wallet
confirm` prints `Restaged as <replacement>` and the replacement's approval
link.

The replacement is a fresh entry with the same account, destination and
amount and a new blockhash. It needs its own approval: confirm it as in
step 4. Approval and signature state never carry over from the expired entry.

## 7. Cancel

A pending entry that was never broadcast is discarded locally; no signature,
no ceremony. From the mount, over IPC or from the CLI:

```sh
printf 'y' > pending/<id>/cancel
: > pending/<id>/cancel                            # never cancels: an empty body is refused
bloom wallet cancel <wallet> solana-devnet <id> [--account <n>]
```

## 8. Record the timing

This rehearsal is also the measurement the approval-window decision in
bloom-directory/pm#58 lacks. For each transfer note, from the Machine log and
`approval_challenge.json`:

| field | source |
| --- | --- |
| confirm time | the `send.tx` or `confirm` write |
| ceremony expiry | `expiry_ms` in `approval_challenge.json` |
| approval active | the `solana_outbox.sent_on_approval` log line |
| broadcast and receipt | `broadcast_attempted.json`, `receipt.json` |
| landed | `receipt.json` present with `outcome: success` |

Run at least twenty with a real phone passkey, varying how quickly the owner
picks up the phone, and report the miss rate and the approval-latency
distribution on pm#58. That number decides whether a longer approval window
(durable nonces) is needed for prompt approvals or only for slow ones.

For scale, the first rehearsal of this guide (2026-12-04, devnet, one owner
on a phone passkey) made seven attempts: four were never approved inside the
40 s window, one was approved at 73 s and found the blockhash dead, one at
18 s was refused by the Broker as a self-transfer (hence the rule in step 3),
and one approved at 31 s landed. On that one Bloom signed 0.4 s after the
approval became active and broadcast 0.6 s after it; the finalized receipt
was written on the next reconciler tick, 5 s after broadcast.

## What this does not cover

Separate Broker and Signer processes behave exactly as on mainnet, but the
devnet cluster is less loaded: a transfer that lands here can still be
dropped on mainnet when the leader is congested, since Bloom attaches no
priority fee. Record the Machine, Broker and Signer commits with any
evidence you keep, as [AGENTS.md](../../AGENTS.md) asks.
