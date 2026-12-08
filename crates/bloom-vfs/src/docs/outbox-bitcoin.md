# Outbox

Write one JSON body to `new.tx` to stage a native BTC send:

```json
{"to":"bc1q...","amount":"0.001 BTC","fee_rate":"fast"}
```

`amount` accepts BTC (`"0.001 BTC"` or `"0.001"`), satoshis (`"100000 sats"`), or `"all"` (sweeps up to the 32 largest spendable UTXOs). `fee_rate` defaults to `"fast"` (1–2 blocks, >= 2 sat/vB) and accepts `"medium"`, `"slow"`, or an integer `sat/vB`.

Read `pending/<id>/plan.md` to review inputs, fee, and change. Write `y` to `pending/<id>/confirm` to request owner passkey approval and broadcast; write `y` to `pending/<id>/cancel` to discard and release locked UTXOs.

Once broadcast, the entry moves to `sent/<id>/`:
- `status.json` tracks confirmation state (10–60 min typical).
- `receipt.json` appears at 1+ confirmations.
- `unresolved.md` appears if Esplora drops the transaction. Its inputs stay locked; retry with `"replaces_unresolved_id":"<id>"` to safely replace it without risking a double spend.
