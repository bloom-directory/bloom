# Outbox

Write one JSON body to `send.tx` (or `new.tx`) to stage a native BTC send:

```json
{"to":"bc1q...","amount":"0.001 BTC","fee_rate":"fast"}
```

`amount` accepts BTC (`"0.001 BTC"` or `"0.001"`), satoshis (`"100000 sats"`), or `"all"` (sweeps up to the 32 largest spendable UTXOs). `fee_rate` defaults to `"fast"` (1–2 blocks, >= 2 sat/vB) and accepts `"medium"`, `"slow"`, or an integer `sat/vB`. Unknown fields are rejected.

`latest` points to the newest `pending/<id>`. Read `pending/<id>/plan.md` to review inputs, fee, and change. Write `y` (or `confirm`) to `pending/<id>/confirm` to request owner passkey approval (`approval_challenge.json`) and broadcast; write `y` to `pending/<id>/cancel` to discard and release locked UTXOs. Unapproved pending stages expire after 30 minutes.

Once signed and broadcast, the entry moves to `sent/<id>/`:
- `tx_hash` holds the transaction ID.
- `status.json` tracks confirmation state (10–60 min typical).
- `receipt.json` appears at 1+ confirmations.
- `unresolved.md` appears if Esplora drops the transaction (Bloom also rebroadcasts the saved signed bytes automatically on 404). Its inputs stay locked; retry with `"replaces_unresolved_id":"<id>"` to safely replace it without risking a double spend.
