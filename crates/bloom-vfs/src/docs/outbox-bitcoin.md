# Outbox

Write one JSON body to `send.tx` to stage a native BTC send and ask the owner for passkey approval (or to `new.tx` to stage without requesting approval yet):

```json
{"to":"bc1q...","amount":"0.001 BTC","fee_rate":"fast"}
```

Recipients are deny-by-default; add a Bitcoin destination to wallet policy first via `{"add_destinations":[{"chain":"bitcoin","destination":"bc1q..."}]}` on `wallets/<wallet>/policy.json`.

`amount` accepts BTC (`"0.001 BTC"` or `"0.001"`), satoshis (`"100000 sats"`), or `"all"` (sweeps up to the 32 largest spendable UTXOs). `fee_rate` defaults to `"fast"` (1–2 blocks, >= 2 sat/vB) and accepts `"medium"`, `"slow"`, or an integer `sat/vB`. Unknown fields are rejected. `balance`, `balance.raw`, and `holdings.json` report spendable BTC (`spendable_sats`); read `balance.json` for confirmed, unconfirmed, and locked sats.

`latest` points to the newest entry across `pending/`, `sent/`, and `failed/`. Read `pending/<id>/plan.md` to review inputs, fee, and change. Write `y` (or `confirm`) to `pending/<id>/confirm` to wait for owner passkey approval (`approval_challenge.json`) and broadcast once approved; write `cancel` to `pending/<id>/confirm` (or run `bloom wallet cancel`) to discard and release locked UTXOs. Unapproved pending stages expire after `stage_ttl` (default 1h) and move to `failed/` (entries awaiting a live approval are kept).

Once signed and broadcast, the entry moves to `sent/<id>/`:
- `tx_hash` holds the transaction ID (written only after broadcast succeeds).
- `status.json` tracks confirmation state (10–60 min typical).
- `receipt.json` appears at 1+ confirmations.
- `unresolved.md` appears if Esplora drops the transaction (Bloom also rebroadcasts the saved signed bytes automatically on 404). Its inputs stay locked; retry with `"replaces_unresolved_id":"<id>"` to safely replace it without risking a double spend.

Trust model: UTXO discovery, broadcast, and confirmation status rely on the configured Esplora endpoint(s) (default `https://mempool.space/api`); input amounts and scripts are verified locally against `prev_tx` and bound by Broker/Signer before signing.
