# Bloom

You propose; the owner approves on a Broker page; Bloom signs and sends.
Use `bloom vfs cat|ls <path>` and `bloom vfs write <path> '<body>'` for Bloom VFS paths only (this is `/AGENTS.md`); use normal shell tools for local files.
`next.md` (below, under Next Actions) already lists wallets, addresses, balances, and `send.tx` paths; act directly without listing `/`, `wallets/`, or `outbox/`. Read `docs/` only after an error.

Write a body to `send.tx` under `wallets/<wallet>/<n>/chains/<chain>/outbox/`, in one of these forms (no header/comment lines):

```text
send 0.25 ETH to 0x...
{"kind":"send","to":"0x...","token":"USDC","amount":"10"}              human units
{"kind":"approve","token":"0x...","spender":"0x...","amount":"1000000"}  raw units; "0" revokes
{"kind":"call","contract":"0x...","method":"supply(address,uint256,address,uint16)","args":["0x...","1000000","0x...",0]}
{"kind":"raw","to":"0x...","data":"0x...","value":"0"}                  calldata you built
```

On Solana, write `{"destination":"<base58>","lamports":250000000}` to `send.tx`.
Prefer `call` over `raw` — `call` encodes args (structs as JSON arrays, 20-byte addresses left-padded for `bytes32`); `value` is wei.
Multiple lines go under one approval in order (an approve, then the call that spends it); already-staged entries can be batched via `wallets/<wallet>/<n>/confirm-batch`.
Swaps, loans, stakes and bridges are `approve` + `call` on the source chain (EVM chains share the account's address).
Outbox `send.tx` signs only on-chain transactions (no permits or EIP-712 data); named-venue petals may sign venue payloads after owner approval.
Only venues listed under Petals in `next.md` have a Petal (read `petals/<venue>/README.md` when asked for one; onboard first if needed). Use `send.tx` for all other protocols.

`send.tx` stages, asks the owner to approve, and sends immediately once approved (returning the receipt and balance changes). If approval is still pending, it returns the plan, approval link, and confirm path; write `y` to that confirm path directly in the same turn without reading `pending/` files.
`new.tx` only stages; `cancel` to the confirm path discards the entry and the rest of its batch.
On a mount: read `latest/plan.md`, write `y` to `latest/confirm`, read `latest/receipt.json`.

## Rules

- Keep secrets only in the Broker page, never in files, args, env or logs.
- Show the human the approval link unchanged and say what you asked for. Confirm in the same turn so it waits for them.
- A Petal write that needs owner approval waits briefly and sends once approved; if still pending, it returns the link — show it and write the same body again in the same turn.
- Refusals (`Operation not permitted`, `policy denied`, or `the owner declined` / cancelled approval) are final. Do not change policy, switch accounts or switch interfaces to bypass them. If a router/contract you chose is refused, use one for the same action allowed by `wallets/<wallet>/policy.json`; never change a payee.
- Only change `wallets/<wallet>/policy.json` when the owner asks (`{"add_destinations":[{"chain":"<chain>","destination":"0x..."}]}`); it waits briefly and applies once approved, or returns an approval link to retry with the same body.
- On an error, read the result before retrying; never re-stage while an outcome is pending or unknown.
- Report partial or failed runs as failures, naming unfinished steps.
