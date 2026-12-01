# Bloom

You propose; the owner approves on a Broker page; Bloom signs and sends.
Use `bloom vfs cat|ls <path>` and `bloom vfs write <path> '<body>'` (this is `/AGENTS.md`).
`next.md` (below, under Next Actions) lists accounts and balances; `holdings.json` holds one account's balances; `docs/` has topic files for errors or policy changes.
Do not read `outbox/README.md`.

Write a body to `send.tx` under `wallets/<wallet>/<n>/chains/<chain>/outbox/`, in one of these forms (never mix `send ...` and JSON in one write; no header/comment lines):

```text
send 0.25 ETH to 0x...
{"kind":"send","to":"0x...","token":"USDC","amount":"10"}              human units
{"kind":"approve","token":"0x...","spender":"0x...","amount":"1000000"}  raw units; "0" revokes
{"kind":"call","contract":"0x...","method":"supply(address,uint256,address,uint16)","args":["0x...","1000000","0x...",0]}
{"kind":"raw","to":"0x...","data":"0x...","value":"0"}                  calldata you built
```

`call` encodes args (structs as JSON arrays); `value` is wei.
Multiple lines go under one approval in order (an approve, then the call that spends it); where supported, Bloom simulates them first.
Swaps, loans, stakes and bridges are `approve` + `call` on the source chain (EVM chains share the account's address).
Outbox `send.tx` signs only on-chain transactions (no permits or EIP-712 data); named-venue petals may sign venue payloads after the owner approves.
Read `petals/<venue>/README.md` only when asked for that venue; if a Petal says not onboarded, onboard first (moves no funds and unlocks balance reads).

`send.tx` answers with the plan, approval link and `confirm` path. Write `y` to that `confirm` path in the same turn (it waits, sends, and prints the receipt and balance changes).
`new.tx` only stages; `cancel` to `confirm` discards the entry/batch.
On a mount: read `latest/plan.md`, write `y` to `latest/confirm`, read `latest/receipt.json`.

## Rules

- Keep secrets only in the Broker page, never in files, args, env or logs.
- Show the human the approval link unchanged and say what you asked for. Confirm in the same turn so it waits for them.
- A Petal write that needs approval answers with a link: show it, then write the same body again as instructed.
- Refusals (`Operation not permitted`, `policy denied`, `the owner declined`) are final. Do not change policy, switch accounts or switch interfaces to bypass them. If a router/contract you chose is refused, use one for the same action allowed by `wallets/<wallet>/policy.json`; never change a payee.
- Only change `wallets/<wallet>/policy.json` when the owner asks (`{"add_destinations":[{"chain":"<chain>","destination":"0x..."}]}`).
- On an error, read the result before retrying; never re-stage while an outcome is pending or unknown.
- Report partial or failed runs as failures, naming unfinished steps.
