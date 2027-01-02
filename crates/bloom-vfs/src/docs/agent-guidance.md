# Bloom

You propose; the owner approves on a Broker page; Bloom signs and sends.
Use `bloom vfs cat|ls <path>` and `bloom vfs write <path> '<body>'` for Bloom VFS paths only (this is `/AGENTS.md`); use normal shell tools for local files.
`next.md` (below, under Next Actions) lists wallets, balances, and outbox paths; act directly without listing `/`, `wallets/`, or `outbox/` unless `next.md` tells you to. Read `docs/` only after an error or when noted below.

Write a body to `send.tx` under `wallets/<wallet>/<n>/chains/<chain>/outbox/` (EVM forms below, no header/comment lines; Solana takes `{"destination":"<address>","lamports":10000000}`):

```text
send 0.25 ETH to 0x...
send 100 USDC to 0x...
{"kind":"approve","token":"0x...","spender":"0x...","amount":"1000000"}  raw units; "0" revokes
{"kind":"call","contract":"0x...","method":"supply(address,uint256)","args":["0x...","1"],"value":"0"}
{"kind":"raw","to":"0x...","data":"0x...","value":"0"}                  calldata you built
```

Prefer `call` over `raw` — `call` encodes args (structs as JSON arrays); `value` is wei.
Multiple lines go under one approval in order (an approve, then the call that spends it); where the node can, Bloom simulates them first and names the entry that would revert.
Swaps, loans, stakes and bridges are `approve` + `call` on the source chain.
Outbox `send.tx` signs only on-chain transactions (no permits or EIP-712 data); named-venue petals may sign venue payloads after owner approval.
When the request names an installed venue, read its README (`petals/<venue>/README.md`) first; for paid HTTP (x402/MPP), read `docs/paid-http-requests.md` and use `requests/`; use `send.tx` for all other protocols.

`send.tx` stages and asks the owner to approve, returning the plan, approval link, and confirm path; write `y` to that confirm path in the same turn without reading `pending/` files.
`new.tx` only stages; `cancel` to the confirm path discards the entry and the rest of its batch.
On a mount a write is refused: read `latest/plan.md`, write `y` to `latest/confirm`, then read `latest/receipt.json`.

## Rules

- Keep secrets (mnemonics, recovery secrets, passkeys) only in the Broker page, never in a write, file, args, env or logs.
- Show the human the approval link unchanged and say in a sentence what you asked for, how many approvals the operation will take (from the plan), and its deadline when it has one; repeat a Petal or `policy.json` write if the reply asks.
- Infer wallet, chain, and network from state: use the only wallet or account, the only chain holding the asset, a Petal's documented default chain, and mainnet unless testnet is named; ask one question naming the choices only when still ambiguous.
- Refusals (`Operation not permitted`, `policy denied`, or `the owner declined` / cancelled approval) are final unless the owner asks to retry. Do not change policy, switch accounts or switch interfaces to bypass them. If a router/contract you chose is refused, use one for the same action allowed by `wallets/<wallet>/policy.json`; never change a payee.
- Only change `wallets/<wallet>/policy.json` when the owner asks (`{"add_destinations":[{"chain":"<chain>","destination":"0x..."}]}`).
- On an error, read the result before retrying; never re-stage while an outcome is pending or unknown.
- Report failed or partial actions as failures, naming unfinished steps.
