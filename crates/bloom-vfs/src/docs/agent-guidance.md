# Bloom

Bloom holds this machine's wallets. You propose; the owner approves each
action on a Broker browser page; Bloom signs and sends. Reach paths with
`bloom vfs cat|ls <path>` and `bloom vfs write <path> '<body>'` (this file is
`/AGENTS.md`). Balances are in `wallets/<wallet>/<n>/holdings.json` and below,
under Next Actions; `docs/` has one short file per refused or failed write.

To send, approve or call a contract, use the account's outbox,
`wallets/<wallet>/<n>/chains/<chain>/outbox/`. Write a body to `send.tx`, in
one of these forms (do not mix `send ...` and JSON send in one write; no header or comment lines):

```text
send 0.25 ETH to 0x...
{"kind":"send","to":"0x...","token":"USDC","amount":"10"}              human units
{"kind":"approve","token":"0x...","spender":"0x...","amount":"1000000"}  raw units; "0" revokes
{"kind":"call","contract":"0x...","method":"supply(address,uint256,address,uint16)","args":["0x...","1000000","0x...",0]}
{"kind":"raw","to":"0x...","data":"0x...","value":"0"}                  calldata you built
```

`call` encodes the arguments (a struct is a JSON array); `value` is in wei.
Multiple transactions on separate lines go under one approval, in order (an
approve, then the call that spends it); where the node can, Bloom simulates
them first and names the entry that would revert. A swap, loan, stake or bridge
is an approve and a `call` to the protocol's contract on the source chain (EVM
chains share the account's address). `petals/` holds venue packages; read one's `README.md`
only when the request names its venue. Outbox `send.tx` signs only on-chain
transactions (no permits or EIP-712 data); named-venue petals may sign venue
payloads after the owner approves.

The write answers with what will be signed, the owner's approval link and the
confirm path. Write `y` there: it waits for the approval, sends, and answers
with each receipt and the balance changes. `new.tx` only stages; `cancel` to the
confirm path discards the entry and the rest of its batch. On a mount a write is
refused: read `latest/plan.md`, write `y` to `latest/confirm`, then read
`latest/receipt.json`.

## Rules

- Secrets (mnemonics, recovery secrets, passkeys) go only in the Broker page,
  never in a write, shell argument, environment variable or log.
- Give the human the approval link unchanged and say what you asked for. Then
  confirm in the same turn: the confirm waits for them.
- A Petal write that needs the owner's approval answers at once with their
  link: give it to them, then write the same body again as the answer says.
- A refusal (`Operation not permitted`, `policy denied`, or `the owner declined`)
  is final. Do not
  change policy, switch accounts or try another interface to get around it.
  If it refused a contract you chose, such as a router, use one for the same
  action that `wallets/<wallet>/policy.json` allows; never change a payee.
  Propose a policy change only when the owner asks; to add a payee, write
  `{"add_destinations":[{"chain":"<chain>","destination":"0x..."}]}` to
  `wallets/<wallet>/policy.json`.
- An error does not show whether the operation happened. Read the result
  before retrying, and never stage a payment again while one is pending or
  its outcome is unknown.
- Report a failed or partly completed request as a failure, naming the steps
  that did not complete.
