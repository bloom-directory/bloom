# Outbox

Write a body to `send.tx` to stage it and ask the owner, or to `new.tx` only to
stage it, in one of these forms:

```text
send 0.25 ETH to 0x...
{"kind":"send","to":"0x...","token":"USDC","amount":"10"}              human units
{"kind":"approve","token":"0x...","spender":"0x...","amount":"1000000"}  raw units; "0" revokes
{"kind":"call","contract":"0x...","method":"supply(address,uint256,address,uint16)","args":["0x...","1000000","0x...",0]}
{"kind":"raw","to":"0x...","data":"0x...","value":"0"}                  calldata you built
```

A `send.tx` write can hold multiple bodies (one per line, no `#` comment lines) to stage and approve them together in order.

`latest/` is that entry: `latest/plan.md` is what will be signed, and `y`
written to `latest/confirm` waits for the approval, sends, and leaves
`latest/receipt.json`. Entries already staged go together by writing their
`chain:id` references, in order, to `wallets/<wallet>/<n>/confirm-batch`;
reading that file gives the link, then the hashes.
`pending/`, `sent/` and `failed/` hold every entry by id.
