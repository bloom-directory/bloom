# Outbox

Write one JSON body to `send.tx` to send SOL:

```json
{"destination":"<address>","lamports":10000000}
```

`solana-devnet` moves test SOL with no value: use it only when the user names
devnet. A payment goes on `solana-mainnet`. Never report a devnet transfer as a
payment.

The write asks the owner and gives their approval link. Then write `y` to
the `confirm` it names: it sends once they have approved. Writing `cancel`
there, or `y` to `pending/<id>/cancel`, discards the entry and asks Broker
to close its approval page. On a chain not named `solana` or `solana-*` a
mount or IPC refuses `pending/<id>/cancel`: write `cancel` to the `confirm`
instead. The approval page closes when the message it approves expires, after
about a minute of blocks (about 36 s on devnet), so the owner should approve
promptly; a `confirm` written after Bloom has sent
the entry, at `pending/<id>/` or `latest/`, answers with that send and sends
nothing more. So `pending/<id>` still resolves once sent: `ls pending/` says
what is still pending. If Bloom restarts while the owner is approving, write `confirm`
again. If Bloom's own send fails before the entry leaves `pending/` for a
reason that may pass, such as Broker being briefly unavailable, it tries again
while the approval lasts; a refusal that stands, such as a policy limit, stops
it. `pending/<id>/last_error.json` says which.

An entry moves to `sent/` just before its transaction is submitted.
`sent/<id>/submitted.json` means the network accepted it. If sending stopped
there, `sent/<id>/broadcast_error.json` says why and whether anything was
submitted, and a later `confirm` fails with that reason. Even unsubmitted, the
transaction is signed and can land until its blockhash expires: do not stage
it again until `receipt.json` or `unresolved.md` appears beside it.

`new.tx` takes the same body and only stages it. `latest/` is the entry
staged last, and `plan.md` in it is what will be signed. If an unsigned
entry's blockhash expires before the owner is asked, write `y` to its
`restage`, in `pending/<id>/` or, once swept, `failed/<id>/`, and confirm the
replacement `failed/<id>/restage_advice.json` names. Do not write the transfer
to `send.tx` again: the expired entry would stay restageable beside the copy.

The confirm answers with the result, `sent/<id>/receipt.json`, written at
finality (about 13 s after the transfer lands); one whose `outcome` is
`failed` landed but did not transfer, and is final. If no RPC reports the
transfer after its blockhash expires, `unresolved.md` says what to check, and
goes if an RPC reports the transfer later. `broadcast_attempted.json` and
`receipt.json` carry the signature, with an explorer link on mainnet-beta and
devnet. A refusal is in `failed/<id>/`.
`docs/examples/solana-account-aware-reads-and-transfer.md` has the details.
