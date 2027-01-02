# Confirm denied or failed

**Permission denied** on an outbox confirm: the owner must approve. Show the
human the ceremony link, then confirm again in the same turn: it waits for
their approval and sends. Repeat if it times out, until the link expires. The
link is in the error text; a mount returns only the error code, and the link
is the `ceremony_url` in the entry's `approval_challenge.json` (an EVM entry's
`plan.md` shows it too). Follow that file's `next`; for `expired`, `cancelled`
or `refused`, tell the human.

**Input/output error**: read the entry's `policy_check.json` (in
`failed/<id>/` if it moved).

- `deny` is final. If the entry is still in `pending/`, write `cancel` to its
  `confirm` file, then report the refusal.
- `warn` keeps it pending. Show the human the warning and write `confirm` to
  `confirm.override` only if they accept it.
- Otherwise read `last_error.json`. `kind: policy_approval_required` means
  the owner must first allow that Petal through the ceremony link in `error`.

Do not restage while an approval is pending, or because a pending path
disappeared: list `sent/` and `failed/` first. A Solana `restage` that
answers Input/output error is usually too soon: the entry's approval can
still send it, or its blockhash is still valid. If it is still pending, write
`restage` again after about a minute.

An entry a Petal staged is confirmed where that Petal's README says, and that
confirm never waits for approval: retry it there once the owner approves.
`Operation not permitted` on the entry's own `confirm` means either that Petal
confirms it (its `plan.md` says where) or the owner declined: tell the human; do
not retry. On a Solana entry read its `last_error.json` first:
`kind: blockhash_expired` means its blockhash expired and it can never be
sent; follow its `next`: write `y` to its `restage` and confirm the
replacement that `failed/<id>/restage_advice.json` names.
Identify an entry by its `intent.json` and `plan.md`, never by position.

When a Petal stages a canonical ERC-20 `transfer(address,uint256)` with no
native value, to a token Bloom lists, the plan names token, amount and
recipient, and the destination checked is that recipient, not the token
contract. It passes if the wallet's policy allows the recipient or the Petal
itself (`petal:<name>`). The check runs at staging: if the owner allows it
afterwards, the next stage returns the old entry and its confirm fails; stage
again after that. Such a call must be exactly 68 bytes with a zero-padded
address word, or staging refuses it.
