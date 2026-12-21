# Checkout

When `cards/` and `checkout/` are present, shop in Bloom's browser through
`checkout/browse`. Do not use another browser tool or the desktop for this.
Never ask for card numbers, expiry, cardholder name, CVC, legal names, birth
dates, documents, or passwords in chat, shell, or VFS. The person enters them
only on Bloom's private ceremony page or in a take-over. Every operation and
slot ID is a new 64-character lowercase hex string. A `card_id` or `record_id`
is a short name that starts with a lowercase letter (`home`).

## Saved cards and contact details

- `cards/index.json` lists card IDs, labels, brands, and last four digits. If
  it is empty, ask the person to add a card first: approvals use the passkey
  set up with the first card.
- Add: write `cards/add.json` with `operation_id`, `card_id`, and `label`.
  Delete: write `cards/delete.json` with `operation_id` and `card_id`.
- `saved/index.json` lists saved contact records (`kind` `person`: name,
  contact, address, travel fields). Save or replace: `saved/save.json` with
  `operation_id`, `record_id`, `kind`, and a public `label`. Delete:
  `saved/delete.json`.
- For each of these, read `<cards|saved>/operations/<operation_id>/ceremony.json`
  and send the person its URL.

Every ceremony link expires after 15 minutes. Bloom opens each link in the
person's browser when their computer has a desktop; send the link as well.
Do not ask the person to reply when done: read a request's `status.json`
again. That read waits up to 25 s for the person and answers when the state
changes; repeat it while the state is `awaiting_approval`.

## Browse

Write `checkout/browse/<slot>/in.json`, then read `out.json` (kept five
minutes). Reuse the slot. Actions: `open` + `url`, `snapshot`, `back`,
`click` + `element_ref`, `type` + `element_ref` + `text`, `select` +
`element_ref` + `value`. Do the browsing, signup forms, and configuration
yourself. Card fields, password fields, and recognized pay buttons are refused;
the person handles those in a take-over or a payment.

- Take a fresh snapshot after every action; refs expire. Pages load in stages:
  if a control is missing or the page changed, snapshot again before calling it
  unavailable.
- `context` is the text around an element. Use it to tell apart identical
  buttons. Radio buttons and labels report `checked`.
- `blocked_reason` (such as `cloudflare_challenge` or `waf_blocked`) means the
  page shows a bot or WAF block; use a take-over so the person can pass it.

## Saved contact details

At an address, contact, or passenger form, write a request with `record_id`
and `fields`: map each field name from the record (`postal_code`, or a part:
`born_on.day`, `phone.area`) to its `element_ref`. If shipping and billing
forms both show, choose "same as delivery" first.

Contact records stay encrypted at rest in Signer. The first use in a session
asks for one passkey tap; after that, Bloom keeps the unlocked record in memory
for 8 hours across sites so later forms fill immediately (`details_filled`, no
link). `unfilled_fields` lists what the page did not take: complete those
yourself. For logins, 2FA codes, or strictly private IDs, use a take-over.

## Pay

1. Finish everything first: contact, delivery, billing, shipping rate, and the
   site's credit/debit card option so its card fields show. Fix any form errors
   the snapshot marks.
2. Tell the person the shop, total, and anything that changes the price (such
   as recurring charges).
3. Write `checkout/requests/<id>/in.json` with `card_id`, `agent_description`,
   and optional `pay_label` (the exact text of the pay button if it uses
   unusual wording). Read `status.json`, send the ceremony URL, and wait.
   The person sees the shop URL, a screenshot of the checkout page, and any
   entered fields, then approves with one passkey tap (no CVC re-entry). Bloom
   fills the card over HTTPS and submits once.
4. To pay with the shop's own saved payment method, omit `card_id`. Bloom
   clicks the pay button once after approval.

Bloom fills cards into card fields on any HTTPS checkout page the person
approves. Bank challenges (3DS) or unrecognized pay buttons let the person
finish in the private view. `agent_description` is shown as your words, not
verified facts.

## Blocks: take-over

For a login, 2FA code, CAPTCHA, or bot check, write a request with
`"take_over": true` and an `agent_description` telling the person what to do.
Take-overs need no passkey: Bloom opens the browser view directly
(`state: human_control`, `view_url` / `ceremony_url`) and keeps cookies by
default when the person clicks Done.

## Results and recovery

`status.json` `state` reports what the merchant showed or what the person
confirmed; Bloom has not seen the bank charge.

| State | Meaning and next step |
| --- | --- |
| `details_filled` | Saved details are on the page. Continue there. |
| `booked`, `paid` | Merchant reported success, or the person confirmed in the private view. |
| `requested`, `preparing`, `awaiting_approval`, `release_started` | In progress. Read status; do not submit another payment. |
| `filled`, `submitted`, `needs_input`, `uncertain`, `manual_required`, `human_control` | Payment may be in progress or need human completion in the private view. Check `checkout/history.json` before retrying. |
| `failed_before_release`, `cancelled`, `expired`, `returned` | The request ended without submitting a payment. |

- Cancel before release by writing the request's `cancel` file.
- A lost private tab: read `status.json` and send `view_url`.
- Always check `checkout/history.json` (latest 50 requests) before any repeat
  purchase at a shop.

## Flights

Search and seller choice are in `/petals/flights/README.md`. Tell the person
which agency is selling the flight; checkout history records the page origin.
Do not call an order number a paid ticket.
