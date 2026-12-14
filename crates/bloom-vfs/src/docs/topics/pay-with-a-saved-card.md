# Checkout

When `cards/` and `checkout/` are present, shop in Bloom's browser through
`checkout/browse`. Do not use another browser tool or the desktop for this.
Never ask for card numbers, expiry, cardholder name, CVC, legal names, birth
dates, documents or contact details in chat, shell or VFS. The person enters
them only on Bloom's private ceremony page. Every operation, request and slot
ID you create below is a new 64-character lowercase hex string. A `card_id`
or `record_id` you create is a short name that starts with a letter (`home`).

## Saved cards, details and logins

- `cards/index.json` lists card IDs, labels, brands and last four digits. If
  it is empty, ask the person to add a card first: approvals use the passkey
  set up with the first card.
- Add: write `cards/add.json` with `operation_id`, `card_id` and `label`.
  Delete: write `cards/delete.json` with `operation_id` and `card_id`.
- `saved/index.json` lists saved details (`kind` `person`: name, contact,
  address, travel fields) and logins (`kind` `login`, with its `origin`):
  IDs, labels and field names only. Save or replace: `saved/save.json` with
  `operation_id`, `record_id`, `kind`, a public `label`, and for a login the
  page's `origin`. Delete: `saved/delete.json`.
- For each of these, read `<cards|saved>/operations/<operation_id>/ceremony.json`
  and send the person its URL.

Every ceremony link expires after 15 minutes. Bloom opens each link in the
person's browser when their computer has a desktop; send the link as well.
Do not ask the person to reply when done: read a request's `status.json`
again. That read waits up to 25 s for the person and answers when the state
changes; repeat it while the state is `awaiting_approval`. Request a link
only while the person is present.

If the card passkey is lost, existing saved cards and details cannot be
recovered or replaced with a new passkey. An administrator can reset them:
stop the login's Triad services and their activation sockets, then move
`cards.sqlite3` and any `cards.sqlite3-journal` out of the Signer state
directory before restarting the services. On Linux that directory is
`/var/lib/bloom/<login-uid>/signer/`; on macOS it is
`/private/var/db/bloom/<login-uid>/signer/`. This permanently discards all
saved cards and details. It does not remove `signer.db` or wallet keys. Add
them again with a new passkey. Keep the old encrypted files
only if the person may recover the old passkey; never move them while Signer
is running.

## Browse

Write `checkout/browse/<slot>/in.json`, then read `out.json` (kept five
minutes). Reuse the slot. Actions: `open` + `url`, `snapshot`, `back`,
`click` + `element_ref`, `type` + `element_ref` + `text`, `select` +
`element_ref` + `value`. Do the browsing, signup forms and configuration
yourself. Card and password fields and recognised Pay or order buttons are
refused; the person handles those in a take-over or a payment. Bloom blocks
only labels it recognises. After the person signs in, keep going in their
account; never press a control that places an order or charges, whatever its
label.

- Take a fresh snapshot after every action; refs expire. Pages load in
  stages: if a control is missing or the page changed, snapshot again before
  calling it unavailable. When `truncated` is `true`, the snapshot hit its
  element cap and omitted later controls on the page.
- `context` is the text around an element. Use it to tell apart identical
  buttons, such as fares on different flight cards or the same day in two
  months. Radio buttons and labels report `checked`.
- Links carry `href` (no query or fragment): read a document link instead of
  clicking it. If a popup closes or downloads a file, shopping continues on the
  remaining page; take a new snapshot.
- `blocked_reason`, when present on a snapshot (for example
  `cloudflare_challenge` or `waf_blocked`), indicates the page is showing a bot
  or WAF block; use a take-over so the person can pass it. `checkout_platform`,
  when present, names a detected storefront platform such as `shopify`.

## Saved details and logins

At an address, contact or passenger form, write a request with `record_id`
and `fields`: each field name from the record (`postal_code`, or a part:
`born_on.day`, `phone.area`) with the `element_ref` it belongs in. If shipping
and billing forms both show, choose "same as delivery" first. The person
approves with a fingerprint; Bloom fills the page and you continue on it and
can read the values. `unfilled_fields` lists what the page did not take:
complete those yourself.
One approval covers the shop visit: for 30 minutes, a later request for the
same record on the same site fills at once (`details_filled`, no link).
Request each form as usual. Fields inside a payment provider's frame work
too, one request for each frame; its first use asks the person again.
An item (`kind` `item`) is one named value the person saved, such as a tax
ID: map its only field, `value`, to the `element_ref`. A person's
`document_number` (passport or ID number) maps the same way. Bloom replaces
their text with `[hidden]` in snapshots and approval previews; this is a text
filter for the value as typed, not isolation from a hostile agent, so use a
take-over when a value must stay strictly private. A field that alters the
value ends in `unfilled_fields`, empty; use a take-over for it. Never ask the person to
tell you such a value. If the form needs one that is not saved, write
`saved/save.json` with `kind` `item`, a short `record_id` and a clear
`label`; the person types only that value.

At a login page whose origin is listed, write a request with `record_id` and,
if the page shows one, `username_ref`. Bloom types the password itself and
you never see it. Afterwards shopping restarts on a blank page, signed in:
reopen the shop. `needs_input` here means the site wanted more, such as a
code: the sign-in page is closed, so do the whole sign-in in a take-over.
If the shop is not listed, ask the person once whether to
save it (`saved/save.json` with the page's origin); otherwise use a take-over.

Use a take-over for passport fields, codes and unlisted logins.

## Pay

1. Finish everything first: contact, delivery and billing (choose "same as
   delivery" when it matches), a named shipping rate, and the site's
   credit/debit card option so its card fields show. Fix any form errors the
   snapshot marks. A total beside "Enter shipping address" is not final.
2. Tell the person the shop, total and anything that changes the price. For a
   subscription, say what it costs after any trial and how often.
3. Write `checkout/requests/<id>/in.json` with `card_id` and
   `agent_description`, read `status.json`, send the ceremony URL and wait.
   On a page that is not in English, add `total_label` and `pay_label`:
   the page's own words before the final total and on the button that
   places the order, copied exactly.
   The person sees the shop, total, currency, installments, renewal terms and
   card read from the page, approves with their passkey and enters the CVC.
   Bloom fills and submits once. Shopping is paused meanwhile.
4. To pay with the shop's own saved payment method, omit `card_id`. When
   Bloom can read the total and one pay button, it clicks it once after
   approval; otherwise the person logs in and pays in the private view.
5. **One-passkey Checkout Bundle**: when a shop needs both saved details and a
   card payment, you can request a single approval before filling forms by
   writing `checkout/requests/<id>/in.json` with `card_id`, `bundle_records`
   (list of saved `record_id`s, up to 8; no logins), `max_total_minor`,
   `currency`, and `agent_description`. Once approved (`state` becomes
   `bundle_ready`), those records fill without another prompt on the same
   origin, and the subsequent card payment request uses the kept card without a
   second passkey for up to 15 minutes when the page total is in `currency`, at
   or below `max_total_minor`, one-time (not a subscription or installments),
   and read without agent-quoted `total_label` or `pay_label`. Otherwise Bloom
   drops the kept card (if over cap or wrong currency) and falls through to the
   ordinary payment approval ceremony.

Bloom fills cards only into known payment providers (Stripe, Shopify, Adyen,
Braintree, Yuno and others) or a listed merchant's own page. Anything else,
a bank challenge or an unclear total goes to the person's private view; no
card is released to a manual fallback. `agent_description` is shown as your
words, not as verified facts.

An early Buy button before passenger details is still a payment button. Use a
take-over for that step; never bypass the guard.

## Blocks: take-over

For a code, captcha, bot check or unsaved login, write a request with
`"take_over": true` and an `agent_description` telling the person what to do.
Send the ceremony URL. They work in Bloom's browser and click Done.
Any interaction may charge a shop-saved method, so the result remains
`uncertain` unless merchant evidence establishes an outcome; that does not
block later payments at the shop. An untouched
view can return as `returned`. Shopping restarts on a blank page, without the
page they left. A sign-in closes the view by itself once its password and
code fields are done. It stays signed in only if the person ticks "Keep me
signed in"; you then see signed-in pages. Ask for the whole signup or login
in one take-over.
If a shop needs a login to browse, say so in `agent_description`. Reopen the
shop and recheck the basket.
The first cardless take-over enrolls a passkey without requiring a saved card
or details. Complete merchant interactions in that approved private session.

## Results and recovery

`status.json` `state` reports what the merchant showed; Bloom has not seen the
bank charge.

| State | Meaning and next step |
| --- | --- |
| `details_filled` | Saved details are on the page. Continue there. |
| `bundle_ready` | One-passkey bundle approved. Fill the bundled saved details and request the card payment within 15 minutes; the bundle row becomes `resolved` on use or `expired` on timeout, restart, or cap fallback. |
| `signed_in` | The saved login worked. Reopen the shop. |
| `booked`, `paid` | Merchant reported success. `outcome.order_id` is the code shown; for flights it is not proof of a ticket. |
| `requested`, `preparing`, `awaiting_approval`, `release_started` | The request is in progress. Read status; do not submit another payment. |
| `restart_cancelling` | Checkout restarted and is reconciling the old approval with Broker. Wait for a definite result; do not request another payment. Checkout remains unavailable while Broker cannot confirm the outcome. |
| `filled`, `submitted` | Payment details were filled or a submission was attempted; neither proves payment. Bloom refuses another checkout at that shop. |
| `needs_input` | For a payment, the page wants more input and payment may already be submitted; the person finishes in the private view (including completing or declining any optional wallet signup). For a saved login, the sign-in page is already closed; redo the login in a take-over. |
| `partially_filled`, `disclosure_unknown`, `uncertain` | Unknown whether money moved; a decline shown by the merchant also ends here. Bloom refuses another checkout at that shop. A take-over with `"resolves": "<id>"` lets the person inspect it and lift the block by choosing "Confirmed / Paid" or "Failed / No charge"; clicking "Done (unsure)" keeps the block. |
| `manual_required`, `human_control` | The person must continue in the private view. |
| `failed_before_release`, `cancelled`, `expired`, `resolved` | The request has ended. Check its history before deciding what to do next. |

`shop_text`, when present, is the shop's page after Bloom pressed pay, as
text. Tell the person what it says. It is not proof: follow `state`.

`paused` is a separate status field: Checkout could not hand the browser back.
Checkout then restarts itself. Read status once it answers again. The restart
clears `paused`, not an uncertain result.

Never buy again after a timeout, form error or closed view. Read
`checkout/history.json` (latest 50 requests, with shop, total and status)
before any repeat purchase at a shop. A failed request can show a total
without any payment.

When preparation falls back to the person, `reason` says why:

- `facts_unreadable`: total, currency or payment step incomplete. Let the
  page finish loading on the real payment step and request once more,
  with `total_label` and `pay_label`.
- `fields_unsupported`: card fields in an unexpected shape. Same as above.
- `payment_action_ambiguous`: several payment buttons. The person chooses
  privately; never click Subscribe or Buy to test which one charges.
- `charge_terms_unreadable`: unclear installments, or a subscription whose
  later price, period or (when nothing is due today) start date the page does
  not state once. The person reviews privately.
- `receiving_origin_unreviewed`: the card would go to an unreviewed host.
  The person pays privately, or choose another seller.
- `shop_refused` (state `uncertain`): after the pay click the shop's page
  said it refused the payment. Tell the person so, and that the shop may
  need another payment method. The page text does not prove that nothing was charged; resolve it
  like any `uncertain` payment before paying again.
- `login_fields_unsupported`: no single password box (or username box) on
  the main page. Use a take-over.
- `login_origin_mismatch`: the login was saved for another site. Open its
  saved origin, or use a take-over.

If the same reason repeats on an unchanged page, use a take-over.
`failed_before_release` without `reason` means no approval was prepared, for
example for an unknown card or while another approval is open. Fix or cancel
that, then retry once.

- Cancel before release by writing the request's `cancel` file.
- A lost private tab: read `status.json` and send `view_url`. It reopens only
  in the browser that claimed the view. Never request another payment for it.
- After a restart, interrupted private views become `uncertain`: the person
  may have paid.

## Subscriptions

`history.json` entries carry the stated `renewal_minor`, `renewal_period`
and `renewal_starts_on`; use them to say what the person still pays and
when. Bloom pays a subscription only when the page states one later price
and period (and the start date of a free trial); otherwise the person
completes it privately. Bloom cannot cap later charges. To cancel, do it on
the shop's site: the person does it in a take-over; it is never a payment
request.

Amounts ending in `_minor` use ISO 4217 minor units: JPY uses 1 per yen,
USD uses 100 per dollar, and KWD and IQD use 1,000 per unit.

## Flights

Search and seller choice are in `/petals/flights/README.md`. Agencies can add
fees, handle changes and refunds themselves, and may email the e-ticket after
the order. Tell the person which agency is selling the flight; checkout
history records the page origin. Do not call an order number a paid ticket.
