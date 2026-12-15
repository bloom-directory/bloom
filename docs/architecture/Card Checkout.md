# Card Checkout

**Status:** architecture overview; implemented behind the Triad
**Audience:** Bloom engineers and reviewers

Card checkout lets an agent shop on ordinary websites and pay once the human
approves the purchase with a passkey. The agent never sees card numbers, CVCs,
the approval page, or the human's private view of the browser.

## Authority ownership

- **Machine** exposes `cards/` and `checkout/` in VFS. It forwards closed
  requests to Broker (cards) and to `bloom-checkout` (shopping), and re-parses
  every response into a closed public type before it reaches VFS.
- **`bloom-checkout`** is its own principal. It owns a Chromium over a CDP pipe,
  using Chromium's normal browser identity. With `--xvfb` on Linux the
  Chromium is headed on Checkout's own Xvfb display, because some shops refuse
  headless browsers. That display runs in a private user and mount namespace,
  so its socket never enters the host's `/tmp`. Without that namespace, and on
  macOS, Checkout runs headless, never on a host display.
  It accepts Machine requests only from the Machine UID, reads checkout facts,
  fills a released card and clicks the pay button. Its operation store is a
  private SQLite file.
- **Broker** turns a checkout intake into a card ceremony, shows the approval
  page and relays ciphertext. It never holds card plaintext.
- **Signer** stores cards encrypted, binds each approval to its facts, and
  releases a card only HPKE-encrypted to the recipient key `bloom-checkout`
  generated for that one operation.

## Card lifecycle

Adding or deleting a card is a custody ceremony (`cards/add.json`,
`cards/delete.json`). The human types card details on the Broker page; they
are encrypted to Signer. The first card also enrolls the card passkey that
every later checkout approval uses. Signer never persists a CVC.

If the card passkey is lost, existing saved cards and travelers cannot be
recovered or replaced with a new passkey. An administrator can reset them:
stop the login's Triad services and their activation sockets, then move
`cards.sqlite3` and any `cards.sqlite3-journal` out of the Signer state
directory before restarting the services. On Linux that directory is
`/var/lib/bloom/<login-uid>/signer/`; on macOS it is
`/private/var/db/bloom/<login-uid>/signer/`. This permanently discards all
saved cards and travelers. It does not remove `signer.db` or wallet keys. Add
the cards and travelers again with a new passkey. Keep the old encrypted files
only if the person may recover the old passkey; never move them while Signer
is running.

## Checkout modes

An agent writes `checkout/requests/<operation_id>/in.json`.

For saved-card checkout, select the merchant's card option before requesting
approval. Visible form errors block the request. Plain cardholder-entry hints
do not count as failed validation; the same text marked as an alert or error,
and fields marked invalid, still block it.

| Request | Mode | What the approval binds | After approval |
|---|---|---|---|
| `card_id` | Card | origin, payment-frame origins, total, currency, installments, recurring, card | Signer releases card + CVC to the recipient key; checkout rechecks the facts, fills provider fields, submits once |
| `bundle_records` + `card_id` | Bundle | origin, bundled record IDs (no logins), `max_total_minor`, `currency`, card | Signer releases bundled records and card + CVC to the recipient key for up to 15 minutes; checkout fills bundled records on `origin` and uses the kept card once without a second ceremony when the page total is in `currency`, at or below `max_total_minor`, one-time (`installments == 1`, non-recurring, no renewal price), and read without agent-quoted labels (otherwise drops the kept card on over-cap or currency mismatch and falls through to an ordinary Card ceremony) |
| no `card_id` | Site | the same facts with no payment frames | checkout rechecks the facts and clicks the merchant's pay button once; the merchant charges the method saved in the buyer's account |
| `take_over: true` | Take-over | the agent's description only | the human works in the private view and hands back; nothing is bought |

Facts come from `facts.js`: one distinguishable visible payment action and one labelled
total in a supported language and number format, or processor data for
Stripe-hosted pages. If facts are unclear, the request falls back to a manual
ceremony that releases no card, and the human finishes in the private view.
Explicit contact-only marketing signup blocks are excluded from payment
controls and recurring charge terms. An offscreen newsletter text trap is
ignored only when keyboard and assistive access are disabled and it is not
card-like; other extra fields preserve ambiguity. Native submit controls repeated
within
one form represent the same action only when their labels, destinations,
methods, name/value payloads and inline handlers agree. Distinct payment
actions remain ambiguous. Repeated Stripe prices must all agree with the
processor-bound amount and currency.
An unpriced "Total amount"/"Gesamtsumme" heading before its subtotal breakdown
supplies no charge. A priced total (including "Zu zahlender Betrag") is still
required; conflicting priced totals stay manual.
For bare-dollar totals, the explicit "Prices quoted in USD incl. taxes and
fees" format supplies the currency. Conflicting declarations stay manual;
they do not fall back to the page language.
Amounts use ISO 4217 minor units. Checkout conversion and Broker's approval
display use those exponents, not the browser's currency display precision:
for example, HUF28,826.50 is 2882650 minor units even when CLDR normally
displays forints without fractions.
The agent may quote the page's own label for the total (`total_label`) and
for the order button (`pay_label`), in any language. Checkout adds the total
label to the labels it knows, and uses the button label only when it
recognises no payment button. Checkout still reads the amount from the page
and requires one matching button; the recheck after approval uses the same
labels. This trusts the agent to quote the right label: an agent that quotes
the subtotal's label makes the approval show the subtotal. The approval page
lists both quoted labels first. Currency signs come from the browser's
currency data. A sign that several currencies share (`¥`, `kr`, `$`) needs
the page's declared currency or the region of its language.
A card is filled only into reviewed provider field origins, provider page
origins, or merchant card origins (`PROVIDER_FIELD_ORIGINS`,
`PROVIDER_PAGE_ORIGINS`, and `MERCHANT_CARD_ORIGINS`). Other pages go to the
private view.
Every frame between the page and a card frame must be the page's own or a
reviewed provider's; another site's frame around a provider's card frame
sends the payment to the private view (`receiving_origin_unreviewed`).

The approval page can also show entered fields and a screenshot of the order.
Checkout omits both after saved traveler data is used, because the approval
link is available to the agent. These aids are not bound to the approval.

## Saved details and logins

Saved records (a person's details, or a login for one origin) are released
in one of three ways. The approval page states which.

| Released as | Fields | After the fill |
|---|---|---|
| Visible (`agent_visible`) | name, contact, birth date, address, document metadata (`document_kind`, `document_country`, `document_expiry`); `document_number` is typed and replaced with `[hidden]` in snapshots and previews | The page is kept. Machine continues on it and can read the non-hidden values. |
| Hidden, submitted | login | Checkout types both fields and submits, then closes every page and keeps the cookies. Machine never sees the password and reopens the shop signed in. |
| Hidden, private view | any person field, documents included | Person-started in the private view; the page is discarded on handback. |

Visible fills exist because a shipping address changes the total, so it must
be on the page before the payment approval, and no filter can hide a value
once a page holds it. The agent names the element for each field from its
snapshot; Checkout checks structure only (a text box or list, not a password
or card field, each element once) and fills with the private fill's code. The
fields sit in the top document, or in one frame that a reviewed payment
provider hosts; every frame around that frame must be the page's own or such
a provider's. A document number or an item is typed and then replaced with
`[hidden]` in everything the agent reads, including the order fields of a
later payment approval; that approval carries no page picture. This holds for
text only, for the value as typed (a page that rewrites it, such as
percent-encoding in a link, can still show it), and until Checkout restarts.
Because the `[hidden]` filter runs on every page the agent browses, a hostile
agent that controls a public page could probe a short numeric value (such as an
8-digit national ID) by loading pages of candidate numbers and watching where
`[hidden]` appears; long or mixed values are not practical to guess this way. A
field that keeps part of the value is emptied; a value under 6 letters or digits
is not typed. Signer refuses the other document fields for a visible fill,
and releases a login only to the origin it was saved for. A password goes only
into a visible `input[type=password]` in the top document of that origin.
No raw saved values are accepted from Machine. In the private view, duplicate
passenger forms are not filled by guessing DOM order: discovery refuses them
and the person types privately.

A one-passkey Checkout Bundle (`bundle_records`, `max_total_minor`, `currency`)
releases a single-use card alongside non-login saved records for one origin for
15 minutes (`bundle_ready`, recorded with kind `bundle`). The kept card is used
only when the payment page has one-time terms (`!recurring`, no renewal price,
`installments == 1`), no agent-quoted `total_label` or `pay_label`, and a total
matching `currency` at or below `max_total_minor`; otherwise Checkout drops the
kept card (when over cap or in another currency) and falls through to the
ordinary approval ceremony. Take-overs start with "Keep me signed in" unticked
and always close their pages on hand-back; cookies stay only when the person
explicitly ticks the box.

Phone fill derives a country and calling code from the approved international
number. Area/local derivation accepts the library's hyphenated groups as well
as spaces; it refuses a number without both parts. A neighboring country
selector is changed before entering national
digits; the selector alone never counts as a filled phone. An ambiguous or
unchanged conflicting code leaves the number for private input. No additional
saved traveler fields are required.

Public control projection removes styled layout containers with an ancestor
walk, keeping large catalogs from triggering repeated scans of every control.
Browser protocol replies remain bounded at 8 MiB. An oversized frame is drained
and pending calls fail without replay, leaving later commands usable. When a
page already exceeds the 30,000-character public text budget, skip generating
its accessibility outline. If an outline still exceeds the reply bound,
public text reuses the existing
bounded control labels and context.
Labels operating hidden native inputs retain their place alongside native
controls, so result cards cannot crowd out the search filters.
Public label activation also checks an associated submit/button control's
payment labels before dispatching activation events. Image submit controls
and their labels use the image's alternative text for the same payment guard.
Typing uses the snapshot's live private-input classifier, including accessible
and slotted labels and captions beside numeric placeholders. It rechecks after
focus and selection before inserting text, so changing a field into a card or
password input cannot redirect a public write. Approved private card filling
uses its separate post-approval path.

## Booking sites that reject Bloom's browser

When an airline rejects Bloom's browser, the agent tries an agency selling
the selected itinerary on Google's booking page. It reports the agency's
price and booking terms before approval. If no listed seller works, it may
search a known agency's normal website for the same flights, verifying actual
airports, local dates/times, cabin and party before passenger details are filled. If
no matching offer works, it gives the person the booking link. No fingerprint spoofing, automated CAPTCHA
solving or cookie import is used.

Seller observations are dated evidence of a particular step and itinerary.
A homepage loading does not prove checkout support; payment review does not
prove a charge or ticket issuance. Earlier purchases do not verify a changed
service combination. Current operator guidance lives in `docs/pay-with-a-saved-card.md`
inside the VFS.

## Private view

The private view is an HTTP page on `127.0.0.1` served by `bloom-checkout`,
opened from the approval page with a one-use capability, exchanged for a
separate random session secret kept in the human browser's origin-scoped
localStorage. Requests send that key explicitly in an Authorization header.
Cookies cannot isolate localhost ports, so private access never uses them.
The used URL capability cannot authenticate a session or claim another one.
The authenticated browser can revisit the original link or `/view` after
closing a tab. It streams
screenshots and forwards clicks and keys to the held tab and its popups (bank
challenges). While it is open, Machine's browse requests are refused. The
capability, session secret and screenshots never appear in VFS. Approved
active status includes a public `view_url` pointing to `/view`; it grants no
access without that browser's existing origin-scoped session key. It is not reachable from another device.

Takeover is for an unsaved login, verification, private travel-document entry or an
unsupported field. Takeover buys nothing and releases no card; saved-card and site
payment need their separate approval for the exact merchant/total, except when an
approved single-use `checkout_bundle` already authorized that card on the same shop
origin up to `max_total_minor` in `currency`.

## Agent browsing and sign-ins

Machine may `click`, `type` and `select` on merchant pages, so the agent
fills signup forms, chooses plans and options and builds the basket itself.
Every session refuses three things: a control with payment wording, a card
field and a password field. The person handles those in a take-over, an
approved payment, or an approved saved login.

A take-over that sees password or one-time-code fields done closes by itself,
unless the person already used a saved traveler or card there. It keeps the
browsing context (cookies, storage and the signed-in page) only if the person
ticked "Keep me signed in"; the box starts unticked. Machine then reads and
acts on signed-in pages, which show the person's name, addresses and orders; the
private view says so before the person chooses. A payment cancelled before
approval also keeps the sign-in. Every other handback, and every handback
after saved traveler values were filled, discards the context and resumes in
a blank tab, as card and site-payment completion do.

This accepts a known risk. Page text cannot tell a harmless "Continue" from a
control that charges a shop-saved payment method, so the payment-wording guard
is a heuristic, not an authorization boundary. In a signed-in session a
mislabelled control could place an order with the shop's own saved method,
without Bloom's approval. The trade was made because refusing every agent
interaction left the person doing every click. Bloom's saved cards stay
behind approval in every case. A take-over's own uncertain outcome does not
block later payments at the shop; an uncertain card or site payment still
does.

Checkout's Chromium reaches the network only through an in-process proxy
that resolves each host itself and connects to the checked address. Every
navigation, redirect, popup, subresource and WebSocket therefore passes the
same rule: loopback, private, link-local, carrier-grade NAT, multicast and
other special-use addresses are refused, and a name with any refused address
is refused whole, so DNS rebinding cannot pick one. Only test and
`triad-dev-harness` builds also allow loopback, for fixture merchants.

Global IPv6 is not used, because a network's own NAT64 prefix looks like any
global address and can reach private or metadata IPv4. The proxy skips those
addresses and connects to a dual-stack name over IPv4. Addresses in the
well-known NAT64 prefix `64:ff9b::/96` and local-use `64:ff9b:1::/96` are
judged by the IPv4 address they embed.

## Durable states and recovery

The operation store is written before every irreversible step:

- `release_started` is committed before card plaintext exists; `submitted`
  before the site-mode click. A lost response never causes a second fill or
  click.
- On restart, interrupted disclosure becomes `disclosure_unknown`; submission
  and form-error states become `uncertain`, as do interrupted manual payment
  and human-control views: the person may have paid privately. Earlier `not_submitted` records
  also become `uncertain`, since older code inferred them from form errors.
  Operations still awaiting release become `failed_before_release`. None is
  retried automatically.
- A browser exit or failed private-browser cleanup terminates checkout with
  failure so its service manager can restart it. New handoffs and shopping
  actions are refused while that restart is pending. A fresh process clears
  stale browser-pause flags without erasing
  uncertain outcomes.
- Form errors, timeout and closing the private view do not establish that no
  charge occurred. The UI asks the person to check the merchant and bank before
  another attempt; it never promises that nothing was charged.
- A reservation reference alone is not a successful purchase. `booked` needs
  the reference plus a merchant-reported purchase/payment confirmation or
  issued-ticket evidence. This remains page-derived evidence, not independent
  bank settlement. An unresolved card or site payment blocks another payment at
  the same shop (host ignoring leading `www.`, payment-link path for
  `buy.stripe.com`, or provider origin for session-path providers such as
  `checkout.stripe.com`, PayPal, and Mercado Pago), including a new operation
  ID. A take-over
  request naming the earlier operation in `resolves` gets its own passkey
  approval so the person can inspect the shop or bank. Its Done closes the
  view; it never clears the earlier result or permits another payment. This
  is a shop-wide safeguard, not independent settlement or reconciliation of
  individual bookings.
- The status field `shop_text` gives the agent, who reads any language, the
  shop's page after Bloom's own pay click. It is set only for a card or site
  payment, when Bloom (not the person) pressed pay, no private traveler data
  was used, the top document's origin is the recorded shop origin, and the text
  is new since the text recorded before the click (nothing is set when that
  record is missing or unreadable). Whitespace runs collapse to one space, runs
  of 9 or more digits (single spaces or hyphens allowed between them) become
  `[hidden]`, values hidden from the agent are replaced, and the text is cut to
  1,000 characters. It never changes `state`, `reason` or `outcome`.

`checkout/history.json` lists the 50 latest requests with mode, shop origin,
the approved total and the current status, so an agent can avoid buying twice.

## Sealed Approval relationship

Card checkout is a custody ceremony, not a signing approval. Each ordinary card
ceremony consumes one passkey approval for one exact payment; a `checkout_bundle`
ceremony consumes one passkey approval to release bundled records and a single-use
capped card + CVC held in memory (zeroized on use, expiry, cap fallback, or restart)
for up to 15 minutes for that shop origin. Every release is bound to its operation
ID and recipient key, and Signer permits one release per operation ID. Checkout
generates a fresh recipient key for each ceremony and discards it after one use;
Signer does not prevent recipient-key reuse across different operation IDs. Nothing
persists a PRF output, CVC, or reusable grant.

## Limits

- Card ceremonies share Broker's anonymous quota of four per five minutes.
- The private view is local; phone take-over needs a remote surface.
- Direct airline booking depends on the site's browser acceptance. Agency
  fallback depends on a listed seller offering the selected itinerary; it
  does not guarantee coverage for every airline or fare.
