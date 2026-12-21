# Card Checkout

**Status:** architecture overview; implemented behind the Triad
**Audience:** Bloom engineers and reviewers

Card checkout lets an agent shop on ordinary websites and pay once the human
approves the purchase with a passkey. The agent never sees card numbers, CVCs,
the approval page, or the human's private view of the browser.

## Authority ownership

- **Machine** exposes `cards/`, `saved/`, and `checkout/` in VFS. It forwards
  closed requests to Broker (cards/records) and to `bloom-checkout` (shopping),
  and re-parses every response into a closed public type before it reaches VFS.
- **`bloom-checkout`** is its own principal. It owns a Chromium over a CDP pipe,
  using Chromium's normal browser identity. With `--xvfb` on Linux the
  Chromium is headed on Checkout's own Xvfb display, because some shops refuse
  headless browsers. That display runs in a private user and mount namespace,
  so its socket never enters the host's `/tmp`. Without that namespace, and on
  macOS, Checkout runs headless, never on a host display.
  It accepts Machine requests only from the Machine UID, fills a released card,
  and clicks the pay button. Its operation store is a private SQLite file.
- **Broker** turns a checkout intake into a card ceremony, shows the approval
  page (URL + screenshot), and relays ciphertext. It never holds card plaintext.
- **Signer** stores cards and saved contact records encrypted at rest, binds
  each approval to its origin, and releases secrets only HPKE-encrypted to the
  ephemeral recipient key `bloom-checkout` generated for that operation.

## Card lifecycle

Adding or deleting a card is a custody ceremony (`cards/add.json`,
`cards/delete.json`). The human types card details (including CVC) on the
Broker page; they are encrypted to Signer under the passkey-wrapped container
key. The first card also enrolls the card passkey that every later checkout
approval uses. Because CVC is stored encrypted in Signer, the human does not
retype it at checkout.

If the card passkey is lost, existing saved cards and records cannot be
recovered or replaced with a new passkey. Stop the login's Triad services and
run `bloom-signer reset-cards --state-dir <dir> --yes` (`/var/lib/bloom/<login-uid>/signer/`
on Linux, `/private/var/db/bloom/<login-uid>/signer/` on macOS) to delete only
`cards.sqlite3*` without touching `signer.db` (wallet keys), then restart.

## Checkout modes

An agent writes `checkout/requests/<operation_id>/in.json`.

For saved-card checkout, select the merchant's card option before requesting
approval. Visible form errors block the request.

| Request | Mode | What the approval binds | After approval |
|---|---|---|---|
| `card_id` | Card | HTTPS origin, card | Signer releases card + stored CVC to the ephemeral recipient key; checkout verifies origin unchanged, fills visible card fields over HTTPS, submits once |
| no `card_id` | Site | HTTPS origin | checkout verifies origin unchanged and clicks the merchant's pay button once; the merchant charges the method saved in the buyer's account |
| `take_over: true` | Take-over | no passkey ceremony | opens the local browser view immediately for logins, 2FA, CAPTCHAs, or private entry; keeps cookies by default |

Checkout captures a screenshot of the merchant's page (`order_preview`) and
shows it alongside the website URL on the Broker approval page. There is no
DOM total/currency regex scraping and no hardcoded payment-provider allowlist:
any HTTPS frame on the approved page may receive card fields. Flexible card
field matching requires a single card number input and accepts optional CVC,
name, or expiry fields.

## Saved contact details

Saved person records stay encrypted at rest in Signer. On first use in a
shopping session, the human taps their passkey once to unlock the record;
`bloom-checkout` strips `document_number`, keeps the unlocked non-document
fields in RAM for 8 hours (never persisted to SQLite, cleared on restart or
revision change), and returns them directly in `status.values` so the agent
fills any form with normal `type` and `select` actions.

Logins and strictly private secrets (passwords, 2FA codes, passport/ID numbers)
are handled in a take-over so 2FA steps and cookies stay intact.

## Private view

The private view is an HTTP page on `127.0.0.1` served by `bloom-checkout`,
opened with a one-use capability exchanged for a random session secret in
origin-scoped `localStorage` (sent in an `Authorization` header, never cookies).
It streams screenshots and forwards clicks and keys to the held tab and its
popups (such as 3DS bank challenges). While open, Machine's browse requests are
refused.

Take-over opens the private view directly with no passkey ceremony and keeps
cookies by default when the person clicks Done (unless they untick "Keep me
signed in" or fill private traveler data inside the view). Take-over buys
nothing and releases no card.

## Agent browsing and egress

Machine may `click`, `type`, and `select` on merchant pages to search, choose
options, and build the basket. Actions return the updated snapshot directly.
Every session refuses typing into card and password fields; payment-button
wording is guarded only on signed-in sessions (where the merchant may have a
saved payment method on file).

Checkout's Chromium reaches the network only through an in-process proxy that
resolves each host itself and refuses loopback, private, link-local, CGNAT,
multicast, and metadata addresses (test builds allow loopback for fixtures).
Global IPv6 is skipped so NAT64 prefixes cannot reach private IPv4 addresses.

## Durable states and recovery

The operation store is written before every irreversible step (`release_started`
before card plaintext exists; `submitted` before the site-mode click). A lost
response never causes a second fill or click.

An unconfirmed prior payment at the same shop shows a warning banner on the
next approval page instead of permanently locking the shop. `checkout/history.json`
lists the 50 latest requests so an agent can avoid buying twice.

## Limits

- Card ceremonies share Broker's anonymous quota of four per five minutes.
- The private view is local (`127.0.0.1`).
