# Persona sessions

Institutional, Trader and Degen are onboarding preferences. A saved preference
or policy allowance does not activate signing authority. A covered confirm may
consume a live owner-approved session without a new ceremony; stage, review and
reconcile outcomes the usual way.

Trader and Degen can use owner-approved permissions for an installed package's
supported declared effects on the selected account. Bounded spending consumes
that permission's exact token allowance. Explicit zero-spend actions consume no
token allowance but require a certified operation class; all zero-spend classes
within one permission share its rate cap: 60 per hour for Trader, 300 per hour
for Degen. Institutional keeps individual approval. These permissions trust the
installed package's declared effects; they do not prove venue execution or
settlement.

Each Petal and account has an independent allowance per exact asset, counted in
raw units under per-action and rolling-window limits, without price
conversion; its reviewed routes share that allowance. Cancelling a signed order
does not refund usage. Venue limits may be lower.

Degen also supports owner-approved native-wallet ERC20 transfer sessions to any
recipient on Ethereum and Polygon, with per-action and rolling seven-day limits
on the selected tokens and on native gas. Native currency sends, arbitrary
calls and token approvals are not included.

An unspecified spend, an unsupported asset or an exceeded allowance needs
separate owner review once Bloom has ruled out an unresolved signing attempt.
Never change a profile, revoke Broker authority, reset an allowance or rotate
an operation ID to work around a denial. A consumed, expired or unavailable
grant is not authority for a replacement signature: reconcile the original
operation first, retry the same staged action after approval, and forward any
fresh ceremony to the owner.

The owner manages sessions from the CLI: `bloom wallet persona status <wallet>`
reports grants, validity and per-Petal/account usage;
`bloom wallet persona set <wallet> <preset>`, then
`bloom wallet default-policy <wallet>` and
`bloom wallet persona activate <wallet> --account <n>` change them. Rearm
unlocks an unchanged permission and keeps its usage; it adds no capacity.
`stop` disables local discovery before remote revocation.
