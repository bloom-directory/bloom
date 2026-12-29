# Bloom virtual filesystem

Route reference. Rules are in the mount's `AGENTS.md`; procedures are in
`docs/examples/` and `docs/wallets/` (one file per topic).

## Top-level routes

| Path | Purpose |
|---|---|
| `AGENTS.md`, `CLAUDE.md` | Identical operator instructions |
| `next.md` | Pending outbox entries, approvals, policy updates and stale projections |
| `chains/` | Configured EVM chain reads |
| `wallets/` | Public wallet/account projections, policy, transaction outboxes |
| `petals/` | Installed packages and their instructions |
| `requests/` | Planned, authority-gated paid HTTP requests |
| `outbox/` | Central action projections and correlation records |
| `simulate/` | EVM dry-run sessions; never broadcasts |
| `status/` | Daemon, chain, backend, and update status |
| `watch/` | Registered read watches and history |
| `ens/`, `prices/` | ENS resolution and price-provider reads |
| `addressbook/` | Named public addresses |
| `tools/` | Pure encoding, hashing, address, ABI, and unit helpers |
| `views/` | Read-only HTML pages for a person to open in a browser; read `views/AGENTS.md` before pointing someone at one |
| `docs/` | Route reference, examples, installed-Petal index |
| `petal-key-requests/`, `petal-signing-requests/` | Broker-backed Petal request projections |

`chains/` is EVM-only. Solana status lives under
`status/chains/<solana-chain>/`; account reads live under
`wallets/<wallet>/<n>/chains/<solana-chain>/`. Discover installed applications
under `petals/`.

## Reads

Representative paths, relative to the mount:

| Data | Path |
|---|---|
| EVM chain identity/head | `chains/<chain>/chain_id`, `chains/<chain>/head/number` |
| EVM block/receipt | `chains/<chain>/blocks/<number>/full.json`, `chains/<chain>/tx/<hash>/receipt.json` |
| EVM address balance | `chains/<chain>/addresses/<address>/balance.json` |
| Token grammar and holdings | `chains/<chain>/addresses/<address>/tokens/{README.md,known.json}` |
| Token balance | `chains/<chain>/addresses/<address>/tokens/<contract>/balance.json` |
| NFT kind/owner | `chains/<chain>/contracts/<contract>/nft/{kind,owner_of/<token-id>}` |
| ENS / price | `ens/<name>/address`, `prices/spot/eth.usd` |
| Wallet identity | `wallets/<wallet>/{kind,projection.json,accounts.json}` |
| Account keys | `wallets/<wallet>/<n>/{account.json,address.evm,address.sol,address.btc,public_key}` |
| Account funds on every chain | `wallets/<wallet>/<n>/holdings.json` |
| Account funds on one chain | `wallets/<wallet>/<n>/chains/<chain>/holdings.json` |
| Solana account | `wallets/<wallet>/<n>/chains/<solana-chain>/{address,balance,balance.raw,balance.json}` |
| Bitcoin account | `wallets/<wallet>/<n>/chains/bitcoin/{address,balance,balance.raw,balance.json}` |
| Solana status | `status/chains/<chain>/{status.json,slot,block_height}` |
| Bitcoin status | `status/chains/bitcoin/{status.json,connected,tip_height}` |

Braces abbreviate separate leaves. Delegated sessions are under
`wallets/<wallet>/<n>/sessions/`; Petal routes name the wallet and account,
for example `petals/enso/intents/<wallet>/<n>/new`.

## Writes

| Operation | Route / procedure |
|---|---|
| Register wallet | `wallets/new`; [wallet creation](./examples/creating-a-wallet.md), `wallets/` |
| Recover wallet | `wallets/recover`; [recovery](./examples/recovering-a-wallet.md) |
| EVM transaction | `wallets/<wallet>/0/chains/<chain>/outbox/`; its `README.md` |
| Solana transaction | Its own JSON body, written to `new.tx`; [Solana workflow](./examples/solana-account-aware-reads-and-transfer.md) |
| Bitcoin transaction | `wallets/<wallet>/0/chains/bitcoin/outbox/`; its `README.md` |
| Update policy | `wallets/<wallet>/policy.json`; [policy workflow](./examples/updating-wallet-policy.md) |
| Reusable authority | `wallets/<wallet>/sealed-approvals/` |
| Petal operation | Package-defined `<wallet>/<index>` routes; [installed package workflow](./examples/installed-petal-workflow.md) |
| Paid HTTP | `requests/`; inspect plan, wallet, payment protocol, cap, approval, and receipt |
