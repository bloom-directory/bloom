# Paid HTTP requests

Write the request to `requests/new`, with `max_amount_usd` as a bare number:

```text
bloom vfs write requests/new 'GET https://api.example/resource wallet=<wallet> max_amount_usd=0.05'
```

Requests under `requests/` are actions: inspect the plan, payment protocol,
maximum amount and wallet before confirming. A timeout does not prove
non-payment; read the receipt, and never restage an unresolved payment.
