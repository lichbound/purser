# Gateway step 28 report: idempotency for real APIs (D29)

**2026-10-19.** Matt chose Stripe in test mode as the expense filer's first real API (D29). Going from the lab's web service to a real one exposed two gaps, both in what Purser assumed about `Idempotency-Key`:

1. **Keys don't last forever.** Stripe may forget a key once it's 24 hours old (review 65's example). The credential's only setting was `idempotent: yes/no`, so reconciliation would resend an uncertain request with the same key at any age. After 24 hours that's a new request, and could file twice.
2. **Keys weren't unique.** The key was the bare decision ID, and decision IDs restart at `d-0001` in every new state database. Stripe keeps keys for the whole account, so a second gateway (a test run, a reset state directory) would reuse `d-0001`. Stripe would then answer with the first request's result, or an error, and do nothing.

## What changed

- **An idempotency window per credential.** `http.credential` takes `window` (positive seconds, only with `idempotent`), as does `purser-admin credential set --idempotent --window 86400`.
  - The send time is recorded with each request before handoff.
  - Reconciliation resends only while the time since that send, by the clock's larger estimate, is less than the window. Estimated time may end a permission (invariant 9); it never extends one.
  - With no recorded time, nothing is resent. Past the window, the request stays uncertain and keeps its reservation, like an origin that isn't idempotent.
- **Unique keys.** `Idempotency-Key: purser-<instance>-<decision>`. The instance is 16 random hex digits, made once per state database and kept in its `meta` table, so a gateway keeps its keys across restarts and never shares them with another.
- **Older state databases gain the new columns** (`http_credentials.idem_window`, `http_exchanges.sent_at`) when they open. Matt's running service upgrades on its next restart.
- **The expense filer's Stripe mode.** `--stripe-customer cus_...` files an invoice item to `POST /v1/invoiceitems`: form-encoded, with the customer, the amount in cents, the currency, and a description naming the receipt. It prints Stripe's ID for the item. Everything else is as before: the narrower self-derived handle, the stable operation IDs, and the approved summary mail.
- **Bosun slice 7 review fix-ups** (in `Orchestrator/`):
  - a test that a reported decision must name this exact mail;
  - `easy` reports a failed evidence lookup instead of exiting before its result line.

**Vulnerable switches:**
- `resend_after_window`: reconciliation ignores the window;
- `sequential_idempotency_keys`: the key is the bare decision ID.

## Result

- **683 tests pass** (17 new: 13 here, 1 Stripe-mode process test, and the 3 earlier tests updated). One full run (316 s), and the process tests three more times (236 each). Bosun's suite passes against it: 253, slice 7's 251 plus the 2 review tests.
- **New tests:**
  - `tests/test_idempotency_window.py` (13):
    - a resend inside the window, as a replay;
    - none at or past it;
    - none on an uncertain clock;
    - no limit without a window;
    - invalid windows refused;
    - an old database gaining the columns;
    - two new gateways never sharing a key (the lab service swallows the second request as a replay on the control);
    - a gateway keeping its keys across a restart.
  - `tests/process/test_sdk.py` gains Stripe mode: the exact form body, the content type, the gateway's credential, and a `purser-` key ending in the decision.
- **Planted bugs: 8.** Seven caught. The survivor, the window check ignoring an uncertain clock, is equivalent: D24 already refuses any resend unless the clock is certain.

## Running it against Stripe's test mode

Only Matt can do these steps: the key is his, and an agent never enters one.

1. Create a Stripe account. In test mode, copy the **test** secret key (`sk_test_...`), and create a test customer (Customers, Add customer); note its ID (`cus_...`).
2. In WSL, store the key in the service, which asks for it without echo:
   ```bash
   purser-admin credential set https://api.stripe.com --idempotent --window 86400
   ```
   Type `Bearer sk_test_...` when asked.
3. Add a receipt, issue the interim root, and invite the filer:
   ```bash
   purser-admin doc add obj-receipt receipt.txt     # e.g. "Taxi to the airport, 42.50 EUR"
   purser-admin root issue --holder matt --ops read,http,send,derive --objects obj-receipt --recipients you@example.com --endpoints "POST https://api.stripe.com/v1/invoiceitems" --expires-in 3600 --pool expenses=5
   purser-admin root invite GRANT --name filer --ops read,http,send,derive --objects obj-receipt --recipients you@example.com --endpoints "POST https://api.stripe.com/v1/invoiceitems" --expires-in 1800
   ```
4. Enroll the filer with the code and pin the invitation printed, then run it:
   ```bash
   python3 device/purser_agent.py --state filer.json enroll --gateway 127.0.0.1:8753 --code CODE --fingerprint PIN
   python3 sdk/examples/expense_filer.py --identity filer.json --run trip-1 --receipt obj-receipt --api https://api.stripe.com --stripe-customer cus_... --notify you@example.com
   ```

The summary mail's approval needs the person in the chain: until person-signed grants (phase 4), that means pairing the Mac with the service. For a first Stripe run, `--notify` can name a recipient inside the grant: the filer then mails it directly, with no approval needed.

## Limits

- **Run against Stripe's test mode (2026-10-19)**, on Matt's service with his test key, stored by him through `purser-admin`:
  - the filer created invoice item `ii_1USNuwJTvl9UA7BEINEPqiki` for his test customer (`200`, `succeeded`); Matt saw it in Stripe's dashboard;
  - it mailed the summary to his Gmail, which is inside the grant, and he received it;
  - the agent sent only `content-type`; the gateway added the credential;
  - rerunning the identical command returned the same decisions and the same item ID, with no new journal entries and the pool unchanged at 2 spent.

  A lost reply, and so a resend inside the window, didn't occur and wasn't forced.
- **The window is the operator's statement** about the origin. A wrong window, longer than the origin really keeps keys, would allow a resend that acts twice.
- **Stripe's request format is Stripe's.** The gateway still bounds only the method and path; what an allowed POST body asks for (an amount, a customer) isn't limited by the grant. Typed operations for that remain open (review 65).
