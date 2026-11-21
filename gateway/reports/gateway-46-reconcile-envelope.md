# Gateway step 46: the envelope is rechecked before a reconciliation resend

2026-11-20. Fixes R1 from the [self-review of steps 40–45](review-40-45-claude-2026-11-20.md).
No schema, wire or SDK change. No live service, private file, credential or setting was
touched. Bosun is unchanged.

## The bug

D31-C1 says a person's envelope is rechecked at every use. Reconciling an uncertain HTTP
request through an idempotent account resends it, and if the original never arrived, the
resend is what creates the effect. `_http_reconcile` checked the decision's grants (D24),
the account scope, the credential version and the idempotency window (D29), but not the
envelope. The review's probe showed it:

1. A signed root's call to `POST /v1/expenses` was lost before arriving: `uncertain`, and
   the service saw nothing.
2. The person's envelope was tightened to `/v2/`, and a new call was `out_of_scope`.
3. `reconcile` resent the original anyway; it was `accepted` and the service had the effect.

## What changed

- `_http_reconcile.permitted()` now calls `root_requests.lost(grant, request=req)` for the
  grant the effect was dispatched under (the approver's for an approved request, as at
  dispatch). It runs before connecting and again after, just before anything is sent. If
  the endpoint is outside the envelope, nothing is contacted or sent and the request stays
  uncertain with its reservation; it can resend later if the envelope is widened again.
- A new broken build, `envelope_reconcile_unchecked`, turns off exactly this check.
- Roots without an envelope binding (interim operator issuance, or signed before step 42)
  keep their earlier rules, as at every other use.

## Result

- Three tests in `tests/test_envelopes.py`, two run on the real build and the broken build:
  - **Tightened before reconciling:** nothing is contacted, the service sees no effect,
    and the request stays uncertain. On the broken build it is resent and accepted.
  - **Tightened while the resend connects:** the check after connecting stops it.
  - **Envelope unchanged:** the resend still settles `accepted`.
- Full gateway suite: **1174 passed** in 664.79 s (1,169 before, plus 5).
- Process suite, **three consecutive times**: **323 passed** (450.13 s, 446.97 s, 419.00 s).
- Bosun against this gateway, disposable file profile: **339 passed** (618.88 s).
- **4 of 5 planted bugs caught** after a clean baseline, each restored byte for byte:
  - dropping the check, checking only before connecting, checking only after connecting,
    and checking without the request are all caught;
  - "only after connecting" first survived: the resend was still stopped before it was
    sent, but a connection had opened to an endpoint the envelope excludes. The first
    test now asserts that nothing is contacted;
  - "a missing grant permits" survives, and is equivalent: the grant is missing only when
    the decision has no journal entry, and `_authority_lost` already refuses that as
    `unknown_decision` before the envelope check runs.

## Limits

- R2–R9 from the review are unchanged and low severity; they are scheduled with W06.
- This fix and the review it answers come from the same model as steps 40–45. W01 still
  needs an independent review.
