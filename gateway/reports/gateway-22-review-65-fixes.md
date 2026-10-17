# Gateway step 22 report: review 65's five findings

**2026-10-17.** Codex's [review 65](../../docs/reviews/65-purser-bosun-deep-review-2026-10-17.md) reproduced five bugs in the HTTP tool, mail delivery, and reconciliation. Claude confirmed each in the code, and this step fixes all five. Matt decided the rule for the first one: **D24**, a resend needs live authority.

## What changed

| # | Finding | Fix | Vulnerable switch |
|---|---|---|---|
| 1 | Reconciliation resent an uncertain HTTP request without checking authority. If the original never arrived, the "recovery" was the first request, after revocation | **D24:** a resend needs every grant the original needed (for an approved request, the requester's too) to be live now, on a certain clock. Otherwise nothing is resent; the request stays uncertain and keeps its reservation | `reconcile_unauthorized` |
| 2 | The final check came before connecting. Authority could end during connect and TLS, and the request still went out. Connecting also held the broker's lock | A handoff can have a **connect phase** (`_Staged` in the broker; SMTP's `stage_mail`). It runs without the lock, then the final check, then transmission under the lock. A failed connection is `failed`. A denial after connecting closes the connection. New pause point: `send.connected`. Mail now gets the sender and recipients accepted during setup, and starts `DATA` only after the final check | `check_before_connect` |
| 3 | Responses were redacted with the origin's credential *now*, so replacing it while a reply was awaited exposed the old one | Redact with the credential the exchange carried | `redact_current_credential` |
| 4 | The body was cut at 64,000 bytes before redaction, so a credential across the limit kept its first part | Redact, then cut. The client already reads 4,096 bytes past the limit, so a credential that starts before it is there whole | `truncate_then_redact` |
| 5 | Two concurrent reconcilers could both settle one uncertain request: `reserved=-1`, `spent=2` | Two guards. The HTTP branch rechecks the status after its unlocked resend, and settling now checks the expected state in the same transaction as the pool update (`_resolve_send(expect=...)`) | `settle_twice` |

## Result

- **Tests:** `tests/test_review65_fixes.py` turns each probe into an attack, run on the real build and its switch. A process test pauses a real HTTP send at `send.connected`, revokes, and resumes; the test web service's own log shows nothing arrived. 21 tests are new.
  - **Also covered:** an expired grant as well as a revoked one; an approved request whose requester was revoked; a resend that still works while authority is live; a slow connection that doesn't delay a revocation; mail whose authority lapses during login.
- **Planted bugs: 12, all caught.** The first sweep caught 8, and each of the 4 survivors got a test:
  - the resend ignoring the requester's grant (no test had an approved request go uncertain);
  - each double-settlement guard on its own (they covered for each other);
  - a connection left open after a final-check denial.
- **The probe script** (`docs/reviews/65-purser-review-probes.py`) now reports no leak at the boundary and none on rotation. The expiry-during-connect probe stops with `Denied: expired`, which is the fix; the script doesn't expect an exception.
- **557 tests pass** on three consecutive full runs; 21 are new.

## Limits

- **Connect has a per-operation timeout, not an overall deadline.** HTTP uses the gateway's `--http-timeout` for each socket operation, and mail its 30 s. A server trickling bytes could stretch setup. Setup holds no lock and the final check follows it, so that costs time, not authority.
- **Transmission still happens under the lock**, as before: writing the request or the message. Only setup moved out.
- **A resend after a restart** uses the origin's current credential, and redacts with that same one. The original exchange's credential isn't stored, and isn't needed, since the resend carries only the current one.
- **D24 can leave an effect uncertain indefinitely** if its authority ended. That is deliberate: only a status lookup or the operator settles it. A provider-specific status query (review 65's "provider contracts") would settle more of them.
