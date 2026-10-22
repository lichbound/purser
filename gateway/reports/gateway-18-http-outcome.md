# Gateway step 18 report — delivered isn't done

**2026-10-16.** The HTTP tool counted any response as `accepted`, including a 404 or a 500. That's right for accounting: the request reached the service, so its budget is spent. But [note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) warned that a caller, or Bosun, could easily read `accepted` as "the service did it".

## What changed

An HTTP response now carries **`service`**, what the service said. It's separate from the effect's `status`, which says whether the request was delivered.

| HTTP status | `service` |
|---|---|
| 2xx | `succeeded` |
| 3xx | `redirected` (never followed) |
| 4xx | `refused` |
| 5xx | `failed` |

The answer is also journaled (`http_answer`, with the HTTP status and `service`) next to the effect's outcome. So `status.get` shows both: the request was accepted, *and* the service answered 500. Reconciliation records the answer it gets the same way. The effect's own status and budget accounting are unchanged.

## Result

- **498 tests pass** on three consecutive full runs; 10 are new. The test service gained a `/status/NNN` path that answers with any status code.
- **6 planted bugs, all caught:**
  - 4xx counted as success;
  - refusals and failures merged;
  - a redirect counted as success;
  - every answer reported as success;
  - the answer not journaled;
  - a reconciled answer not journaled.

There's no vulnerable build for this step. It isn't a protection an attacker could switch off; it makes the result say what it means.

## Limits

- **`succeeded` is the service's word, at the HTTP level.** A 200 can still carry an error in its body, and an asynchronous job can be accepted now and fail later. Telling those apart needs a contract for each service, which [note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) lists as later work.
