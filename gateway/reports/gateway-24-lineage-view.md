# Gateway step 24 report: the lineage view (D25)

**2026-10-17.** Bosun's slice 4 inspector could describe only its own handles. It couldn't see the current limits of worker-bound grants or list effects it hadn't assigned IDs for. Matt decided **D25**: a holder may see its own lineage, read-only.

## What changed

Two read-only operations, through any handle the caller holds, including a revoked or expired one (an audit after stopping still works). `hello` lists them as the feature `lineage_view`.

- **`handle.tree`** returns the caller's grant and every grant derived below it, parents first. Each entry gives:
  - the holder, operations, objects, write scope, pins, recipients, and endpoints;
  - the recipient cap, sends left, lifetime left, and status.

  Above the caller, only the holder names (`chain`), which its decisions already carry. No handle appears.
- **`effects.list`** returns every effect decision made by a grant in the caller's subtree, and every approved effect that a grant in the subtree requested. Each entry gives:
  - the operation, acting grant, holder, requester, operation ID, and target;
  - the status: `in_flight`, `uncertain`, `accepted`, `failed`, `cancelled`, `published`, or `not_published`;
  - the reservation: `held`, `spent`, or `released`.

  Pages go up to 200 entries. Paging from a decision outside the lineage is `unknown_decision`, the same answer as for an ID that doesn't exist.

**Vulnerable switch:** `lineage_wide` shows the whole tree from the root.

## Result

- **587 tests pass.** One full run, plus the process tests twice more, under the new policy.
- **New tests cover:**
  - a client seeing its workers' grants and limits;
  - a worker seeing nothing of its sibling;
  - an approved effect listed under its requester;
  - uncertain and in-flight sends holding their reservation;
  - the view after revocation;
  - only the holder asking;
  - no handle in any output;
  - paging, including from a sibling's decision.

  A process test checks the listed decision against the receiver's own log.
- **Planted bugs: 8, all caught**, after one survivor (an internal `intent` status leaking) got an in-flight test.

## Limits

- **Effects are what the gateway decided**, not what a provider did beyond its answer. An uncertain effect is listed as uncertain.
- **The journal is scanned in full** for each page. That's fine at prototype sizes; an index by grant would be needed at scale.
