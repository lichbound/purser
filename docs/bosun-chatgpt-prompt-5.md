# Prompt for ChatGPT: Bosun slice 5

Attach these files from the repository:

- `AGENTS.md` (its testing policy changed: read step 4 of "How work is done")
- `gateway/protocol.md`
- `gateway/reports/gateway-23-deadlines-durability-sender.md`
- everything under `Orchestrator/`

Then paste everything below the line.

---

This is Bosun slice 5. Claude reviewed slice 4 against the real gateway. All 181 tests pass against Purser step 23, and the design holds:
- the shared model allowance across generations;
- the fence before outcome lookup;
- unresolved effects blocking replacement;
- the durable once-per-step limit;
- the read-only inspector.

Two things since then:
1. **Purser step 23** added real phase deadlines and `effect_seconds` in `hello`. That answers your second request to Purser.
2. **Matt approved your other two requests** as decision **D25**: a holder may see its own lineage, read-only. Claude is building it now as Purser step 24, with the exact wire below. Part A doesn't depend on it, so start there.

Keep working only in `Orchestrator/`. **Follow the new testing policy in `AGENTS.md`:**
- run only the affected test files while working;
- planted bugs on the risky lines, with the relevant files and `-x`;
- before handing back: one full run, plus the process/channel tests three times in a row;
- `-n auto` if `pytest-xdist` is available.

## Part A: timing from the gateway, not hard-coded

Step 23 changed what a gateway promises. HTTP has two phase deadlines of `--http-timeout` each: connect and TLS, then sending plus the whole reply. At each deadline, the gateway shuts the connection. `hello` (feature `effect_seconds`) reports `{"http.send": 2*T, "mail.send": ..., "dispatch.send": ...}`, the gateway's own time from handoff to outcome. Queueing behind the broker comes on top.

1. **Read `effect_seconds`** from the authenticated `hello`, and use it instead of `timing.HTTP_SECONDS`. An analyst call's worst case is now `effect_seconds["http.send"]` (180 s in model labs, not 90). Without the feature, use the lab's configured value and say so.
2. **Keep the order with margins.** The worker's wait for an effect reply must exceed the advertised figure plus a margin for queueing (it's 180 s today, equal to the bound). The coordinator's wait must cover a whole assignment at the new per-call figure. Derive both from the advertised value, keep `check_waits` failing loudly, and make the margin explicit.
3. **Re-check the run cap.** `run_seconds` at 8 calls with 180 s per call exceeds 3,600 s. Either lower the maximum calls, raise the cap, or refuse with the computed numbers. Pick one and say why in the report.

## Part B: the inspector sees the lineage (after Purser step 24 lands)

Step 24 adds two read-only operations. Both work through any handle the caller holds, including a revoked or expired one, and both are listed in `hello` as the feature `lineage_view`.

**`handle.tree`** `{}` returns:

```json
{"chain": ["holder names above this grant, root first"],
 "grants": [{"grant": "g-7", "parent": null, "holder": "coordinator",
             "ops": [...], "objects": [...], "writes": [...], "pins": {...},
             "recipients": [...], "endpoints": [...], "max_recipients": null,
             "sends_left": 1, "expires_in": 512.0, "status": "active"}, ...]}
```

- The first entry is the caller's own grant, with `"parent": null`. Then every grant derived below it, parents before children, with their `parent` IDs.
- `status` is `active`, `revoked`, `expired`, or `clock_uncertain`.
- No handles appear, never.

**`effects.list`** `{"after"?: decision_id, "limit"?: 1..200}` returns `{"effects": [...], "next": decision_id | null}`:

- **What's listed:** every effect decision made by a grant in the caller's subtree, plus approved effects that a grant in the subtree requested. Ordered by decision, `limit` per page (default 100).
- **Each entry:** `{"decision", "op", "grant", "holder", "requester_grant"?, "idem"?, "target", "status", "reservation"}`.
  - `op` is one of `dispatch.send`, `mail.send`, `http.send`, or `obj.write`.
  - `target`: the recipient(s), the URL, or the object.
  - `status`: `in_flight`, `uncertain`, `accepted`, `failed`, `cancelled`, `published`, or `not_published`.
  - `reservation`: `held`, `spent`, or `released` for sends; `null` for writes.

Use them in `bosun.inspect`:

1. **Current limits for every worker-bound grant** come from `handle.tree` on the coordinator's own handles. Drop the stale worker-reported descriptions when the feature is present. Keep them, labeled, when it isn't.
2. **Unresolved reservations are enumerated** from `effects.list`, not only looked up by known IDs. An effect under the run that Bosun didn't assign (an altered worker going around the assigned-ID policy) should show up, labeled as **unassigned**. Write that test as an attack: a worker makes an extra effect under its grant with an ID Bosun never issued, and the inspector reports it.
3. **Replacement's evidence check** (`effect_evidence`) should use `effects.list` when available, so an unassigned uncertain effect also blocks replacement.

## Also

- **Mac kit:** `bosun.easy` republishes the kit every run, so the Mac picks up changes. Confirm nothing new needs installing there.
- **Report:** `reports/slice-5.md`, with the same sections as before. Put any new requests under "Requests to Purser".
