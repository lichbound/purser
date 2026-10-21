# Documentation reconciliation

2026-10-21. Reconciles project organization against gateway step 38 (`64416eb`)
and Bosun slice 9 including its Claude review. This is documentation work, not
gateway step 39. No authority behavior, protocol, schema or runtime code changes.

## What changed

- Added root [STATUS.md](../../STATUS.md), separating implementation/test evidence,
  independent review, hardware demonstrations and deployment knowledge. It links
  the dated reports rather than treating a source commit as a live upgrade.
- Added stable work IDs W01–W09 and integration request IDs X01–X07, with next
  owners, current disposition and evidence needed to close them. Priorities remain
  recommendations; pending design requests remain Matt's decisions.
- Indexed three already accepted clarifications as D30-C1, D28-C1 and
  D28-D30-C1 without changing their dates, substance or attribution. Updated the
  decision disposition index through D30; preserved historical decisions/backlogs.
- Shortened the root README handoff and linked both project READMEs to the shared
  register. Kept gateway step rows with their original dated counts, in numeric
  order after prototype history. Bosun's original slice-9 delivery counts remain
  dated; the review and latest common-source validation are separately linked.
- Removed stale current claims from AGENTS, SPEC and the design index: encrypted
  storage is implemented; Bosun has an implementation; the MCP client has been
  exercised with Claude Code. Distinguished earlier manual real-service evidence
  from the unperformed scheduled-service and PC/iPhone demonstrations.
- Flagged the concrete integration boundary: Bosun `service_setup` still uses
  interim operator provisioning; Purser signed-mode cutover refuses that route.
  Gateway signed-root support alone does not complete Bosun renewal/adoption.
- Updated the contributor reading path/status maintenance guidance and README
  suite commands, including Bosun's disposable-file-profile command. Testing/commit rules and security
  invariants are unchanged. Exact wire/storage contracts remain in the unchanged
  gateway/Bosun protocol documents.

## Validation

- Audited all **9 changed/added Markdown files**: **321 local links/anchors**
  resolve; tables have consistent columns, line endings are LF and `git diff
  --check` passes.
- Verified every original dated decision retains its substance/date/attribution;
  only the three clarification labels gained IDs. All gateway step-history rows
  retain their original text and counts, reordered numerically.
- Repository-required full gateway run: **964 passed in 435.85s (0:07:15)**.
- Process suite **three consecutive times**: **304 passed in 293.22s (0:04:53)**;
  **304 passed in 308.89s (0:05:08)**; **304 passed in 307.36s (0:05:07)**.
- SHA-256 fingerprints of tracked gateway/Bosun code and test sources stayed
  unchanged throughout. Released migrations, fixtures and protocol documents
  have no changes. Bosun's suite was not rerun for this documentation-only pass;
  its latest recorded result remains the 339-test run in step 38.
- No new protection or risky runtime line changed, so there are no new vulnerable
  builds or planted bugs for this documentation-only reconciliation. Prior step
  results stay historical.

Runs used `python3 -m pytest -q -rf -p no:cacheprovider` from `gateway/`, adding
`tests/process/` for each process run and separate disposable `/tmp` base
directories. The ignored audit/runner scripts, source fingerprints and logs are
under `gateway/.runtime/` (`audit_reconcile.py`, `check_reconcile.py`,
`reconcile-source-hashes.json`, `reconcile-results.json`, `reconcile-full.log`
and `reconcile-process-{1,2,3}.log`).

## Limits and next work

The register is maintained Markdown, not a generated inventory or live dashboard.
It records evidence found in the repository and Matt's stated review plan; it does
not invent review approval or infer current installed service configuration.
No live service, private credential/identity file, system setting, enrollment or
timer was inspected or changed. W01/W02 cover review/hardware checks; W03 remains
the recommended next coding slice. No new product-policy decision was made.

## Changed and added files

- `AGENTS.md`
- `README.md`
- `SPEC.md`
- `STATUS.md` (new)
- `docs/README.md`
- `docs/decisions.md`
- `gateway/README.md`
- `gateway/reports/docs-reconciliation-2026-10-21.md` (new)
- `Orchestrator/README.md`

Dated existing reports and gateway/Bosun implementation, tests, fixtures and
protocol files are unchanged. Scratch checks/logs under `gateway/.runtime/` are
not committed. User-owned `.mcp.json` and `.obsidian/workspace.json` are excluded.
