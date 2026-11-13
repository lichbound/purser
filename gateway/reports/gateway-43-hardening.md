# Gateway step 43: journal time, admission limits and read budgets

2026-11-13. Second step of [D32](../../docs/decisions.md#d32), with Matt's choices in
[D32-C1](../../docs/decisions.md#d32-c1). It answers review 67's journal-growth,
admission-limit and read-budget gaps, and Bosun's request X06 for journal time.
No live service, private file, credential or setting was touched. Bosun is unchanged.

## What changed

**The journal** ([protocol](../protocol.md#admission-limits-read-budgets-and-journal-time-d32-c1-step-43)):

- **Not held in memory.** A bound journal reads from SQLite: `find`, `outcome`,
  effect listings and crash recovery use indexes from migration **9**, which
  copies each existing entry's kind and references into indexed columns. Before
  this step every entry was loaded at start and lookups scanned the whole list.
- **Size and numbering** come from `MAX(seq)`. No entry is ever deleted, and a
  rolled-back insert frees its sequence number, so a failed transaction can no
  longer leave a cached count out of step with the table.
- **Time.** Each new entry records `at`: the gateway's elapsed-time reading with
  its certainty (the time authority uses), and the host's wall-clock UTC,
  labelled as such. Older entries have none, and none is invented.
- Finding this exposed a latent trap: `Journal` now has a length, so an empty one
  was falsy and `journal or Journal()` silently replaced the caller's. It now
  always tests true.

**Admission limits** (D32-C1(3)), configurable as `limits` in `service.json`:

- delegation depth (8 grants in a chain), checked on derive, invite and enrollment;
- open approval requests per root lineage (10);
- undecided root requests per client (5);
- authenticated connections per remote peer (16), refused on their first signed
  request and journaled;
- remote connections in total (256), closed before any TLS handshake.

Unauthenticated refusals are counted in `status` rather than journaled, so a
caller with no identity can't grow the journal. Replays of an earlier request
are answered before any limit applies.

**Read budgets** (D32-C1(2)). An optional `max_reads` on `issue_root`, `derive`,
`invite` and signed root requests creates a read pool, migration **10**. A grant
reads within every pool above it, so a delegate's larger number adds nothing.
Each read spends one from each pool before the bytes are returned. With no
`max_reads` nothing changes, which keeps existing grants and Bosun as they were.
`describe` and `tree` report `reads_left`. A signed root's display mentions the
budget only when one is set, so earlier displays and fingerprints are unchanged.

**Clients.** `hello` advertises `read_budgets` and `journal_time`.

## Result

- Full gateway suite: **1129 passed** in 520.05 s (1,105 before, plus 20 in `test_hardening.py`
  and 4 in `tests/process/test_admission_limits.py`).
- Process suite, **three consecutive times**: **319 passed** (334.16 s, 336.05 s, 331.42 s).
- Bosun against this gateway, disposable file profile: **339 passed** (567.46 s).
- **19 of 19 planted bugs caught** after clean baselines (86 in-process tests across the
  hardening, recovery, lineage, migration, status and HTTP-outcome files; 4 process tests), each
  restored byte for byte. The first round had two survivors, which led to two tests:
  - `outcome` returning the first outcome rather than the latest: equivalent in today's code,
    where only writes call it and a write has one outcome. A direct test now pins the contract.
  - migration 9 not copying existing entries into the indexed columns: no test opened earlier
    state and looked entries up by decision. One now does, on the saved step-40 database.
  A third planted bug, a failed TLS handshake not freeing its slot in the total, led the
  process test to check that the total recovers after abandoned handshakes time out.

The five limits and both read-budget rules each have their own broken build in
`VULNERABILITIES`. Connection limits are observed from outside the service: whether a socket
closes before any handshake, the agent's own refusal, `status`, and the journal in the
state database.

## Limits

- `utc` is the host's clock, unchecked. It is for people reading the record; no
  authority depends on it (D7, D11).
- Journal entries are still never deleted, so the table grows without bound. It no
  longer slows lookups or uses memory, but disk use and retention remain open
  (note 26; deleting audit records outside retention is owner-only, D4).
- Read budgets count reads, not bytes or distinct documents, and don't cover mail
  attachments, which are governed by send budgets and exact approval.
- Connection limits apply to remote connections. Local control-channel peers in
  a lab, and the owner-only operator socket, are not counted.
- The limits bound what one client can cause. They are not rate limits: a client
  within its allowances can still make requests as fast as the gateway answers.
- Not run on the live service.
