# Bosun slice 7 validation

**2026-10-19.** Mail evidence and run metrics. All changes stay under `Orchestrator/`; Bosun keeps its own client, as requested by D27. Purser runs as a subprocess. Bosun imports none of its implementation or harness. No physical Mac or live-provider run was attempted, and no real mail/model credential file was read or printed.

## Delivered

- Mail receipts in the inspector and stop summary, taken from `mail_answer` through the coordinator's own `status.get`.
- A separate label for acceptance settled by the provider's copy (`evidence: "mailbox_copy"`), without inventing an SMTP receipt.
- Held-mail explanations in run summaries, pauses and inspection: waiting for the provider's copy, or no lookup available when explicitly configured as operator metadata. Reservation and operation ID remain unchanged.
- Operator-only evidence lookup in `DemoLab.reconcile_mail`, used once at the end of `easy`, followed by a fresh inspection. `Workflow.reconcile` remains a read-only status corroboration; the coordinator never receives a control socket. Purser's operator operation scans uncertain effects globally within the lab, rather than providing a mail-only wire operation.
- `python3 -m bosun.metrics --ledger ... --config ... [--run RUN]`, plus callable functions, reporting completion, wall/step observations, interventions, approvals, effect statuses and held intervals, scope comparisons and stop behavior.
- Durable additive event history: run/step/outbox changes recorded atomically, replacement/recovery facts, pre-assignment grant samples, and the first stop snapshot. Read-only tools do not write or backfill history.
- Independent Bosun-owned SMTP/IMAP stand-ins with submission and search logs, using synthetic certificates and credentials.

## Validation

- Full suite on the final source: **251 passed in 406.61 s** (231 before, plus 20).
- Subprocess-heavy subset (13 files, including model/CLI, confinement, real gateway, channel/reconnect and slices 2/4/5/7): **172 passed three consecutive times**, in **368.86, 423.76 and 344.88 s**.
- Runs are serial because `pytest-xdist` is not installed. The validation script hashes Bosun's package, tests and slice-7 tools plus Purser's package before and after each run. Logs and the result/hash manifest are in `.runtime/validation-slice-7/`.

Concurrent service work added `gateway/purser/admin.py` and `service.py` during the second repeat. No recorded file changed, but the conservative file-set audit stopped before starting the third run. The last repeat therefore ran in an isolated temporary copy of the recorded source set, excluding those unrelated additions. Every recorded hash matched both the workspace and isolated copy before and after that pass. The manifest records the copy location and concurrent additions; the tested gateway/broker code stayed unchanged throughout. No security check was disabled and no other session's files were altered.

### The attacks, observed from outside

The real gateway receives a full four-worker report through Bosun's normal confined launcher. Normal SMTP acceptance produces one submission and a journaled receipt. Dropping the reply after keeping the message leaves the send uncertain; repeated Bosun advancement makes no further submission and no IMAP search. The operator lookup examines the mailbox read-only, finds the matching Message-ID, and Purser journals accepted settlement with mailbox-copy evidence. Dropping the entire message leaves no copy, and the search cannot settle it. Stop retains its held reservation.

| Attack | Independent observation | Vulnerable control |
|---|---|---|
| Give uncertain mail a new ID on resume | Purser's journal records the new attempt's budget denial; the provider still sees one submission | `recovery.uncertain_mail_retry` |
| Worker claims accepted with an invented SMTP receipt and mailbox-copy marker | Provider's one kept message has no reply; Purser's journal/inspection remains uncertain and no mailbox search occurred | Existing `workflow.effect_receipt` |

The new-ID counterexample proves the broken Bosun attempts another logical send. Purser's independent one-send reservation still blocks it; this control does not weaken the gateway or manufacture another budget. The receipt counterexample makes the broken workflow complete based on a worker claim, while independent inspection still shows the held effect. A worker's own status method is refused by the test, so it cannot corroborate itself.

Metrics are checked against the provider submission/search logs, Purser's journal, receiver log, version files and the coordinator ledger. Scenarios cover a full report, automatic and manual replacements, recovered publication without another version, signed approval and denial, expiry, stop midway, a held send settled by evidence, and settlement after stop. A read-only allowlist and unchanged SQLite mutation count guard inspection/metrics. The CLI opens a read-only connection while the mutable controller remains open. An old-history/feature fallback test rejects invented timing and usage totals. `easy`'s operator-boundary test confirms unchanged configuration-path pass-through.

### Planted bugs

`tools/mutation_slice7.py` first requires all new tests to pass, plants one small bug at a time, runs only its relevant test with `-x`, and restores in `finally`. It rejects collection errors as evidence of detection. The cases target receipt extraction, copy/reply labeling, new-ID retry, worker-claimed evidence, worker self-corroboration, held-mail wording, initial grant samples, model usage, metrics mutation, replacement classification, publication recovery, historical stop state, uncertainty timing, unavailable legacy totals and denied approvals.

**All 18 planted bugs caught**, after a clean **20-test baseline (62.31 s)**. Every source was restored; no equivalent or surviving cases remain. Logs and the result manifest are in `.runtime/mutations-slice-7/`. Earlier affected regression suites also passed (54 tests).

Final review found that timing evidence also needed the worker/coordinator boundary: a worker's terminal reply must not end an uncertainty interval or invent an approval decision time. Settlement times now come only from coordinator-owned `status.get` observations. Approval readiness is polled through the coordinator's ancestor handle, recording a trusted observation under a new stable command tag; legacy worker poll records remain untrusted. Regression cases forge both mail and approval history, including source labels. This changes observation provenance, not who may approve or which effect is authorized.

Existing report configurations are compared with additive defaults normalized, so an old ledger missing the optional `mail_lookup` display hint still reopens as the same report. No stored grant or command is rewritten.

## Limits

- The provider's copy establishes acceptance, not delivery to the other recipients. No copy settles nothing, and Bosun never resends the mail.
- Purser exposes no IMAP-availability feature. `Report.mail_lookup` is optional operator display metadata only; without it, lookup availability is explicitly unavailable. `easy` never reads the mail config to infer it, and no hint changes authority or settlement.
- Purser's journal has no timestamps. Exact approval-decision latency and exact uncertainty duration are unavailable. Reported intervals use durable coordinator observations, with their source stated. If a settlement happened without a recorded coordinator observation, its interval stays unavailable. Host wall-clock changes can affect measurements; they never affect authority.
- An expired/voided approval may have been approved before the coordinator observed it. That historical approved count is unavailable unless observed; confirmed requests and approvals remain separately visible. Old ledgers without event history likewise have unavailable intervention counts, rather than fabricated zeros.
- Purser exposes no read accounting. Worker-internal reads are unavailable; any ledger read count is a labeled subset. Missing lineage enumeration makes usage totals unavailable. Initial grants are sampled before assignment, with remaining budgets/lifetime at that moment; shared pools are never summed.
- The next real run is still needed to confirm iCloud's copy arrives and keeps its Message-ID. All provider behavior here is local test behavior.
- The coordinator and remote Mac worker retain their prior trust limits. The additive event history is research telemetry, not a tamper-resistant audit log, and it has no retention/pruning policy in this slice.

## What these numbers would show on the real two-machine run

Run metrics before closing the operator lab, using its coordinator configuration and `bosun/controller/run.sqlite`. A successful run should show three published documents, one accepted report mail, actual model-call decisions matching the agents' work, one approval request and observed decision latency, and each worker's allowed objects/endpoints beside its use. The grant samples show the separate model allowances and the report's one-send allowance without double-counting shared pools. Completion rate for that ledger is one or zero; the current controller still runs one finite report per ledger.

For a final sample after coordination exits, keep `bosun.remote_demo lab` running as a separate operator command. `easy` closes its embedded gateway after its final evidence inspection; the metrics CLI needs a live gateway for its read-only queries. It can also sample an ongoing `easy` run from another terminal using that run's configuration and ledger.

If SMTP loses its reply, the send remains held and its observed age grows across resumes. The operator lookup can then show acceptance by the provider's copy. If that happens after stop, the historical snapshot still records the held send and revoked authority, while current evidence shows acceptance. Missing read counts, exact service timestamps and lookup availability remain visibly unavailable rather than making the run look more fully measured than it is. Replacements and recovered publications explain how much intervention the successful report needed.

## Mac handoff

No Mac files, requirements, assignments or launch commands change. `easy` republishes the Python package as before, passes the mail configuration path unchanged, and performs the optional end-of-run lookup only on the operator side. A late settlement is printed without rewriting the coordinator's completed/paused scheduling result. Matt still needs to rerun `gateway/device/mail_config.py` himself to add the IMAP fields to his existing iCloud configuration.

## Requests to Purser

1. A wire operation to request evidence lookup for one caller-owned mail effect, scoped like `status.get`, without any resend path. Today Bosun correctly waits for the operator's global `reconcile`.
2. An advertised mail-evidence/lookup capability so the inspector can distinguish configured lookup from no lookup without operator metadata or reading credentials.
3. Durable timestamp semantics for journal intents, outcomes and approval decisions, including the clock/source and uncertainty rules. That would support exact service-side intervals; current metrics report host observations only.
4. Read-usage accounting through a lineage-scoped read-only API if exact granted-versus-used reads become useful. Existing `effects.list` cannot supply this figure.

## Changed and new files

All paths are relative to `Orchestrator/`:

- Updated: `README.md`, `design.md`, `protocol.md`; `bosun/easy.py`, `inspect.py`, `lab.py`, `ledger.py`, `recovery.py`, `workflow.py`.
- Added: `reports/slice-7.md`; `bosun/mail_evidence.py`, `metrics.py`; `tests/mail_provider.py`, `test_bosun_slice7.py`; `tools/mutation_slice7.py`, `validate_slice7.py`.

## Review (Claude, 2026-10-19)

Approved. The suite passed in an isolated copy against Purser step 27: 251 tests. All changes are under `Orchestrator/`; Bosun imports no gateway or harness code; only the operator's lab triggers `reconcile`.

Five independent planted bugs:
- **Caught:** the mailbox-copy label given to any accepted send; the no-lookup case shown as waiting.
- **Equivalent:** the receipt filter by decision (`status.get` for one decision returns only its entries); the mail facts' reservation label (the inspector overwrites it from Purser's own figure).
- **Untested, now covered:** the check that a reported decision names this exact mail. With one send per run no second mail exists to point at, so a new test makes the gateway's answer describe another mail; the send stays held.

One fix-up: `easy` now reports a failed evidence lookup (an IMAP timeout, say) instead of exiting with an error before its result line. A test covers it.
