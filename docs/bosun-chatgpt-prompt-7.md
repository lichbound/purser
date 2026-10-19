# Prompt for ChatGPT: Bosun slice 7, mail evidence and run metrics

Attach these files from the repository:

- `AGENTS.md` (the testing policy is step 4 of "How work is done")
- `gateway/protocol.md` (see "The mail tool", `status.get`, and the control channel's `reconcile`)
- `gateway/reports/gateway-25-mail-evidence.md`
- `gateway/harness/smtp_service.py` and `gateway/harness/imap_service.py` (**for reference only**: how Purser's tests stand in for a mail server and mailbox. Bosun imports no gateway code, harness included, so write Bosun's own small stand-ins, as `FakeGemini` is)
- `docs/reviews/65-purser-bosun-deep-review-2026-10-17.md` (the closing paragraph on what to measure)
- everything under `Orchestrator/`

Then paste everything below the line.

---

This is Bosun slice 7. Claude reviewed and merged slice 6 (confined local workers, `bb1d71c`): 231 tests pass against the real gateway, and all 14 planted bugs are caught. Since then, Purser added **gateway step 25 (D26)**, mail's receipt and evidence contract:

- A mail server's reply to an accepted message is journaled as `mail_answer` (`{"receipt": "250 …"}`), and `status.get` returns it beside the outcome.
- With IMAP configured, the gateway Bccs the sending account itself, with an unpredictable `Message-ID`. An `uncertain` send is settled `accepted` only when the operator's `reconcile` finds that copy and it matches what was sent. Its outcome then carries `"reconciled": true, "evidence": "mailbox_copy"`. Not finding it settles nothing, and mail is never resent.
- The approval text gains a line: `Evidence: a copy also goes to ADDRESS`.

This slice has two parts. Keep working only in `Orchestrator/`, and keep Bosun's own client: D27 defers moving Bosun onto Purser's new SDK.

**How to hand back.** Last slice, the work stayed in your own copy, stopped before the report and the validation runs. This time, finish all of it before you stop:
- the report;
- one full run, then the subprocess-heavy test files three times in a row;
- planted bugs on the risky lines.

Then list every file you changed or added, so they can be moved into the repository exactly.

## Part A: mail evidence in Bosun

1. **Show the receipt.** Where `bosun.inspect` and the stop summary list the sender's effect, include its `receipt` from `mail_answer` when present. Show where it came from (Purser's journal through the coordinator's own `status.get`), as you do for other Purser evidence.
2. **Show how an uncertain send was settled.** An outcome with `evidence: "mailbox_copy"` counts as accepted. Label it as settled by the provider's copy, not by the server's reply. Keep the sender's corroboration path (`reconcile_mail`) as it is: it already asks Purser, not the worker.
3. **Say plainly what an unsettled send is waiting for.** An uncertain mail send is held: its reservation stays, Bosun never resends it, and only the gateway's own evidence settles it. The run's status and the inspector should say "waiting for the provider's copy" (or, with no evidence configured, "no lookup available") instead of a generic uncertainty.
4. **Who triggers `reconcile`.** It's an operator control-channel operation. **The coordinator must never call it, or anything on the control channel.** The operator's tools (`bosun.lab`, `bosun.easy`) may run it, for example once at the end of a run with an uncertain send, then re-inspect. Keep that boundary visible in the code and the report.
5. **Configuration.** `bosun.easy` passes Matt's `~/.purser/icloud.json` through unchanged; once he reruns `device/mail_config.py`, it has the IMAP fields. **Never read or print that file**, as before.
6. **Tests.**
   - Against the real gateway with a local mail server and IMAP mailbox: the mail server drops its reply after taking the message, and the report send is `uncertain`.
   - Bosun reports it as held and doesn't resend; the mail server's log shows one message.
   - The operator's `reconcile` settles it from the mailbox copy; Bosun then shows it accepted, with the evidence.
   - Also cover a lost message (no copy): it stays held, with no resend.
   - Also cover the receipt shown on a normal send.
   - Observe outcomes from the mail server's log and the mailbox's search log, not from what Bosun says. Each new protection gets a named vulnerable control in `VULNERABILITIES` that the test catches. At least: Bosun resending an uncertain mail under a new ID, and Bosun treating a worker-claimed receipt as evidence.

## Part B: run metrics (review 65)

Review 65 asks to measure:
- completion rate;
- manual interventions;
- approval burden;
- how long effects stayed unresolved;
- scope actually granted against scope used;
- behavior after stopping a task.

Add `python3 -m bosun.metrics --ledger … --config … --run RUN` (and a function the tests call). It prints JSON for one run, or for every run in a ledger:

- **Outcome:** complete, stopped, or paused; wall time; per-step durations.
- **Interventions:** pauses that needed the operator, replacements (automatic and manual), and recoveries.
- **Approvals:** requested, approved, denied, expired, and the time from request to decision.
- **Effects:** counts by status, and for each one that was ever uncertain, how long until it settled, or that it's still held.
- **Scope:** for each step, what its grants allowed (operations, objects, sends, model calls, lifetime) next to what it used (reads, writes, sends, model calls, time). Granted comes from `handle.tree`. Used comes from `effects.list` plus the ledger. Label each figure's source, as the inspector does.
- **After stop:** which authority ended, which effects were already accepted, and which were still held.

Rules:
- **Read-only.** Metrics use the coordinator's own connection and ledger only, never the control channel, and never change state. Where a figure needs a feature the gateway doesn't advertise, report it as unavailable rather than guessing.
- **Tests:** a full report run, a run with a replacement, one with an approval, one stopped midway, and one with an uncertain send settled by evidence. Check the figures against the receiver's or mail server's log, Purser's journal, and the ledger.
- Put a short "what these numbers would show on the real two-machine run" section in the report. The next real run will use it.

## Also

- The Mac kit and `bosun.easy` keep working. Nothing on the Mac changes.
- Write `reports/slice-7.md` with the same sections as before, and update `README.md`, `design.md`, and `protocol.md` in `Orchestrator/`.
- **Requests to Purser:** anything the gateway should add for this. One example: whether the coordinator should be able to ask for a mail evidence lookup on its own effect through the wire protocol, scoped like `status.get`, instead of waiting for the operator's `reconcile`.
