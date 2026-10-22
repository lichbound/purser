# 45. Recurring work and renewal

> **Filed in the archive 2026-10-21:** Accepted D6. Finite recurrence adopted; Bosun scheduling exists, but signed-root adoption and the standing demonstration remain W05.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D6). Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Completes the schedule/renewal question in [note 29](../../docs/proposals/29-everyday-workflows.md) and rule-based issuance in [notes 17](17-delegation-lifetimes.md) and [33](33-authority-state-and-freshness.md). No scheduler or renewal mechanism has been built.

The recommendation is a finite authorization period for a recurring task, with finite runs inside it. Otherwise, endlessly issuing new short grants can preserve the practical access of one long grant without a visible end.

This adds an overall bound to the proposed recurrence contract. It does not require the owner's declaration or the machine's ability to boot to expire on that date.

## The schedule is a parent, not an agent's decision

An authorized schedule names its program/context, data scope, operations, destinations, triggers, continuation behavior, issuance limits, and aggregate pools. The trusted issuer instantiates those fixed conditions. A worker may request evaluation but cannot choose a new schedule or extend its authorization period.

Each job grant remains dependent on the schedule and its standing entitlement. Its deadline is no later than the schedule's authorization end, any upstream end, and its own maximum run duration. A trigger just before the schedule ends cannot mint a full-duration run beyond it.

| Schedule field | Required meaning |
|---|---|
| Authority basis | Exact human approval or prior signed template, with permitted approving principal |
| Authorization period | Fixed start/end or another explicitly bounded window whose current validity can be proved |
| Trigger and occurrence identity | Which event or calendar occurrence permits evaluation; identity is supplied by the trusted scheduler |
| Run bounds | Scope, operations, destinations, maximum duration, and any per-run quantity |
| Aggregate pools | Limits shared across all covered occurrences, instances, helpers, and retries |
| Issuance cardinality | How many grants/effects each occurrence can authorize |
| Concurrency | Maximum overlap and queued work, where needed for the resource contract |
| Missed-run rule | Skip, coalesce, or perform bounded catch-up; never unlimited replay |
| Dependencies | Schedule, program/data context, entitlement, policy, and revocation conditions |
| Renewal route | Who can authorize another finite period and what must be reviewed |

Changing the app version, worker ID, occurrence label, or display name cannot reset these bounds. An intentional policy replenishment or longer authorization period is a new authorized consequence.

[Note 51](51-policy-rules-and-error-semantics.md) extends this to repeated lease/ratification triggers inside the same autonomous mission. A new instance ID alone cannot restart its outer authorization period; independently permitted issuance still needs its fixed prior basis and aggregate limits.

## What repeats, and what does not

Nightly backup can repeat quietly under its approved schedule. Each run uses only the named data and destination, with its current deadline and shared transfer allowance. Repetition is authorized by the existing rule, not by the agent approving itself.

There is no automatic renewal beyond the overall end merely because runs succeeded, the app was used, or a worker asks early. An inactivity rule can end access sooner; it cannot push the fixed maximum forward. A renewal template may define further finite issuance within an already authorized outer bound, but cannot hide an unbounded chain of rolling deadlines.

This is stricter than a permission described as "until I revoke it." It is my recommended default for untrusted recurring data access. Whether the project should permit a deliberately declared continuing service category with different lifetime semantics remains **Open**. It must be named and reviewed as that exception, rather than disguised as finite task expiry.

Long periods can reduce interruptions, but their concrete defaults are not selected here. A reminder before expiry is useful; a task's reminder or proposed renewal is not the approval itself. The same scope can still need a fresh human renewal where the applicable broad-grant rule requires it.

## Stop has to name its level

The ordinary **Stop backup** action should revoke the recurring schedule, stop its dependent current work at protected boundaries, and prevent new grants. Completed backups stay under their independent retention contract.

If an advanced interface offers **Cancel this run**, it must say that future scheduled runs remain enabled. A scheduling pause that leaves current work running is another distinct operation. Do not give these different effects the same reassuring "stopped" status.

Resuming after revocation requires new authorized schedule state. It does not reopen old grant identities or replay a stopped run's irreversible effect. Uncertain external attempts retain their reservations under [note 40](40-crash-and-consumption-contract.md).

The stop event orders against actual handoff/publication, as in note 19. A dispatch already committed may finish; later units and future occurrences are blocked. Revoking the schedule does not delete known plaintext or recall remote copies.

## Calendar display and trusted occurrence identity

The user can request "each night" in a displayed time zone. The schedule contract must specify how repeated/skipped local times, a time-zone change, and missed runs affect occurrence identity. Moving a displayed clock backward must not manufacture another allowance for an already consumed occurrence.

Keep occurrence and policy-pool identities protected. Calendar labels explain the schedule; they are not sufficient proof of a fresh budget window. If the required current window or deadline cannot be established, pause the affected issuance/dispatch under [note 23](23-trusted-time.md).

Do not start every missed job after a long shutdown. A proposed simple backup default is one bounded catch-up run covering the current authorized source state, followed by the next eligible scheduled occurrence. Keep aggregate budgets and concurrency bounds. Other jobs may need a different explicit rule.

Catch-up is not authority to replay every past externally consequential action. An invoice email, purchase, or device actuation needs occurrence and uncertainty handling appropriate to that effect.

## Example: a disclosed backup period

The setup names Documents, My Backup, a nightly schedule, read-only source access, continuation after logout, an actual authorization end, and transfer/retention limits. A trusted synthetic restore check establishes that the selected route works for that test item.

| Event | Proposed result |
|---|---|
| User logs out | A valid background run may continue; its creation session is provenance rather than its live parent |
| Program asks for another grant for the same occurrence | The issuer returns/reconciles the covered occurrence, not a new allowance |
| Last eligible trigger occurs shortly before the authorization end | Its grant ends at that end; no extra full-duration tail |
| Two runs overlap | Declared concurrency and shared pools apply; a second worker does not reset limits |
| Authorization period ends | No later protected operation or new occurrence under that schedule; backups remain |
| Person renews through the permitted route | New finite schedule authority; old invalidated grants remain invalid |
| Person chooses Stop backup | Schedule and its dependent work are revoked; no future runs |
| Outcome of an earlier upload is uncertain | Keep its applicable reservation; renewal does not erase it |

Upload bytes and remote retention/deletion remain separate effect contracts. A confirmed failed file transfer need not prove that no partial data reached the destination.

## Paper cases and later evidence

Test repeated triggers, a forged occurrence ID, clock/zone changes, a final-minute trigger, unlimited missed-run replay, overlapping workers, renewal after expiry, and schedule revocation while a job queues. Add an acknowledgement-loss case crossing the renewal boundary.

A correct result should preserve both usability and actual limits: normal eligible runs proceed quietly, the job cannot mint its own authority, and no new period wipes out outstanding consumption. These are specified expectations, not executed tests.
