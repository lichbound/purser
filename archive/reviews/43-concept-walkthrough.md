# 43. A short walkthrough of Fourth OS

**Proposed concept brief — 2026-10-03.** This explains the design for a reader who has not followed the technical notes. It describes intended behavior, not an existing operating system. The accepted owner-only and held-data rules remain in force; the interaction details are proposals.

Fourth OS aims to make ordinary work feel ordinary while making software's independent authority explicit. Opening a document grants the chosen editor access to that document. Asking software to keep working for you creates a visible task with defined data, actions, destinations, and an end. Published changes and dispatches record their authority, even when work passes through a service. Read-access records establish what was permitted; they need not log every actual read.

The working name remains Fourth OS. **Bracken** is an aesthetic favorite with a known software collision; **Ternstead** is a new candidate to explore. [The shortlist](../../docs/proposals/24-name-shortlist.md) records the broader search and its limits.

## A normal morning

You open a document, edit it, and save. There is no permission questionnaire after the file picker. The editor receives the access shown by that choice for the session. File history records the versions and the program that changed them.

You log out. The document stays. Its old picked handle ends. Later you select it from a trusted recent list; the machine checks current access and opens the same object through a new session. The recent entry alone does not let the editor read it while you are away.

On a personal machine, you are both owner and user. There is no management queue for your ordinary reversible changes. Software scope remains visible because deciding what a program may do is still your decision. Destroying keys or history still requires exact confirmation and fresh authentication, as already accepted.

## Let software do a job

You ask an assistant to summarize this month's invoices. A proposed task view shows:

| This task can | Bound |
|---|---|
| Read | This invoice workspace |
| Save | This task's result folder |
| Prepare | A summary and one draft message |
| Send | Nothing yet |
| Continue | Thirty minutes; while locked; stop at logout |

These are example bounds, not selected platform defaults. The assistant can choose how to do the work within them. It cannot decide to add tax records, extend its deadline, or approve a new destination.

You can inspect its result and choose to send that exact version to a recipient. The trusted send surface supplies the actual scope. It does not give the assistant an unlimited mail account. A deliberately preapproved automatic-send task can instead have a named recipient and a shared count/size allowance.

Choosing **Stop** ends future task access. Saved results remain. A message already dispatched may still arrive. If the acknowledgement was lost, the status stays uncertain until it can be reconciled; the machine does not silently send again.

The visible difference is that a task's access ends independently of whether its app remains installed. Its locally confined helpers and queued service work must respect the same end. A cloud job already dispatched may continue under the provider's contract; the local machine cannot prove remote cancellation merely by stopping its own access. A task record without the claimed local enforcement would not deliver the concept.

## The privacy promise needs a boundary

The baseline contract bounds current reads, writes, and dispatches. It cannot make an assistant forget information it already read. If that assistant retains a copy and later gains broader outbound access, current grant expiry alone does not prevent disclosure.

The stronger private-task proposal keeps an output restriction attached to the task's execution and stores, including transfers and restart. I recommend keeping that stronger boundary in the long-term private-assistant ambition, while testing the smaller service contract first. It has not been demonstrated.

Similarly, an assistant plugin inside an editor cannot claim invoice-only scope if it can borrow every manually opened document. The narrower task needs an actual boundary from the editor's other permissions. Picking proves access was granted; it does not prove you chose every later edit or upload.

These limits should be stated wherever the concept promises privacy or task confinement. They are central design questions, not details to hide until implementation.

## Work while you are away

An unattended backup gets a different setup: named folders, destination, schedule, background continuation, lifetime, and transfer/retention bounds. It explicitly reads after logout. Normal runs stay quiet; failures and expiring authority need useful notice.

Stopping that job ends future access, while completed backups remain. If its permission deadline cannot be established, affected work pauses. Entering a password does not make an uncertain clock trustworthy.

Background work also means some data remains available to that work while you are logged out. The concept does not promise that every decryption key vanishes while an approved backup continues. Recovery and physical protection depend on the key-release policy and retained recovery material.

## When someone else owns the machine

The system says who is in charge. An organization can permit reversible installs under a lease and review them later. If an unreviewed app has produced user data, silence keeps the app and data available. It does not extend its background grants.

An operator acts within the owner's declared envelope. Ownership, keys, exceptional deletion of audit or rollback history, retention changes, trusted time, firmware, and kiosk designation are reserved to the owner. Those boundaries are accepted.

Owner-authorized access to managed work data comes with notice. Camera, microphone, screen, input, and clipboard access require the affected user's permission as well as owner policy. Normal consent controls depend on the trusted core; the concept does not yet protect them against an owner who replaces that core with hostile software.

## What makes this worth exploring

The research value is a consistent contract joining selection, delegated tasks, service handoffs, expiry, revocation, bounded external effects, and attributable history. The ambition is a desktop where those rules remain usable together.

Existing capability, picker, sandbox, and atomic-update mechanisms supply useful ingredients. The concept does not rely on them being absent elsewhere. Its value has to come from coherent behavior and demonstrated boundaries.

The first evidence target is smaller than a desktop: a hostile caller and worker, a trusted authority/resource boundary, a versioned store, and an independently observed receiver. Can queued work keep its real caller, stop at the right boundary, resist substitution, and preserve one shared allowance across retries and restarts?

If that claim holds and ordinary tasks remain understandable, the design deserves expansion. If compatibility repeatedly restores ambient authority, the useful result may be a more restricted authority environment. Both outcomes can teach something; paper rules alone cannot establish either.

## Continue reading

[Note 37](37-research-focus-2026-10-03.md) gives the current research focus. [Note 44](../../docs/proposals/44-paper-workflow-review.md) supplies a small reader exercise. The detailed contracts begin with [the evaluator](../../docs/proposals/18-policy-evaluation-contract.md) and [service protocol](../../docs/proposals/19-capabilities-and-service-commits.md); the [decision log](../../docs/decisions.md) distinguishes accepted choices from proposals.
