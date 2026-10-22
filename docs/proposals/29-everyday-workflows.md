# 29. What the person actually does

> **Suitability review 2026-10-21:** Useful reference: simplify current human flows. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

**Proposed — 2026-10-02.** Paper workflows to test whether the authority model remains usable. They are interaction recommendations, not a built interface. Durations below are examples rather than selected defaults.

## The interaction rule

Ordinary work should express authority through the action the person was already taking. Separate confirmations belong to a consequential new grant or an owner-only change. Routine policy checks stay quiet unless they block the requested operation.

The person should see what matters to their decision: the program, data, action, destination, duration, background behavior, and available way to stop it. They should not need to understand a capability token, service envelope, or signature chain to open a document.

## Open, edit, close, and reopen a document

| Step | Person's experience | Required behavior |
|---|---|---|
| Open | Chooses a document and editor through the system's open surface | Grant this object and the displayed read/edit rights to that editor for this session |
| Edit | Saves normally | Attribute versions to the person through this program; reserve required persistence space |
| Close | Sees the document in a recent list | Listing metadata is not permission to reopen the contents autonomously |
| Logout | No permission dialog | End the picked handle; preserve the document and its versions |
| Reopen later | Selects the document from a trusted recent list | Check current access to the same object and issue new session access; a missing, replaced, or revoked object does not inherit the old handle |

Recommended kept-access design: the system remembers a named object, program, and operation as a visible recent-access record. The record permits a trusted human reactivation, not background reads. It has inactivity and absolute bounds under a declared rule, and is revocable.

If the product also offers automatic reopen or indexing of recent objects, that is separate standing access with its own approval and background lifetime. A bookmark must not quietly become a scanner.

For inactivity, count qualifying trusted human use, not an app's keepalive or automatic polling. Inactivity may shorten a permission's fixed maximum; it cannot extend that maximum. Concrete periods and whether every supported recent-list interaction needs a trusted embedded surface remain open.

Attribution means authorized through this program. It does not establish that the person chose every byte later written by the editor or a script. The action record must not imply human review it did not observe.

## An unattended backup

Setup offers one concrete job: these folders, this destination, this schedule, this continuation period, and this retention rule. It explicitly says that it reads the selected data after logout. The recovery test uses a synthetic file.

The review screen should say:

> Back up Documents to My Backup each night. Read these files; do not change them. Continue while you are logged out. You can stop the backup at any time; completed backups stay.

The screen also shows the actual lifetime, transfer limits, and data sent to the destination. Those are not hidden behind "Allow background activity."

Normal runs are quiet. The permission view shows the last successful backup, next expected run, current authority deadline, and whether a restore check passed. Notify on a useful failure or when action is needed, rather than asking permission for every file.

If a grant expires or trusted time becomes uncertain, preserve existing backups and pause future protected work. Show: "Backup is paused because its permission deadline cannot be checked." Offer the relevant clock repair or authority review. Reauthentication alone does not create a trustworthy clock.

The owner-signed schedule may instantiate bounded jobs through the deterministic engine. The backup agent does not issue its own grants. Instances share the intended budget window; spawning another run does not reset a transfer allowance. The overall schedule and renewal behavior need an explicit policy, rather than indefinite self-renewal disguised as short jobs.

[Note 45](../../archive/proposals/45-recurring-work-and-renewal.md) now recommends a finite schedule authorization period, bounded catch-up, shared occurrence/policy limits, and a Stop backup action that revokes both current dependent work and future issuance. A separate cancel-one-run control must say that future runs remain enabled.

## Ask an assistant to work on invoices

The default template prepares a result rather than granting an unlimited mail account. The person selects an invoice workspace, chooses a duration, and sees any permitted destinations.

Example grant:

| Field | Example shown to the person |
|---|---|
| Data | Read this invoice workspace; save results in this task's result folder |
| Action | Prepare a summary and one draft message |
| Destination | No send permission yet |
| Time | Work for 30 minutes, including while the screen is locked |
| After logout | Stop, unless explicitly enabled and permitted |
| Stop | End future task access; keep completed results |

The result view identifies the program and task that made it. The person can inspect the summary and choose an exact recipient and result version for sending. This release uses a trusted surface and the current policy; it is not the assistant approving its own wider authority.

For an owner who wants automatic sends, the grant can instead name a recipient, count, amount or size, time window, and any required preview rule. That is a deliberate broader workflow. The interface should explain that a named recipient limits where a message goes, not whether its contents are appropriate.

Revoking the task gives a concrete outcome:

> Task stopped. Its saved results remain. A message already dispatched may still arrive.

Do not say "Everything undone." Show whether a message was sent, cancelled before dispatch, or has an unknown external outcome. Do not retry an unknown send merely to obtain a reassuring green state.

For a cloud-backed task, show local access stopped separately from remote cancellation requested/confirmed/uncertain. [Note 50](../../archive/proposals/50-local-authority-and-remote-work.md) defines the proposed boundary: prior input can remain at the provider, and a late result still needs current import/publication authority.

[Note 28](28-retained-output-restrictions.md) proposes retaining destination restrictions on saved task data. Until that mechanism exists, do not claim that ending read access prevents every later disclosure of a retained copy.

## Install and later decline an app on a managed machine

Installation within the owner's lease rule proceeds without a permission questionnaire. The app receives its own storage and only the allowed narrow access. A broad request is a separate visible event.

If the app writes user data and review is overdue, it is held. Show one persistent status: "Pending review. Your work remains available." Background features whose grant has ended stop; explain that separately from whether the app stays installed.

A decline shows the removal time, which work remains, and the available export/opening routes. An immediate harmful-app decline blocks the program with a recorded reason and preserves its data. Do not present export as guaranteed when the only reader is disabled; offer an appropriately confined or separately approved reader if available.

On a personal machine, the signed self-ratification rule keeps this review queue out of ordinary installation. The delegation view still remains because software scope is an accepted exception to the collapse rule.

## Remote support and owner notices

An operator can request a support session within owner policy. The affected person chooses screen observation, input control, or both, sees the operator and duration, and has a visible stop action. A grant for one does not imply the other. Lock pauses actions requiring the person's fresh consent; another user's session does not inherit this consent.

For owner-authorized access to managed user data, use notice rather than false consent. Say who or which program can reach which stores, why, and for how long. An accessible history shows new access and audit-record reads. Aggregate routine notices without making consequential new access invisible.

### Proposed notice contract

The authoritative notice is a protected, subject-visible record coupled to creation or expansion of the data-access authority. A dismissible toast is a delivery attempt, not the record itself. The record names the program/operator, data scope, operations, lifetime, continuation behavior, authority basis, and whether the access is active or historical.

While the person is logged out, preserve the notice and deliver it at the next available trusted session or through a separately registered notification route. Do not claim the person saw it before access occurred. Owner-authorized work does not wait for an acceptance click; calling that click consent would misdescribe the managed policy.

Renewed jobs under the same disclosed finite schedule can be grouped. A new program, wider data scope, new destination, or materially changed continuation period needs a visible change record. A current-grant list alone is insufficient: access may start and end before the next login, so its historical notice must remain under the declared retention rule.

If the required protected notice record cannot be preserved, deny new managed-data authority before access. Notification delivery failure alone does not create extra rights or prove that the notice was read. Revocation must still work using its protected reserve.

Actual audit-view delivery has its own record under [note 36](36-audit-and-selective-undo.md). Ordinary file-read grants establish possible access; the interface must not imply that it observed every file read. Notice means the access was announced through the declared route, not that the person understood or approved it.

### Departed-user takeover

This is a managed-machine feature. The accepted request-list action must name the exact user/data domain, purpose, successor access, and data disposition. The owner or an operator within its proposed fixed envelope approves it; a departed person's absence is not a wider operator grant.

End the former user's session and operational entitlements explicitly. Logout alone is insufficient for independently approved background work. Reassign continuing backup or archival work under a new owner/service authority path rather than impersonating the former user with old tokens. Retain its real origin and prior history.

Takeover of stored data does not transfer live camera, microphone, screen, clipboard, or input consent. The current affected user's grant remains necessary. Access to ciphertext also does not magically supply an application-specific secret absent from the chosen recovery hierarchy.

Record the takeover notice and use any authorized registered delivery route. The design still needs a concrete way for a departed person to access the records they are entitled to see after ordinary work access ends. A permitted export before departure is useful, but does not guarantee delivery of later notices. This remains an availability/privacy question; do not claim it is solved by storing a record on a machine they can no longer access.

If the owner replaces the core, normal consent controls are no longer a sufficient guarantee. This paper workflow assumes the trusted enforcement base in G8; it does not solve hostile ownership through wording.

## A review queue people can finish

Group related requests by program, purpose, and consequences, but keep approvals tied to exact effects or a clearly bounded rule. An agent may summarize; the system supplies the authoritative scope and recorded change.

Every row should answer:

- What starts or changes if approved?
- Whose data or interface is involved, and who must consent?
- Does this survive logout, and when does it end?
- What has already happened, and what cannot be recalled?
- Is this within the operator's envelope or reserved to the owner?

Use distinct actions for approving once, creating a standing rule, and declining. A bulk approval must not silently widen a rule or hide an owner-only effect among ordinary updates.

## What would make these workflows fail

The model needs revision if editing repeatedly demands fresh authentication, if background renewal becomes routine nagging, if recent files require a whole-home grant, or if a person cannot understand the affected scope before agreeing.

The next usability exercise should give these paper tasks to someone unfamiliar with the architecture. Ask what access each action gives, what stops at logout, and what revocation can undo. Wrong answers are evidence against the interaction design even if the policy table is internally consistent.
