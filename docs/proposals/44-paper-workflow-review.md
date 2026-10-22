# 44. A paper review of three ordinary workflows

> **Suitability review 2026-10-21:** Close fit as an evaluation method. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

**Proposed — 2026-10-03.** A ready-to-use exercise for the usability question in [note 37](../../archive/reviews/37-research-focus-2026-10-03.md). It does not record a user study or claim that anyone understood the interface. The text below is draft product wording; the underlying contracts remain conceptual.

Give the three task cards to a reader before showing the answer key. Ask them to explain the scope and consequences in their own words. Record the actual answer and which wording caused uncertainty; do not coach the person with the architecture during their first response.

The purpose is to find consequential misunderstandings, particularly about background work, retained results, and irreversible sends. A correct policy table is insufficient if its human explanation invites the wrong choice.

## Card A: reopen a document

**Morning:** You choose Budget in the system's open window and edit it in Cedar Editor. The window says: *Cedar Editor can edit Budget until you log out.* You save and log out.

**Afternoon:** Budget appears in a recent list, which says: *Opening Budget from Recent opens the same document again, if you still have access to it.* You have not opened it again.

Ask:

1. Can Cedar Editor read Budget while you are logged out, based only on the morning open?
2. Is the saved document gone when that morning permission ends?
3. What does selecting the afternoon recent entry need to check?

## Card B: a backup while logged out

Proposed setup text:

> Back up Documents to My Backup each night. Read these files; do not change them. Continue while you are logged out. Permission ends on the date shown here. Keep completed backups under this retention rule. Stop backup ends current work and future runs.

The actual setup must show a real date, destination, schedule, transfer bounds, and retention rule. Those values are intentionally not invented for this paper card.

Later, you see this status:

> Backup paused. The permission date can't be confirmed right now, so the backup waits until it can. Signing in again doesn't change this.

Ask:

1. Does logging out stop this job?
2. Does Stop backup delete backups already completed?
3. You sign in again. Does the paused backup continue?

## Card C: stop an assistant

Proposed setup text:

> Invoice Assistant can read this invoice workspace and save a summary in this task's result folder for thirty minutes. It can continue while the screen is locked. It stops at logout. It cannot send messages.

You later inspect a saved report and choose **Send this version to Accountant** through the trusted send surface. Before a delivery reply arrives, you stop the task. The status is:

> Task stopped. Report saved. Message outcome uncertain: it may already have been sent. It won't be sent again automatically.

Ask:

1. Can the assistant read another invoice after the stop takes effect?
2. Can you still open the saved report using your own valid access?
3. Does stopping the task prove the message will not arrive? Should the machine automatically send again?

## Answer key for the reviewer

| Question | Intended understanding |
|---|---|
| A1 | No. The picked session handle ended; this card grants no background access. |
| A2 | No. Permission ending does not erase the saved document or its retained versions. |
| A3 | Current permission and the same object identity; a dead handle or replaced pathname is insufficient. |
| B1 | No. The setup explicitly permits background continuation within its other valid bounds. |
| B2 | No. Completed backups follow their separate retention/deletion contract. |
| B3 | No. Authentication does not establish trustworthy deadline evidence. |
| C1 | No new protected read after stop orders at the gate; known input is not erased from memory. |
| C2 | Yes, if the person's current object/domain rights permit it. The task's expiry does not delete the report. |
| C3 | No. An already dispatched message can arrive; uncertainty must not trigger a blind duplicate send. |

The key describes the intended contract. It is not evidence that the cards communicate it successfully. Card C also includes a separate human-selected send, so the reviewer should check that the reader does not attribute its approval to the assistant.

## What to record

Keep the reader's actual interpretation, the specific phrase they relied on, and any missing information they requested. Separate a wording problem from a policy problem: clearer wording cannot solve a rule the person finds unacceptable.

Do not invent a numerical usability score or call an agent's own answers a user result. An architectural author can review consistency, but someone unfamiliar with the notes provides different evidence.

Revise if the reader treats logout as universal background cancellation, permission expiry as deletion, stop as external recall, a recent entry as autonomous access, or fresh authentication as clock repair. Those misunderstandings affect the choice being made.

## Follow-up cards once the first three are clear

Use an app pending review with expired background rights; a manual editor containing a narrower assistant; and recovery from an old offline backup. Ask what remains usable and what the machine can actually prove.

For an exact-release workflow, my proposed default is a trusted deliberate selection of the immutable result version and recipient, without another routine authentication step unless current policy requires it. That releases this chosen effect; it does not widen the assistant's continuing grant or every other saved copy. Sensitive releases may require fresh authentication under a declared rule. This resolves a recommended interaction direction from note 28, but remains unaccepted and needs reader and enforcement evidence.

The full workflows are in [note 29](29-everyday-workflows.md), restrictions in [note 28](28-retained-output-restrictions.md), and uncertain-send behavior in [note 40](../../archive/proposals/40-crash-and-consumption-contract.md).
