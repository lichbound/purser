# 08. Sessions

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A). Where this header conflicts with an inline **Proposed** label, the header wins.

## What a session is

**Decided** (2026-10-02). A user's rights are tied to an authenticated session. Outside one, the user's grants are not live.

This answers the open question from note 04 about what "time-bound" means for a human: the session is the term. Re-authenticating is the renewal, so there is no stream of renewal requests.

It also gives provenance a root. Every chain of actions by a human traces back to an authentication event.

## When a session ends

**Decided** (2026-10-02).

| Event | Session |
|---|---|
| Lock | Stays open |
| Log out | Ends |
| Shut down | Ends |

Consequence: work started in a session keeps running while the screen is locked. A long build or render does not need to be handed off just because the user walked away.

## Keeping the time bound real

People lock and rarely log out, so without further rules a session could last weeks and the time bound would mean nothing. Two rules address that.

**Decided** (2026-10-02).

1. **Maximum session age.** The owner, or an operator the owner has delegated this to, can set a maximum session length. When it runs out, the session ends as if the user had logged out.
2. **Lock suspends some authority.** Running work continues while locked. Anything that needs fresh authentication waits for unlock.

## Authentication activates; it does not authorize

**Proposed.** There is no separate authorization step at login. Authorization was granted ahead of time in the declaration (note 04). Authenticating makes the user's existing grants live.

**Proposed.** Properties of the session can be inputs to the deterministic check:

- How the user authenticated (a hardware key could activate more grants than a password)
- How recently (a request for something irreversible could demand fresh authentication)

## Outside a session, only agents act

**Decided** (2026-10-02). Agents can operate outside sessions, within their grants.

If a user's grants are live only during a session, then anything that acts for the user when no session exists must be an agent holding an explicit delegation: action type, scope, expiry (note 05).

That covers backup, mail sync, scheduled scripts, and any job meant to survive logout. There is no standing "runs as this user" authority.

## What this does and doesn't protect against

| Threat | Does session binding help? |
|---|---|
| Software persisting with the user's authority after logout | Yes |
| Use of the user's authority when the user isn't present | Yes, after logout. Not while locked. |
| Access to data at rest | Depends on key release policy. Approved background jobs may retain scoped decryption access after logout; see G9 in note 13. |
| Malware running inside a live session | No. Scoped grants handle that (note 05). |

The security gain is moderate. The larger gain is to the model: it removes standing user authority as a concept.

## Open

- Which action types are suspended while locked? "Anything needing fresh authentication" needs a concrete list.
- What is the default maximum session age on a personal machine? (Suggested: none.)
- Sleep and hibernate: same as lock, or same as shutdown?
- Several sessions at once for the same user (local and remote): one set of grants, or one per session?
- A job that should survive logout: how does the user hand it off as a delegation, and is that a lease-eligible action or a request?
- Who are the agents that run before any user has ever logged in (updates, the operator's tools), and who is their delegator?

Proposed answers for session survival and standing-entitlement dependencies are in [note 17](../../archive/proposals/17-delegation-lifetimes.md). The concrete proposed lock and fresh-authentication checks are in [note 18](../../archive/proposals/18-policy-evaluation-contract.md). Neither turns an ended session handle into background authority.

[Note 22](../proposals/22-keys-and-recovery.md) separates interactive and background data access. Logout ends session authority; it cannot promise that all data keys disappear while an explicitly approved backup still needs to read data. [Note 23](../../archive/proposals/23-trusted-time.md) proposes elapsed-time deadlines, affected-permission pauses during clock uncertainty, and protection against expiry resurrection after rollback. Sleep and hibernate policy remains open.

[Note 54](../proposals/54-sessions-and-resume.md) recommends distinct session contexts and preserving suspend/hibernate sessions only through verified continuity, resuming locked. It requires current authority checks before restored workers regain effect routes. This is a proposed answer, not an accepted power-state rule or tested resume mechanism.
