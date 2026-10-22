# 54. Several sessions, suspend, and restored memory

> **Suitability review 2026-10-21:** Low immediate fit: OS sessions and restored memory. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Lock preserves a session; logout and shutdown end it; maximum age and fresh-authentication suspension are accepted in note 08. This packet recommends the remaining session and resume mechanics. It selects no hibernation format, kernel mechanism, or authenticator.

## Same human, distinct session authority

Give each authenticated session a protected identity, activation facts, start/age, and current state. A local session and a remote session for Alice are distinct authority contexts even though both belong to the same user principal.

Alice picking a file in session S1 gives access to the intended recipient context in S1. It does not populate every app instance or session logged in as Alice. S2 can make its own genuine selection under current policy. It cannot clone S1's receipt, challenge, session-only handle, or provenance.

Ending S1 invalidates S1-derived rights. S2's independently valid rights can continue. A deliberate “sign out everywhere” action ends all relevant sessions and is distinct from closing one. Revoking a common upstream entitlement affects every dependent session/grant. No session can borrow another session's fresh authentication just by sharing the user name.

Standing background authority is separate again. Logout of S1 does not revoke an explicitly independent backup entitlement; it ends S1-dependent rights. The existing continuation rule supplies the backup's finite authority, scope, keys, and pools. A new S2 login does not renew that job, restore an expired delegation, or refund an uncertain send.

If policy imposes a limit spanning sessions or task issuance, it uses the stable policy basis rather than a newly assigned session ID. A maximum **per-session** age also must not be described as an overall limit on how long an account can stay active through genuinely new authentications. These are different policies; no aggregate session-duration default is selected here.

## Presence and interface consent are attached to the actual interface

An authenticated remote Alice session is not proof that Alice is physically present at a microphone beside local user Bob. Owner approval, current interface consent, source object, intended recipient, and input-origin requirements still apply to that actual camera, microphone, display, input, or clipboard route.

Switching the console to another user suspends or ends interface grants whose consent depends on the former user's active interface. It must not leave a hidden capture path into the next user's screen. A remote session's own virtual display is a different object from the local console display.

The exact treatment of simultaneous people, multiple physical displays, and shared audio remains open. The platform must describe its consent subject and source scope rather than infer “the person present” from whichever account is logged in somewhere. Kiosk designation retains its accepted guards; the absence of a user principal is not evidence that no human is physically nearby.

Remote input remains remote-origin input unless a separately trusted human-confirmation protocol supplies the required evidence. A remote-control service cannot turn its injected clicks into local owner confirmation. Note 30 states that boundary; note 52 adds output restrictions to any capture route.

## Recommended power-state behavior

| Event | Proposed session treatment | Authority requirement |
|---|---|---|
| Lock | Accepted: keep session open | Suspend operations requiring fresh authentication; other work retains its own bounds |
| Suspend with verified continuity | Preserve session, resume locked | Reconcile elapsed deadlines, maximum session age, current dependencies, and key access before affected work resumes |
| Hibernate with verified continuity | Preserve logical session, resume locked | Protected resume must establish the same conditions; saved memory is not an authority snapshot |
| Unverified restore or continuity failure | End the old interactive session; require fresh activation | Do not use restored receipts, handles, counters, or grants as current authority |
| Logout or shutdown | Accepted: end session | Session-derived rights end; only independently authorized background work can act afterward |

“Verified continuity” is a requirement, not an implemented feature. It includes authority epoch/state continuity, program/context binding, trusted time for the relevant bounds, and protection of the resume path. A platform label such as sleep or hibernate does not establish any of these facts.

Physical absence of power is also a time-evidence issue. A duration cannot be counted as zero merely because a runtime counter stopped. Note 23 distinguishes a valid boot-relative counter from uncertain elapsed absence. If maximum session age is configured and cannot be shown unexpired, do not activate that session's affected rights. Where no such time bound applies, lack of UTC alone need not block unrelated authority that remains provably valid.

## Resume before untrusted continuation

The trusted resume path must reconcile current state before a restored worker gets an effect route. Asking the application to recheck its grants after it has resumed with raw file/network access would leave the important gap open.

For example, a hibernated worker contains a queued send, an old ALLOW response, and a one-use owner challenge. On resume:

1. The old ALLOW response supplies no execution permission.
2. A challenge must still meet its exact effect, session, epoch, freshness, and one-use conditions; restored memory cannot reset consumption.
3. A send needs current scope/dependencies and the same shared ledger. A prior uncertain attempt remains held or consumed under note 40.
4. Restoring an old file version or app image does not restore current authority records.
5. Remote work already dispatched remains subject to note 50's outside-service limits.

An old session may survive as a logical session only when those checks establish it is still valid. Unlock can supply new authentication evidence. It cannot repair an expired session, a revoked grant, missing currentness, or spent budget by relabelling the old state.

## Keys and usability still need a concrete profile

Resuming locked does not prove that plaintext or decryption keys disappeared. An approved background job may deliberately retain scoped access, and restored memory itself needs protection. Notes 22 and 30 distinguish authority suspension from data-at-rest confidentiality.

A stricter mode could stop background data access and discard its working keys, but it would change the backup/render behavior promised to the person. Choose and show that profile explicitly. This packet does not claim universal memory erasure or offline hardware protection.

Paper cases to check are S1 logout with S2 continuing, replaying S1's picker in S2, switching console users during capture, hibernating past a task deadline, and restoring memory containing a consumed approval. None has been executed. Actual resume isolation, elapsed-time evidence, key policy, and user comprehension remain untested.
