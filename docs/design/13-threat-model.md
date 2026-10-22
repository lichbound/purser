# 13. Threat model

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted as a working document (Batch A, D11). Where this header conflicts with an inline **Proposed** label, the header wins.

Second item in the design packet suggested by the assessment (note 10). It states what the design promises against each kind of adversary, using only what is in notes 02 to 12, and lists the gaps that writing it exposed.

Threat promises and possible answers in this note are **Proposed**, except for the explicitly marked G1 authority decision below. Newer packets develop enforcement requirements and tests; they do not demonstrate these promises. The gap table preserves earlier possible answers, with current refinements below.

## What a promise means

Each promise is one of five kinds. They are not interchangeable, and earlier notes sometimes blurred them.

| Kind | Meaning |
|---|---|
| **Prevent** | The adversary cannot do it at all |
| **Limit** | The adversary can do it only within a stated bound |
| **Detect** | It can happen, and there is a record that it did |
| **Recover** | It can happen, and it can be undone |
| **Attribute** | It can happen, and the record says who did it |

## What is being protected

| # | Asset |
|---|---|
| 1 | User data: that others can't read it, can't change it, and that it stays available |
| 2 | The owner's authority: the owner's key and the signed declaration |
| 3 | The record: provenance stamps and the audit trail |
| 4 | The person's presence: camera, microphone, screen, input, clipboard |
| 5 | Secrets held on the machine: credentials, account access |
| 6 | Work in progress and the machine's availability |

## What has to be trusted

If any of these is compromised, the promises below do not hold. Nothing in the design checks them from above.

| Trusted part | Trusted for |
|---|---|
| Hardware and the security chip | Holding the owner's key; isolating programs from each other |
| Firmware and the boot chain | Starting the real system |
| The system core | Enforcing handles, attaching identity to requests, keeping the record |
| The system surfaces | File picker, confirmations, clipboard, window system (note 12) |
| The source of system updates | Not shipping a malicious core |
| Each delegation-enforcing service | Its own resources only (note 05, S1 to S7) |
| A recovery holder, if invited | Not taking ownership (note 03) |

## Adversaries and promises

### Software

| Adversary | Starts with | Promise | By what | Not promised |
|---|---|---|---|---|
| **Malicious app**, installed under a lease | Its own storage; files the person picks; narrow network access | **Prevent** reaching user data it wasn't handed. **Recover**: remove it, undo its changes. **Attribute**. | App model (note 12); stamps | What it does with a file the person handed it. What it shows the person to trick them. |
| **Program with a broad delegation**, gone bad | Its delegated scope | **Limit** to that scope. **Detect**. Revocable. | Delegation (note 12) | Misuse inside the scope |
| **Agent following injected instructions** | Its delegation | **Limit** current access and dispatches to its delegation. **Prevent** self-widening or completing reserved human actions. **Recover** eligible local changes as a set. | Never-list and current enforcement (note 05) | Misuse of a named destination; harmful effects inside scope; later disclosure of retained copies unless G12's stronger boundary is established. |
| **Malicious code in a live session** trying to act as the person | Whatever the app it arrived in has | **Prevent** faking a confirmation or a fresh authentication. **Prevent** reading the screen or input of other programs. | Trusted confirmation path (note 03); human interface grants (note 12) | Persuading the person to grant it something |
| **Compromised or lying service** | Its own resources; every caller's requests | **Limit** to its own resources. **Detect**, partly. | S2, S6, S7 (note 05) | Honest records from the service's half. Misuse of its own resource for any caller. |

### People with a role

| Adversary | Starts with | Promise | By what | Not promised |
|---|---|---|---|---|
| **Compromised operator** | The operator grant | **Limit** to that grant: it cannot expand it. **Attribute**: the owner sees every action. **Recover** pushed changes while history is intact. **Prevent** watching the user within the trusted core. | Notes 02, 03, 12, 16 | Owner-only deletion approval is now decided. Operator-envelope enforcement remains proposed; a malicious core can defeat the record. |
| **Owner acting against the user** | Full authority over system state | Within a trusted enforcement base: **Prevent** silent policy grants for camera, microphone, screen, input. **Detect** access to user space and to the audit record. | Limits on the owner (note 02) | The owner reading work data openly. Protection after the owner replaces the enforcing core or firmware is not established; see G8. |
| **User acting against the owner** | Their own session | **Limit** to what the declaration allows. **Attribute** changes. | Leases, requests, stamps | Stopping a user from handing a file to a program that can send it out. Picking is granting. |
| **Someone with the owner's key** | Everything | Nothing. They are the owner. | | The recovery path may let the real owner take it back. |
| **Compromised recovery holder** | A registered recovery route, possibly copied secret material | **Detect** canonical recovery. **Limit** by a waiting period only if an indispensable gate enforces it. | Notes 03 and 22 | Offline use of sufficient copied secrets; a delay the holder can bypass; protection if the owner cannot respond. See G10. |

### Physical

| Adversary | Starts with | Promise | By what | Not promised |
|---|---|---|---|---|
| **Thief, machine off** | Hardware and encrypted storage | **Prevent** reading data under the chosen boot/key policy. | Key isolation and recovery design (notes 08 and 22) | Getting the machine back; hardware compromise; copied sufficient recovery secrets |
| **Thief, machine logged out but running** | Hardware; possible approved background jobs | Ended session authority cannot be reused. Data exposure is limited by the background key domains still released. | Notes 17 and 22 | A blanket claim that all decryption material vanished. See G9. |
| **Thief, machine locked** | The hardware, session still open | **Prevent** new authority that needs fresh authentication. **Limit** exposure by maximum session age. | Note 08 | See gap G2. Keys are live while the session is open. |
| **Someone at an unlocked machine** | The live session | **Prevent** request-list actions. | Fresh authentication | See gap G3. They can do anything the user can do as a tool, and may be able to approve broad delegations. |
| **Malicious peripheral** | A port | Nothing stated. | | See gap G4. |

### Supply and recovery

| Adversary | Starts with | Promise | By what | Not promised |
|---|---|---|---|---|
| **Compromised system update** | The update channel | **Attribute**. **Recover** by rolling back, if the mechanism survived. The owner controls when updates apply. | Versioned base (note 01) | Prevention. A malicious core can do anything, including destroying history. See gap G5. |
| **Hardware failure** | | **Recover** ownership and data access if a recovery path was set up. | Note 03 | Recovery of the data itself. See gap G7. |
| **Lost recovery material and a dead chip, no holder** | | Nothing. Ownership and data are gone. | | |
| **Tampering with the record** on a compromised machine | The system core | **Detect** alteration of what was recorded, up to the last copy sent off the machine. | Chained records (note 09) | Detecting what was never recorded |

## Explicitly out of scope

- Prevention of every resource-exhaustion attack. Note 26 proposes bounded storage admission, but does not establish general CPU, memory, or device availability.
- Tracking which data ended up in which file (note 09).
- What happens to data after it leaves the machine.
- The honesty of a remote service once a request reaches it.
- People in front of a kiosk's camera. That is a matter for the place, not the machine.

## Gaps found

| # | Gap | Why it matters | Possible answer |
|---|---|---|---|
| G1 | The request rule says "the owner or operator grants." That lets a compromised operator approve destroying rollback history or truncating the audit record, then act unrecorded. For anyone managing many machines for others, this is the main risk. | An attacker with operator access can cover their tracks and remove the way back. | Split the request list. Keys, ownership, audit truncation, discarding history, and changes to operators are owner-only. An operator can approve the rest. |
| G2 | Lock keeps the session open, so data keys stay live on a locked, stolen machine. | The promise for a locked machine is weaker than for one that is off. | While locked, drop keys for user data that no running work has open. Costly to build; may belong to a later stage. |
| G3 | On a personal machine a broad delegation needs "a confirmation." It isn't stated whether that needs fresh authentication. | Someone at an unlocked machine could grant a program the whole home folder or the camera. | Broad delegations need fresh authentication, like request-list actions. They are rare by design, so the cost is small. |
| G4 | Nothing covers peripherals. A device that claims to be a keyboard is the person as far as the system knows, and "picking is granting" trusts input. | Injected input can approve anything short of fresh authentication. | A new input device is not trusted until the person accepts it using a device already trusted. Direct memory access by devices is a hardware matter and belongs to the trusted base. |
| G5 | Whoever ships system updates can replace the system core. Note 02 says an operator is absent unless invited, but this party is always there. | The owner's authority rests on a party the notes don't name. | Name it: the update source is an operator with one grant (propose base updates), chosen by the owner, replaceable, and held to the same visibility as any operator. It still has to be trusted. |
| G6 | Grants, sessions, and leases all depend on time. Setting the clock back is on the request list, but nothing says where trusted time comes from. | A machine with a wrong clock has wrong expiries. | Time comes from the security chip or a signed source. If neither is available, expiries are treated as passed. |
| G7 | Rollback history lives on the same disk as the data. It is not a backup. | A reader could take "nothing is ever lost" from the notes. A dead disk loses everything. | Say so plainly. Backup is a service holding a broad delegation, not something the design provides. |
| G8 | Owner/user consent is enforced by a core and firmware the owner can authorize changing. A hostile owner could replace the checks themselves. | The decided consent mechanism does not establish prevention against an owner controlling the enforcement base. | Scope the guarantee to a trusted enforcement base. A stronger guarantee would require an independent trust boundary and reconsidering what the owner may replace. |
| G9 | Approved background work may read encrypted user data after logout. Ending the session does not imply that every data key can be discarded. | The earlier logged-out theft promise confused ended authority with cryptographic unavailability. | Separate interactive and background key domains; disclose which remain usable. Power-off, logout, and approved unattended boot are different key-release states. Note 22 proposes the boundary. |
| G10 | Sufficient copied recovery material can be used outside the canonical ceremony; a holder with all necessary secrets can bypass a software waiting period. | "Recovery is always recorded" and "a waiting period can be enforced" do not follow from ordinary offline escrow. | Record canonical recovery, distinguish offline exposure, and use an indispensable independent gate where a delay is required. Note 22 leaves the stronger audit goal unresolved. |
| G11 | An app can misclassify unique work as cache or settings even though unclassified storage defaults to user data. | Mechanical storage classes do not establish rebuildability or the semantic safety of reverting their contents. | Enforce separate namespaces and trusted user-data saves; state the remaining classification trust. Restricted cache constructions or more retained output are possible stronger directions. Note 26. |
| G12 | A private-data grant ends, but copied data remains in an app store, helper, or guest; a later looser output grant may disclose it. | Checking only simultaneous grants does not establish lifetime confidentiality or prevent data laundering through a new object. | Investigate a confined private-task domain whose output ceiling persists across expiry, stores, transfer, and restart. Until then, claim current-access bounds only. Note 28. |
| G13 | An old self-contained backup cannot prove current revocation/consumption state after the original currentness anchor is lost. Disconnected restores may fork authority. | An intact signature is not proof of the newest ownership line, and offline recovery cannot silently retain global uniqueness. | Suspend restored autonomous authority, establish a new epoch, and distinguish a local restore from continuity proven through an independent checkpoint/gate. Strong global uniqueness needs additional trust and availability. Note 33. |
| G14 | A delegated worker inside a mixed app can use genuine manual handles or another context's broader routes if they remain reachable. | An authentic pick proves authorization to the tool, not that a later assistant action stayed within its separate delegation or was chosen by the human. | Bind authority to protected execution contexts, isolate narrower workers, and mediate deliberate transfers. State the limit on detecting semantic human intent. Note 41. |

## Current follow through

**Proposed assessment** (2026-10-02): G1 now has an accepted owner-only boundary and a specified operator-envelope recommendation in note 18. G3 has a concrete recommended fresh-authentication rule. The service handoff and cancellation requirements have a protocol in note 19 and test stimuli in note 20. Their status is specified, not demonstrated.

G8 is a new limit exposed by evaluating the concept as a whole. The recommended claim is that the trusted system refuses silent owner policy grants over human interface objects. It cannot guarantee the same protection after its enforcing core or firmware is replaced with hostile code. This narrows the security promise without changing the decided requirement that the normal grant flow needs the user's consent.

G6 now has [a proposed time contract](../../archive/proposals/23-trusted-time.md): uncertainty pauses affected permissions, elapsed deadlines include absence, and clock corrections cannot revive invalidated grants. This supersedes its earlier whole-machine expiry fallback. Sources, durability, and hardware behavior still need concrete mechanisms and evidence.

[The recovery proposal](../proposals/22-keys-and-recovery.md) develops G7 and adds G9 and G10. It separates recovery of authority, recovery of decryption access, and recovery of actual data. [Note 25](../proposals/25-updates-and-rollback.md) develops G5: name the supplier, verify distribution, and keep installation authority separate; a malicious admitted core remains trusted-base failure. [Note 26](../proposals/26-storage-pressure-and-backup.md) develops G7's storage and backup consequences and adds G11. G2 and G4 still require further work.

[Note 30](../proposals/30-trusted-input-and-lock.md) now develops G2 and G4, with explicit input and hardware assumptions. [Note 27](../proposals/27-compatibility-and-escape-routes.md) records host bridges that must preserve enforcement. G12 is the new high-priority counterexample in [note 28](../proposals/28-retained-output-restrictions.md). [The ordinary workflows](../proposals/29-everyday-workflows.md) test how these bounds can be communicated without routine permission overload.

[Note 33](../../archive/proposals/33-authority-state-and-freshness.md) develops G13: an offline restore may be a useful local recovery without proving globally current authority. [Note 31](../../archive/proposals/31-adversarial-paper-traces.md) supplies falsifiers for the major contracts, and [note 32](../../archive/proposals/32-action-vocabulary.md) makes their operations and destination precision explicit.

[Note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) develops G14. Software cannot forge a human authorization route, but a tool's valid access is not a proof of human intent for every later action. A separate narrow task claim requires isolation from the tool's broader authority.

## The four that matter most

**Decided update** (2026-10-02): Matt reserved ownership, keys, audit/rollback deletion outside retention, retention changes, trusted time, firmware, and kiosk designation to the owner. Operators cannot be delegated approval of these actions. This answers the history-destruction approval problem in G1. The table above preserves the gap as originally found; [note 16](../../archive/proposals/16-authority-matrix.md) records the accepted boundary and the remaining proposed operator rules. Enforcement remains unproven.

1. **G1.** It makes a compromised operator much more dangerous than the design intends.
2. **G5.** "The owner holds break-authority" rests on an unnamed party.
3. **G3.** A cheap fix for a real hole.
4. **G4.** The design leans heavily on trusted input and says nothing about where input comes from.
