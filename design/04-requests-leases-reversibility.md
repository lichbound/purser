# 04. Requests, leases, and reversibility

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A). Where this header conflicts with an inline **Proposed** label, the header wins.

## The starting rule

**Decided:** The user makes requests. The owner or operator must grant them, subject to the owner-only boundary below.

This is the right default. Applied to every action, it has three failure modes.

## Three failure modes of gating everything

1. **Availability becomes a dependency.** If approval is mandatory, an unreachable approver stops work: travel, after-hours, or an outage that takes down the approval path itself. Systems with no sanctioned emergency path tend to grow an unsanctioned one, such as a shared admin password.
2. **Volume destroys scrutiny.** If requests are frequent, approval becomes a reflex. The audit trail still looks like enforcement, which is worse than no gate because it implies assurance that isn't there. UAC is the reference case.
3. **The human ends up with less agency than the software.** An agent with a standing grant acts on its own. The person at the keyboard files a ticket. That is acceptable on a kiosk and unacceptable on a developer's machine.

## The refinement: gate only what can't be undone

**Decided** (2026-10-02). Because the base is atomic and the declaration is versioned, most changes can be genuinely reversed. So:

| Kind of action | What happens |
|---|---|
| **Reversible** | The user acts immediately, under a lease. The change is recorded with provenance and is time-boxed. It reverts automatically unless the owner's policy ratifies it. |
| **Irreversible** | A request is required. The owner grants reserved actions; the owner or operator grants other requests. |
| **Owner's dial** | The owner can shrink the reversible set toward zero. (Revised 2026-10-02: a kiosk is now its own designation, not just the far end of this dial. See note 12.) |

This keeps the decided rule intact for the cases where it matters, and removes it where rollback already protects the owner.

The design work then moves from the request flow to classification: what is actually irreversible, and how small can that set be made?

## Who decides

**Decided** (2026-10-02). Three separate decisions, three different deciders.

| Decision | When | Who decides |
|---|---|---|
| **Is this action lease-eligible?** | Ahead of time | The owner, by signing a declaration that names the reversible actions users may take. At runtime a deterministic check applies it. |
| **Does the change stick?** (ratification) | After the fact | The owner or operator, or a rule the owner signed. Otherwise the change reverts. |
| **May this irreversible thing happen?** (request) | Before the action | The owner for reserved actions; the owner or operator for other requests. |

### Owner only approvals

**Decided** (2026-10-02): ownership changes, owner and recovery key changes, disk-key changes, audit deletion and rollback destruction outside retention, retention-rule changes, trusted-time controls, firmware changes, and kiosk designation require the owner. An operator cannot be delegated approval of these actions. Registered recovery remains a separate route under note 03.

Routine pruning follows the owner-signed retention rule in group B. Changing that rule or deleting outside it requires the owner. The complete approval matrix, including still-proposed operator conditions, is in [note 16](../proposals/16-authority-matrix.md).

Rules that follow:

1. **Nobody grants a lease at the moment of action.** A lease is a standing pre-authorization. The runtime check is a lookup, with no judgment in it.
2. **The authority must not be arguable.** If the thing that decides can be persuaded, the boundary can be moved. So an agent never grants a lease and never grants a request.
3. **Authority does not flow upward.** An agent cannot hand a human authority the agent does not hold.
4. **If classifying an action takes judgment, it is not lease-eligible.** The system has to know mechanically that a change is reversible. Anything ambiguous becomes a request.
5. **Agents may advise.** Triage the request queue, summarize what a lease changed, flag something odd. A human or a signed rule then decides.
6. **An owner may delegate ratification to an agent, for reversible changes only.** The worst case is that a bad change stays until someone reverts it. Requests are never delegated to an agent.

## The shape of a grant

**Decided** (2026-10-02). Users and agents are granted rights the same way. Every grant has three bounds:

| Bound | Meaning |
|---|---|
| **Action type** | What kind of thing may be done |
| **Scope** | What it may be done to |
| **Time** | When the grant ends |

A lease is a grant of this shape. So is an agent's delegation (note 05).

## The complication: four kinds, not two

**Proposed.** Two things break the simple reversible / irreversible split.

- Local rollback does not undo anything that left the machine. A reverted file system doesn't recall a sent email or an exposed credential.
- Requests only work for rare events. Some irreversible things happen every day.

So the control depends on two questions: can it be undone, and how often does it happen?

| Category | Example | Fitting control |
|---|---|---|
| **Reversible** | Install a package, change a setting | Lease |
| **Irreversible and rare** | Destroy a key, transfer ownership | Request |
| **Irreversible and routine** | Reboot with unsaved work open, prune old history | A rule the owner signed, with bounds |
| **Leaves the versioned store** | Send data over the network, write to a USB stick | Scope and provenance |

The last category can't be gated by request, because nearly everything touches the network and the volume would recreate failure mode 2. The fitting control is scope: a process can only reach the destinations and data its grant names, and everything it sends is recorded with provenance. That is the capability model in note 05.

## Second draft of the irreversible set

**Proposed.** Revised 2026-10-02 after a first stress test. The first draft had twelve items in two groups. This one has sixteen in three.

**A. Irreversible and rare (request required)**

**Decided** (2026-10-02): Matt reviewed these eight and considers the group comprehensive.

1. Destroying or replacing the owner's key material
2. Transferring ownership
3. Deleting or truncating the audit record, outside the retention rule
4. Discarding rollback history, outside the retention rule
5. Destroying data outside the versioned store: secure erase, reformatting, repartitioning
6. Re-keying or destroying disk encryption keys
7. Changing state held in hardware: firmware, the boot chain, the security chip, peripheral firmware
8. Changing authority itself: a grant that outlives the lease that created it, widening the lease-eligible set, adding an operator, setting the clock back

**B. Irreversible and routine (signed rule)**

9. Pruning rollback history and audit records on a retention schedule
10. Ending running work: reboot, logout, session expiry, killing a process with unsaved state
11. One-way data migration by an app update (see "the weak point" below)

**C. Leaves the versioned store (scope and provenance)**

12. Sending data off the machine, including to network shares and cloud sync
13. Writing to storage the system doesn't version, such as removable media
14. Committing to something with an outside party: purchases, published commits, license activations, API calls with side effects
15. Disclosure: releasing a credential or secret to a process. Once read, it is known.
16. Driving physical devices: printing, actuators

## What the stress test found

**Proposed.**

1. **Only group A has to be small.** Requests are the control that fails under volume, and only group A generates requests. Group A held at eight items, and every one is rare in ordinary use. On that measure the hypothesis survives its first test.
2. **Requests were being used for routine things.** Pruning history and rebooting are irreversible and unavoidable. They need a third control: a rule the owner signs in advance, with bounds (keep 30 days; give ten minutes' warning before a reboot).
3. **A lease must not be able to change the rules about leases.** Item 8 was too narrow. Any change to authority can be used to reach something irreversible while it is live, even though the change itself can be reverted.
4. **The real boundary is where the state lives.** "Reversible" means "the state lands in the versioned store." Removable media, network shares, and hardware-held state are all outside it.
5. **Reversibility depends on the action and where its state lands, not on action type alone.** That puts pressure on granting by action type. The deterministic check has to know where state will land.
6. **Running leased software has effects the lease can't undo.** An installed tool can be removed. What it sent or read while it ran cannot. Leased software is bounded by its grants, not by the lease.

**Proposed review note — 2026-10-03:** the first paper test did not establish group A's volume for a real update profile. A7 includes boot-chain state, so [note 25](../archive/proposals/25-updates-and-rollback.md) now requires explicit component classification and recommends owner review for protected boot-path candidates. Routine update convenience cannot silently narrow the accepted reserved list.

## The weak point: migration and destructive revert

**Open, and the strongest challenge to the lease model so far.**

An app update often converts the user's data to a new format. After that:

- Revert the app but keep the data, and the old app may not be able to read it.
- Revert the app and the data together, and the user loses everything done since the update.

So "install a package" is not always reversible in practice, and an automatic revert when a lease expires can itself destroy work.

Possible directions, none decided:

- Snapshot an app's data whenever the app changes, and make revert a choice shown to the user when data has changed since.
- Require apps to declare one-way migrations, and treat those updates as not lease-eligible.
- Never revert automatically once new data has been written. Flag it for ratification instead.

### Three kinds of app state

**Raised by Matt** (2026-10-02): should supporting files such as caches be distinguished from user data such as a mail archive or a database? **Decided** (2026-10-02): yes. App state is split three ways, and the distinction removes most of the problem.

| Kind | Examples | On revert | Versioned? |
|---|---|---|---|
| **Cache** | Thumbnails, search indexes, history caches, anything rebuilt from elsewhere | Discarded and rebuilt | No |
| **Settings** | Preferences, layout, app configuration | Reverted along with the app | Yes. Small. |
| **User data** | Documents, a mail archive, a database of the user's records | Never reverted automatically | Yes |

A mail client shows the difference. An offline copy of a server mailbox (.ost) is cache: it can be rebuilt. A local archive (.pst) is user data: it exists nowhere else.

With this split:

- Cache and settings revert cleanly. The migration problem only applies to user data.
- Caches are often the largest part of an app's folder, and they are not snapshotted at all.
- Classification is mechanical. The platform gives each app three separate locations and the check looks at which one a file is in.

**Proposed evidence limit:** the locations make storage treatment mechanical, but do not prove that an app classified its contents honestly. Unique work can be mislabeled as cache or settings. G11 and [note 26](../archive/proposals/26-storage-pressure-and-backup.md) state that limit and keep trusted saves in user-data storage.

### The rule for user data

**Decided** (2026-10-02).

1. Before an app update touches user data, the system keeps the pre-update version.
2. Once new user data has been written, the change is never reverted automatically. It is flagged for ratification.
3. If the owner declines, the user chooses: keep the new version, or return to the pre-update copy and lose what was done since.
4. The pre-update copy is kept for the retention window, then pruned by the signed rule (group B).

### What a lease expiry reverts

Corrected 2026-10-02. An earlier version of this section said the app reverts at expiry while its user data stays behind. That contradicted rule 2 above, which says the change is not reverted automatically once new user data exists. Rule 2 is the decided one. The worked example (note 11, finding F6) showed what the wrong version leads to: data left with nothing able to open it.

| The lease produced | At expiry, if nobody ratified |
|---|---|
| No user data | The change reverts: system state, the app, its settings. Cache is discarded. |
| New user data | Nothing reverts. The lease becomes **held**. See below. |

### Held leases

**Decided** (2026-10-02). Answers finding F6.

A lease that has produced user data and reaches expiry without review is held. Silence is never treated as a decision to remove something a person's work depends on.

| While held | |
|---|---|
| The app | Keeps working with access that remains valid; holding does not extend a grant |
| Background authority | Retains its own expiry and revocation conditions. Authority bounded by the original lease deadline ends at that deadline, even if the app is held. |
| New access | None. No broad delegations while held. |
| Updates | Still applied, from the same signed source. An unpatched app is worse than an unreviewed one. |
| Visibility | The user sees that it is pending review. The operator, then the owner, are reminded on a schedule. |

**Decided clarification** (2026-10-02, Matt): preserve the app and its data while allowing background authority to expire. A held lease does not renew a delegation. The rationale and examples are in [note 17](../proposals/17-delegation-lifetimes.md).

Ending a held lease takes a decision:

- **Ratify.** It becomes part of the declaration.
- **Decline.** The app is removed after a notice period, so the user can get their work out. The data itself is never deleted.
- **Decline immediately.** Allowed, for a program that turns out to be harmful. It is recorded with a reason. The data stays and can be opened again if the app is later approved.

The owner can also set a rule that ratifies a category on silence, for example "catalogue apps are kept unless declined." That is a signed rule (group B).

#### Timing and updates

**Decided** (2026-10-02, findings F5 and F9).

- A revert or a decline takes effect when the session ends, with notice beforehand. It does not pull an app out from under someone using it.
- An update to an app that is under a lease joins the same lease. It does not extend it.

**Proposed operational precision:** record a `revert pending` state when an unreviewed lease reaches its deadline without user data but removal awaits the session boundary. If user data is written before that automatic removal, promote the lease to held before reverting. Neither pending removal nor ratification rewrites an old background grant's expiry. An explicit decline still removes the app at its authorized boundary while retaining data. [Note 39](../proposals/39-authority-state-transitions.md) separates these installed-state transitions from working authority and specifies separate issuance under any prior post-ratification rule.

#### What this costs

Most apps write user data almost at once. So most app leases will end up held, not reverted. "Reverts unless ratified" then applies mainly to changes that carry no user data: system settings, tools, packages.

That is acceptable for two reasons. The app was lease-eligible only because the owner's declaration already allowed that kind of install. And under the app model (note 12) an unreviewed app can reach only its own storage and what the person hands it, so the harm from neglect is bounded.

A growing pile of held leases is a signal that the owner's rules are wrong: either too much is lease-eligible, or a category should be ratified on silence.

On a personal machine none of this appears. The owner's standing rule ratifies their own changes.

### On snapshot size

A snapshot on a copy-on-write file system initially shares data blocks, with a metadata cost. Its later cost depends on divergence and pinned versions. So compression is not the main lever. A migration that rewrites a 20 GB archive may require roughly another archive's worth of allocation while the prior version is retained. [Note 26](../archive/proposals/26-storage-pressure-and-backup.md) proposes conservative reservations and refusal of new allocations before preservation promises are broken.

### The unsafe direction

**Decided** (2026-10-02).

Mislabeling has unequal costs. User data filed as cache gets destroyed. Cache filed as user data only wastes storage. So the default for anything unclassified is user data, and cache is something an app has to opt into.

## Open

[Note 25](../archive/proposals/25-updates-and-rollback.md) proposes update and migration transactions. [Note 26](../archive/proposals/26-storage-pressure-and-backup.md) proposes allocation and pruning rules, while acknowledging that the system cannot infer semantic cache honesty from file contents. These are recommended answers to several questions below, not accepted implementation guarantees.

- ~~What does "time-bound" mean for a human's everyday rights?~~ Answered 2026-10-02: the session is the term. See note 08.
- What is the list of action types? Grants are written in terms of it, so it becomes part of the platform contract (note 01).
- Is the second draft complete? What's missing?
- What stops an app from filing user data as cache? The safe default helps only for apps that don't classify at all.
- Who chooses the retention window for pre-update copies, and what happens when a large archive makes it expensive?
- Does data that lives on a server, with only a local copy, count as cache?
- What happens when storage fills before the retention rule allows pruning?
- What scope does leased software run with before it is ratified?
- How long is a lease? Until reboot, until a fixed time, until the next sync with the owner's policy?
- What does the user see when a lease expires and their change reverts?
- Is there an emergency path for irreversible actions when no approver is reachable? If yes, can the owner disable it? If no, see failure mode 1.
- Can the system classify actions automatically, or does every app have to declare which of its operations are irreversible?
