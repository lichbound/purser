# 12. Ordinary apps

Answers finding F2 from the worked example (note 11): the design had a model for agents and none for ordinary apps.

**Decided** (2026-10-02): the model in this note (the distinction, the four rules, and what it unifies). The section on broad delegations and the items under Open are still **Proposed**.

## The problem

If an app runs with all of its user's rights, then every app can reach everything the user can. That is ambient authority, which the design rejected for agents (note 05). Most software on a machine is ordinary apps, so leaving them out leaves most of the machine uncovered.

Making every app a full agent doesn't fit either. An agent has an expiry and must never act as a human (note 05, item 6). But a person typing in a word processor is the person acting. The app is their tool.

## The distinction that matters

> Who chose the target: the person, or the software?

- When **the person** picks the file, the folder, or the recipient, the app is a tool carrying out their choice.
- When **the software** picks, it is acting on its own judgment. That is what an agent is.

The system can tell these apart mechanically, because it knows whether access came from a person's action on a system surface or from a standing grant.

**Proposed precision:** this identifies the authorization route, not every later computation's semantic motive. A picked file does not prove the person chose each byte written by the tool. A delegated worker must be isolated from unrelated manual permissions if its narrower task scope is to hold. [Note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) develops the execution-context boundary and G14's mixed-authority counterexample.

## Four rules

1. **A program starts with its own storage and nothing else.** Its cache, settings, and user-data locations (note 04).
2. **Picking is granting.** When the person chooses something through a system surface (file picker, drag and drop, paste, share, "open with"), the program gets access to that one thing. There is no separate permission prompt, because the action the person was already doing carries the authority.
3. **Anything a program can reach without the person picking it is a delegation.** It has the same shape as an agent's (action type, scope, expiry), is visible and revocable, and is bound by the same never-list (note 05).
4. **Picked access lasts for the session.** A program can ask to keep it, for "recent files" and the like. Kept access is listed, revocable, and lapses if unused.

**Proposed precision:** "own storage" is scoped to the app identity and user/data context, not every user's data for an installed package. Background access remains a separate valid grant. [Note 35](../proposals/35-program-identity-and-app-storage.md) develops storage domains, identity continuity, scripts, and nested resources such as browser sites.

## What this unifies

There is no third kind of thing between app and agent. The difference is per access, not per program:

| Access came from | The program is acting as | Recorded as |
|---|---|---|
| The person picking it | A tool | The person, through this program |
| A standing delegation | An agent, to that extent | This program, under this delegation, for the person |

A text editor holds no delegations and is purely a tool. A backup program holds one large delegation and is an agent. A mail client is a tool when the person writes a message and an agent when it fetches mail in the background.

This also settles what a provenance stamp contains (finding F4): the principal and the program, plus the delegation when there is one.

## Against the collapse rule

On a personal machine, rule 2 is invisible. A file picker looks like a file picker. The only visible moments are delegations, which note 02 already puts outside the collapse rule.

## Prior art

The idea that picking a file grants access to it is established: the "powerbox" in capability research, sandboxed apps on macOS, document pickers on iOS and Android, and desktop portals for sandboxed Linux apps. What is different here is rule 3: everything that is not picked falls under the same delegation model as agents, instead of a separate list of app permissions.

## Costs

| Cost | Detail |
|---|---|
| **Broad tools need broad delegations.** | A terminal, a file manager, a code editor, a backup program. Each needs a standing delegation over a large area. The model makes that visible; it doesn't make it go away. A terminal would most naturally be opened onto a folder, with that folder as its scope. |
| **Software must be written for it.** | A program that expects to see the whole file system won't work unmodified. It runs in the compatibility tier (note 01) with a private view, and files move in and out by the person picking them. |
| **The system surfaces must be trusted.** | The file picker, clipboard, drag and drop, and the window system become part of what everything rests on. A program that can fake the picker can grant itself anything. This is the trusted-base question from note 10. |
| **Picked data can still leak.** | A program with network access can upload a file the person handed it. Picking bounds what the program has. It does not control what the program does with it. |
| **Network access for tools.** | A browser needs to reach anywhere. Settled 2026-10-02 by narrowing note 05 item 7: open-ended outbound access is barred only in combination with a standing delegation over user data. |

## Broad delegations: request, grant, revoke

**Raised by Matt** (2026-10-02): handle broad delegations the way macOS handles privacy permissions (PPPC). Programs request access; the owner or operator grants it and can revoke it at will.

**Decided** (2026-10-02): adopt the flow, with the four changes below.

### What fits

| From PPPC | Why it fits here |
|---|---|
| A program asks; the owner or operator grants | This is the request rule already decided (note 04) |
| The owner can approve in advance, by policy, for a named program | That is a signed rule in the declaration |
| Grants are tied to the program's signed identity | A delegation needs to name which program holds it |
| One visible list, revocable at any time | Already required of every delegation |

### What to change

| PPPC weakness | Here |
|---|---|
| **Fixed, coarse categories.** "Full disk access" is all or nothing, so a backup tool and a terminal get the same grant. | A delegation names a scope: this folder, this device, this program. |
| **No expiry.** A grant lasts until someone remembers to remove it. | Delegations are time-bound (decided). To avoid nagging, a broad delegation lapses when unused instead of re-prompting on a schedule. |
| **Inheritance.** A terminal with full disk access gives it to everything run inside it. | Whatever a program starts gets at most the program's own scope, and can be given less. This limits the problem. It does not remove it. |
| **A check layered over open access.** Programs can otherwise reach everything, and a database lookup blocks some of it. This has been bypassed repeatedly, often by asking another program that holds the grant to do the work. | The aim is that a program without the grant has no handle to the thing at all. Unproven until built, and the "ask another program" route is the service-handoff problem in note 05. |

### Two tiers of delegation

This also answers most of finding F3 (note 11).

| Tier | Examples | How it is approved |
|---|---|---|
| **Narrow** | The program's own storage; named network destinations; running in the background on its own data | Covered by the lease when the program is installed. No one is asked. |
| **Broad** | User data the program didn't create; camera, microphone, screen; controlling other programs; a large area such as a whole home folder | A request. The owner or operator grants it, or has approved it in advance by signed rule. On a personal machine, a confirmation. |

Broad delegations have to be rare for this to work. If most programs need one, the request volume problem returns.

### What PPPC does that this design doesn't

On a managed Mac, the organization cannot silently grant camera, microphone, or screen recording. Only the person at the machine can approve those. That protects the user from the owner.

**Decided** (2026-10-02): this design does the same. Delegations for the camera, microphone, and screen need approval from the person present, even on a managed machine. The owner can forbid them. The owner cannot grant them silently.

This is the first limit on the owner (note 02). Without it the design would be a better tool for watching people than anything available today.

## Generalizing the limit: what needs the user's own grant

**Raised by Matt** (2026-10-02). Replace the list (camera, microphone, screen) with a principle: when the owner and the user are different people, a delegation over user space or human interface objects needs the user's grant as well as the owner's. A machine with no regular user could be designated a kiosk.

**Decided** (2026-10-02): the three levels and the kiosk designation with its three guards, as set out below. The two halves of the principle behave differently, which is why they get different levels.

### Human interface objects

Camera, microphone, screen contents, keyboard and pointer input, clipboard, and probably location. These observe the person or act as them.

Requiring the user's grant here works cleanly:

- The user can refuse or revoke at any time without breaking the machine's management.
- Remote support still works: the operator asks, the user accepts, which is how well-behaved remote support tools already behave.
- An operator can manage the machine without being able to watch the person using it.
- The class is mechanical: it is a list of device and input types.

### User space

This half has harder consequences on a managed machine.

| Consequence | Detail |
|---|---|
| **The owner's own tools can be refused.** | Backup, security monitoring, and search indexing all need to read user data. If the user must grant, the user can decline, and the owner has gaps it can't close. |
| **Revocation.** | If the user can revoke a security tool's access mid-day, the tool is at the user's mercy. If they can't, it wasn't a grant. |
| **The departed user.** | When someone leaves, their data stays and nobody can consent for them. The owner needs a way in, which then needs its own rules. |
| **Consent that can't be refused.** | If agreeing is a condition of using the machine, calling it a grant misdescribes it. The design's stated aim is to be honest about who is in charge (note 03). |

A way to keep the principle without those problems is to separate consent from notice:

| Level | Applies to | Guarantee to the user |
|---|---|---|
| **Owner alone** | System state | None needed |
| **Owner, with notice** | User space on a managed machine | Nothing is silent. The user can always see which of the owner's programs can reach their data. New access is announced. |
| **Owner and user both** | Human interface objects | The user grants and can revoke at any time |

**Decided** (2026-10-02): taking over a departed user's space is a recorded, request-list action, like recovery (note 03).

### Kiosk designation

A kiosk would be a declared property of the machine meaning "there is no user principal here." The owner is the only party whose grant is needed, including for the camera and screen. Headless servers fit the same designation.

The risk is that it becomes a loophole: an employer designates every laptop a kiosk to remove the protections. Guards:

1. **A kiosk has no user space.** No personal sessions and no persistent user data. A machine cannot be both.
2. **The designation is visible** to anyone using the machine.
3. **Changing the designation is a request-list action**, recorded, and switching to kiosk does not expose existing user data. **Decided** (2026-10-02): only the owner may approve the change; see [note 16](../../archive/proposals/16-authority-matrix.md).

This revises note 04, which called a kiosk just the far end of the owner's dial. It is now a designation with its own meaning.

## Effect on other findings

- **F3** (is delegating a group A action?) is mostly answered by the two tiers above: narrow delegations ride on the install lease, broad ones are requests.
- **F7** (do agent changes run under leases?) now applies to any program acting under a delegation.

## Open

[Note 19](../../archive/proposals/19-capabilities-and-service-commits.md) proposes explicit picker operations, object identity, link behavior, replacement handling, and scoped transfers. [Note 18](../../archive/proposals/18-policy-evaluation-contract.md) recommends fresh authentication for broad-grant approval. Kept-access lifetime and the precise narrow/broad boundary remain open.

[Note 42](../../archive/proposals/42-access-classes-and-composition.md) now recommends a mechanical boundary based on the authorization route and resource domain. A picked large folder can grant powerful session access; a small standing read outside the app's own domain is still broad. These refinements remain proposed.

- What does notice look like in practice, so that it is seen and not just available?
- Is location a human interface object?
- What are the rules for taking over a departed user's space?
- Where exactly is the line between narrow and broad?
- How is a program's identity established, and who vouches for it?
- Is a terminal scoped to a folder acceptable, and how does a person widen it without friction?
- How long does kept access last when unused?
- Can one program hand its picked access to another, and is that recorded?
- What exactly are the trusted system surfaces, and what protects them from imitation?
- Scripts: a script run from a terminal inherits the terminal's scope. Is that enough?

Further proposals: [note 27](../proposals/27-compatibility-and-escape-routes.md) specifies compatibility bridges; [note 28](../proposals/28-retained-output-restrictions.md) examines private copies in an app's own storage; [note 29](../proposals/29-everyday-workflows.md) recommends human reactivation of recent objects; and [note 30](../proposals/30-trusted-input-and-lock.md) requires synthetic input to retain its origin. A picked-access record establishes how access was authorized, not that a human reviewed every effect subsequently produced by the tool.
