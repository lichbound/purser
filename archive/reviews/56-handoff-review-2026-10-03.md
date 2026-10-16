# 56. Handoff review — 2026-10-03

**Assessment, not a design proposal.** Requested by Matt: review status, push back, recommend next steps, and observe how the project is being handed between sessions. Nothing in this note changes a decision.

## Status in numbers

| Measure | Value |
|---|---|
| Notes present | 49 (numbers 00 and 15 are missing; 15 was deleted, with no copy) |
| Words | ~84,000 |
| Code, prototype, or reader test | None (by design for 00–09; still none) |
| Decisions Matt made in the first session | ~44 |
| Decisions Matt made since work resumed | 2 (owner-only boundary, held-lease expiry) |
| Items marked **Proposed** and awaiting Matt | ~55 rows in note 07 |
| Proposals that apply the collapse rule | 1 of 36 (note 29) |
| Version control | None |

By file times, notes 16–55 (~40 notes) were written in roughly three hours after Matt "authorized continued conceptual exploration through the current usage allowance" (note 07).

## How the handoffs are working

Two kinds of session alternate: an outside **reviewer** (notes 10, 14, the lost 15) and a **designer** that answers reviews and writes proposals. The early cycle worked well. Note 10 asked for a threat model, a worked example, and a prototype brief. The designer wrote them, and the worked example found ten real gaps in one sitting.

After the resume the cycle broke down. The designer reviewed its own work (notes 21, 37, 43, 48), then kept extending it. Note 37 warns that "repeating the same invariants under more headings would add volume without increasing confidence". Eighteen more notes followed it. Each session reads the README's "Continue here" list, finds open questions, and answers them with another packet. Nothing in the process ever says stop.

Three handoff hazards:

1. **No history.** Without git, a deleted review (15) is gone and nobody can diff what a session changed. Notes are also edited in place across sessions (file times on 02, 03, 05, and 07 are later than the notes that cite them), so "what did the last session do" can't be answered.
2. **Decision debt hides as "Proposed".** The label used to mean "Matt hasn't decided yet." Now it mostly means "Matt hasn't read this." Later notes build on earlier proposals as though they were settled, so if Matt rejects one, the rejection spreads through every note that relies on it.
3. **The only evidence left needs a human.** The research focus names reader responses to note 44's cards as the most useful next evidence. An agent cannot produce that evidence, and more agent sessions can't stand in for it.

## Push back

**Writing has outrun deciding.** The project is limited by how much Matt can review, not by how much gets written. Forty notes Matt hasn't read are worth less than ten he has decided on.

**The prose is getting harder to read.** Each note restates what isn't proven yet ("does not establish", "remains proposed", "has not been demonstrated"). That honesty was valuable early. Now it buries the claims. Note 53 is a fair example: a careful rule that only a reader who has followed notes 16–52 can understand. The project wants an unfamiliar reader to answer note 44's cards, but it no longer has a document that reader could use.

**Scope has drifted toward enterprise.** Matt's rule says every mechanism must collapse to nothing when owner and user are the same person, and note 02 says the rule exists "because the design drifts toward managed-machine thinking." Yet 35 of the 36 proposals never test themselves against it. Multiple operators, sibling-ratifier exclusion, and recovery epochs may each be fine, but none has been checked against a personal machine.

**"OS" is probably the wrong frame.** The new part is an authority contract: scoped, expiring, revocable delegation that survives a hop through a service and is checked where the effect actually happens. That is a broker or runtime, not a kernel. Review 14 estimated a general desktop OS as a multi-year, multi-disciplinary effort, far beyond a hobby. Every review since has agreed, but the project's name and framing haven't caught up.

**Some of the closest prior art is missing.** The delegation chain the notes build up (narrowing on every hop, expiry and budget limits, a recorded chain of who delegated, offline verification) closely matches attenuated credentials. Examples are Macaroons, Biscuit, and UCAN, plus the object-capability literature: Hardy's confused deputy and Miller's *Robust Composition*. None of these is cited. Note 48 covers host primitives (seccomp, AppContainer, seL4) but not credential design. Borrowing from that work could replace several notes. It would also sharpen the novelty claim, which is now "the integration".

**The most relevant setting isn't named.** Note 37's smallest claim is a hostile caller trying to make a shared service act beyond the caller's authority. That is exactly the problem of an AI agent calling a tool server today. The notes are written around desktop assistants, yet the place where this contract could be useful soonest goes unmentioned.

**Naming is a distraction.** Two notes and repeated README space for a project with no artifact and an undecided frame.

## What is strong and should be kept

- **Note 20, the service prototype brief, is the best document in the project.** It is falsifiable, uses deliberately vulnerable controls to show the harness can catch a real failure, has an independent observer, and holds that "a convincing log of an unauthorized write is a failure." It could be built nearly as written.
- **Matt's decided core holds together:** the collapse rule, picking a file grants access to it, leases for reversible changes and requests for irreversible ones, held leases that keep data but don't extend background authority, and the owner-only boundary.
- **External uncertainty is handled honestly.** Stop is not recall, there is no blind resend, and an uncertain send gets no quota refund. Most agent-permission designs gloss over this.
- **The early review loop worked:** concrete artifacts that exposed concrete gaps. Use that pattern again.

## Honest assessment of the concept

The core idea is good and timely. Software acting for a person should hold authority that is bounded, expiring, revocable, and attributable, and that authority should survive a handoff to a shared service. The decided rules make up a coherent and humane version of that idea, and the collapse rule is a real design contribution.

It is mostly a recombination of known pieces: capabilities, attenuated delegation, file pickers as grants, and atomic updates. Its value is the integration and its application to agents on personal machines. That is a legitimate contribution, but only if it can be shown working. As a new operating system it is neither feasible as a hobby nor necessary for the idea to matter. As a paper design it is already substantial, arguably over-built: more paper won't raise confidence now, and both sessions' own reviews say so.

The main risk is not technical. The project could turn into an endless paper exercise, with agents reviewing agents and Matt as an occasional rubber stamp. The way out is decisions, one real reader, and one small working experiment.

## Recommendations

### Freeze and fix the handoff (agent work)

1. **Stop adding proposal notes.** No new numbered packet unless it unblocks a decision Matt has asked for.
2. **Put the folder under git** and commit the current state as a baseline. Each session commits its work with a message saying what changed and why.
3. **Add a handoff block** at the top of the README's "Continue here": last session, what it changed, what it's waiting on from Matt. Replace it each session; don't append.

### Pay down decisions (Matt, with agent prep)

4. **One-page decision sheet.** Reduce the ~55 pending rows in note 07 to about 10–12 choices the rest depend on. Each gets a recommendation and accept / reject / defer. Many remaining rows follow from those and can be accepted or deferred as a group.
5. **Choose the frame:** a general OS, or an agent authority layer that could run on an existing OS. This review recommends the latter as the first concrete target, with the OS left as the long-term ambition.

### Get the evidence only a human can give (Matt)

6. **Run note 44's three cards** with someone unfamiliar with the project. It takes about twenty minutes. Record their actual answers.

### Consolidate (agent work, after 4–5)

7. **Write a distilled spec of about ten pages** that a new reader can use, with every decided rule and only the accepted or recommended proposals. Move superseded notes to an `archive/` folder and keep them available.
8. **Write a one-page prior-art note** on Macaroons, Biscuit, UCAN, and object capabilities. Note which pieces of the token and chain design to borrow instead of specifying from scratch.
9. **Audit the collapse rule** across the proposals that survive the decision sheet, and label anything that fails as enterprise.

### When Matt chooses to leave the conceptual stage

10. **Build note 20's spike** on Linux with T1, T3, and T7 first (deputy/scope, revocation at commit, shared budget), each with its vulnerable control. Review 14's estimate was 4–8 engineer-weeks for the full set; a T1/T3/T7 slice is smaller. Its result should drive everything after it.

## Who does what

| Matt only | An agent can do |
|---|---|
| Decide the 10–12 sheet items | Set up git, the handoff block, and the freeze |
| Choose OS versus authority layer | Draft the decision sheet |
| Run the reader cards | Distilled spec and archive, after decisions |
| Approve leaving the conceptual stage | Prior-art note; collapse-rule audit; spike scaffolding once approved |

Suggested next session: set up git and the handoff block, then draft the decision sheet for Matt.
