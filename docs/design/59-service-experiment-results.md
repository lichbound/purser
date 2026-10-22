# 59. Service experiment results

**Results note, 2026-10-15.** Phase 5 of [note 58](58-test-plan.md). It records what the prototype in [`prototype/`](../../gateway/README.md) established, what it didn't, and what that means for the accepted decisions and for the agent-gateway direction Matt chose today. Detail is in the phase reports ([1](../../gateway/reports/phase-1.md), [2](../../gateway/reports/phase-2.md), [4](../../gateway/reports/phase-4.md)).

## The claim and where it now stands

The D2 claim, from [note 37](../../archive/reviews/37-research-focus-2026-10-03.md):

> A confined hostile caller and worker cannot make a mediated service read or publish an unauthorized system object, substitute another caller's authority, or dispatch more than the current shared policy budget permits.

Using [note 34](../../archive/proposals/34-enforcement-and-evidence-map.md)'s labels, this claim has moved from **Specified** to **Enforced in a bounded experiment**. The bounds:

| Bound | In this experiment |
|---|---|
| Host | Linux (WSL2 Ubuntu 24.04), bubblewrap sandboxes, Unix sockets |
| Path | One trusted broker that performs every read, write, and send itself |
| Attackers | Five sandboxed processes driven by tests: client, service, two workers, intruder |
| Observation | An independent observer reading store files and the receiver's log directly |
| Faults | Pauses at six points, forced races, revocation, expiry, and SIGKILL with restart |
| Not included | Real services, true parallelism, power loss, remote agents, a human interface |

All nine tests from [note 20](../../archive/proposals/20-service-prototype-brief.md) have results. T1, T2, T3, T4, T7, T8, and T9 pass. T5 and T6 pass in part, for reasons given in the phase 4 report. Each protection has a vulnerable build that switches it off, and every attack got through on its vulnerable build, so the tests can see the failures they guard against. Seventeen bugs planted across the broker, server, and recovery logic were each caught. One, taking identity from a frame field, was caught only after strict parsing was also removed, because strict parsing blocks it by itself.

## What the evidence rests on

The result depends on these, and would not survive without them:

1. **The broker performs every effect.** No hostile process holds a path, a file descriptor, or a network route. If any effect bypassed the broker, the commit-time checks would protect nothing.
2. **Identity comes from whoever attaches the connection.** The harness creates each peer's socket and tells the broker its name. Nothing a peer sends can change that. Strict parsing reinforces this: frames with unknown fields are rejected outright.
3. **Authority is checked where the effect happens.** For a write, that means at admission and again at commit. For a send, it means at admission, at commit when the durable intent is written, and once more just before handoff.
4. **State is durable and recovery is conservative.** Handles, revocations, budgets, operation IDs, the journal, and the clock live in SQLite. After a crash, a write counts as published only if the store holds a version naming its decision. An interrupted send stays uncertain, keeping its budget, until the receiver answers.
5. **The sandbox holds.** No sandboxed process could reach a store file, the broker process, the host network, or the internet. Each holds no file descriptor beyond its two sockets and harmless stdio.

## The accepted decisions against the evidence

| Decision | What the experiment says |
|---|---|
| **D1** Authority layer on an existing OS | **Supported.** Everything ran on stock Linux. It did need one thing an OS supplies: control over how confined processes are launched, since that is where identity comes from |
| **D2** The narrowed first claim | **Enforced in a bounded experiment**, as above |
| **D3** Capabilities rechecked at the effect | **Supported, and sharpened.** One recheck isn't enough for an external send: note 40's check between durable intent and handoff was missing until phase 4, and a test caught the gap |
| **D4** Operator envelope | Not tested. There are no operators in the prototype |
| **D5** Narrow vs broad, fresh authentication | Not tested. There is no human interface |
| **D6** Lifetime and recurring work | **Partly.** Expiry applies along the whole delegation chain, and narrowing-only delegation holds. Recurring work isn't tested |
| **D7** Elapsed time; uncertain clock pauses | **Partly.** Elapsed time survives a restart (enforced). Pausing on an uncertain clock is only modeled |
| **D8** Recovery promise | Not tested. This is owner key recovery; the broker's crash recovery is a separate thing |
| **D9** Current-access privacy only | **Consistent.** The tests prove limits on current reads and sends, and nothing more. In-scope misuse is still possible, as D9 says |
| **D10** Separate context for a delegated assistant | **Supported.** Per-connection identity is that separation: a worker can't use the service's handle even when it has the token |
| **D11** Guarantees assume an unmodified trusted base | **Consistent.** The broker and its control channel are trusted by design, and nothing claims otherwise |
| **D12** Runtime state separate; no revival | **Partly.** Revocations, spent budgets, and elapsed time survive restart (enforced). Restoring from an old backup (G13) isn't tested |

**Strains the experiment exposed:**

- **The broker grows into the largest trusted component.** Performing every effect means the broker must understand every kind of effect. Note 13 placed that semantic trust (S3) in each service. The prototype moved it into the broker. For a gateway in front of many tools, that's a lot of trusted interpretation in one place.
- **Crash safety costs availability, visibly.** A crash between a send's intent and its handoff locks that allowance until the receiver answers. Note 40 predicted this. A product has to show the person why an allowance is held, not just hold it.
- **One half-sent frame can stall the broker.** A single-threaded broker blocks on a peer that stops mid-message, until a 2-second timeout drops that peer. It's an availability limit, not an authority one, but a gateway can't ship that way.

## The agent-gateway direction

**Decided 2026-10-15 (Matt): lean toward an agent gateway.** The authority layer sits between AI agents and the tools that act for them. This is D1's authority layer with a concrete first workload.

The prototype maps onto it directly:

| Prototype | Agent gateway |
|---|---|
| Peer connection | One agent task or sub-agent session |
| Root handle | A task grant from a person or a signed rule: these tools, these resources, this budget, this deadline |
| `handle.derive` | Delegating a narrower slice to a sub-agent |
| `obj.read` / `obj.write` | Document and file tools |
| `dispatch.send` | Tools with external effects: email, HTTP calls, payments, deploys |
| Receiver reconciliation | A tool provider's idempotency or status API |
| Journal and attribution | The audit answer to "which agent did this, on whose authority, within what limits?" |
| Pause points and the observer | A test harness for any gateway implementation |

**What the gateway needs that the prototype doesn't have.** Roughly in order of risk:

1. **Tool vocabulary and request normalization.** Each tool's arguments must be interpreted one way, the same way at approval and at execution ([note 49](../../archive/proposals/49-normalization-and-request-substitution.md)). "Recipient" in an email tool and "payee" in a payment tool are each that tool's semantics. Note 49 is a deferred working spec; this is where it comes back.
2. **Identity for remote agents.** The prototype's identity came from socket pairs on one machine. Agents often run elsewhere, so a gateway needs proof of possession bound to each task session. A plain bearer token would bring back exactly the stolen-handle attack T1 shows is closed today. This is where the attenuated-credential prior art (Macaroons, Biscuit, UCAN) matters most.
3. **A real tool adapter.** Phase 4 recommended a real service. For the gateway, that's a first tool adapter with its own logic.
4. **A human release step.** Note 44 recommends approving one exact result for one exact recipient, for actions outside a task's standing grant. A gateway needs some form of this.
5. **Concurrency.** Non-blocking I/O at minimum, and real parallel tests rather than forced orderings.

**What the gateway doesn't solve, and should say so plainly.** An agent allowed to email the accountant can still email the accountant the wrong thing. The gateway limits where, how much, and until when, and it records who. It doesn't judge content. This is D9's limit restated for agents, and it belongs in any description of the product.

## Recommended next steps

1. **First tool adapter.** Build one real tool behind the broker, with its own logic and an external effect. A mail-like tool is the best candidate: recipients, a body, attachments drawn from scoped documents, and idempotent delivery. It tests the vocabulary question (1 above) on the smallest realistic case.
2. **Tool-call front end.** Have agents call tools in the JSON-RPC style common agent tool protocols use, with the gateway translating to broker operations. The wire protocol and the tests stay as they are.
3. **Prior-art note.** One page on Macaroons, Biscuit, and UCAN, focused on remote identity and attenuation (2 above). It should decide what to borrow before anything gets designed.
4. **Agent attacker** (note 58 phase 6). A real LLM agent with prompt-injected inputs, working through the gateway. It should show useful in-scope work succeeding and injected out-of-scope actions failing at the boundaries already tested.
5. **Outside review.** Someone other than the author tries to break the broker. Every test and planted bug so far came from the same author as the code.

The note 44 reader cards remain outstanding, and they apply to a gateway's task screen as much as to a desktop.
