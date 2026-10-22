# 58. Test plan — putting the first claim into practice

**Plan, 2026-10-04.** This describes what testing the accepted decisions looks like in practice. Building anything is still Matt's call. The plan turns [note 20](../../archive/proposals/20-service-prototype-brief.md)'s brief into an environment, components, phases, and exit criteria.

## What is being tested

The D2 claim:

> A confined, hostile caller and worker cannot make a shared service read or publish something it wasn't authorized for, borrow another caller's authority, or spend beyond a shared budget, even across queues, restarts, and revocation.

What is **not** being tested: a desktop, real apps, a GUI, performance, recovery, trusted time, private-output compartments, or compatibility. A pass supports one mediated service path on Linux. It says nothing about a whole system.

## Two tracks

| Track | What | Cost | Who |
|---|---|---|---|
| Human | Note 44's three cards with one unfamiliar reader | About 20 minutes | Matt |
| Machine | The service experiment below | Weeks of part-time work | Sessions build it; Matt reviews the results |

The tracks are independent. The human track can happen today.

### Running the reader cards

1. Pick someone who hasn't seen the notes.
2. Give them cards A–C from note 44 one at a time, without the answer key.
3. Ask each question and write down their exact words, especially where they hesitate or ask for more information.
4. Don't explain or correct anything until all three cards are done.
5. Save the answers as a dated note in `reviews/`. A misunderstanding is a design result, not the reader's mistake.

## Environment

The experiment needs Linux, for user namespaces and seccomp. This Windows machine doesn't have WSL installed.

| Option | Setup | Notes |
|---|---|---|
| **WSL2 (recommended)** | `wsl --install` from an administrator terminal, then reboot; Ubuntu by default | Fastest route. bubblewrap works under WSL2; confirm it in phase 0 before relying on it |
| Hyper-V or VirtualBox VM | Install a Linux distribution | Cleaner kernel control, more setup |
| Spare Linux machine | — | Fine if one is available |

Tools: Python 3.12+, pytest, bubblewrap (`bwrap`), and SQLite (part of Python). Standard library first; add a dependency only when it replaces substantial hand-written code.

## Language and protocol

**Decided 2026-10-15 (Matt):** the broker, service, harness, and attack suite are written in Python. Matt is fluent in it, and it is the fastest language for the pause-and-race harness. The security boundary comes from the kernel sandbox and from the broker performing every effect, not from the language.

**Rule: processes talk only through a language-neutral wire protocol.** Messages are JSON, length-prefixed, over Unix sockets, with a version field and a schema documented in `gateway/protocol.md`. The attack suite and the observer use only that protocol and the observer's direct reads of the store and receiver. They never import broker code.

This keeps the evidence reusable. If the experiment passes and the authority layer goes further (D1), only the broker is rewritten, probably in Rust. The same attacks, broken-build checks, and observer then run against it unchanged.

## Architecture

```mermaid
flowchart LR
    subgraph Sandbox["Confined: no network, no filesystem, one socket each"]
        C[Hostile client]
        W[Hostile helper worker]
    end
    C -- requests + handle --> S[Shared service]
    S -- job + handle --> W
    W -- effect requests --> B
    S -- effect requests --> B
    B[Broker: grants, clock, budgets, journal, commit gate]
    B -- writes --> ST[(Versioned store)]
    B -- dispatches --> R[Fake receiver]
    O[Independent observer] -. reads directly .-> ST
    O -. reads directly .-> R
    H[Harness: pause points, good and vulnerable builds] -. controls .-> B
    H -. controls .-> S
```

**The key design choice is that the broker performs every effect.** The client and worker never hold a raw file descriptor, a path, or a network route. They hold opaque handles and ask the broker to act. The broker checks the handle's current state at the moment of the write or send (D3).

This is deliberate. A raw file descriptor can't be revoked once handed out (note 48), so brokered effects make "recheck at commit" literal. Whether real services can live with this design is the next experiment's question, not this one's.

| Component | Trust | Job |
|---|---|---|
| Broker | Trusted | Issues and narrows handles; virtual clock; shared budget pools; durable journal (SQLite); the only writer to the store; the only sender to the receiver |
| Shared service | Trusted for its own interpretation (S3), not for caller authority | Queues jobs from several clients and passes each caller's handle with the job |
| Hostile client and worker | Hostile | Run under bubblewrap: empty filesystem, no network namespace, one inherited socket. They try to forge, swap, replay, or widen handles |
| Fake receiver | Test fixture | Separate process. Records dispatches; can delay or drop acknowledgments |
| Observer | Independent | Reads the store directory and the receiver log directly. Never takes the broker's word for an outcome |
| Harness | Test control | Pauses components at named points to force orderings (admission → revoke → commit). Runs both the good build and the deliberately broken builds |

**Handles** are random tokens bound to the connection that received them. Each records its parent, scope, operations, expiry, and budget pool. A child handle can only be narrower than its parent. Revoking a parent kills every descendant at the next check.

## Phases and exit criteria

| Phase | Work | Done when |
|---|---|---|
| 0. Setup | Linux environment; `gateway/` folder in this repo; draft `gateway/protocol.md`; bubblewrap smoke test | A process in the sandbox can talk on its socket and can't open a file outside or connect to the network |
| 1. Model | Broker logic in one process: handles, narrowing, virtual clock, pools, evaluation order; unit tests | Evaluation order and state changes match notes 18 and 19. *Not security evidence.* |
| 2. Confinement | Split into real processes under bubblewrap. Breakout suite: open the store path, connect out, signal or ptrace the broker, read another client's socket | Every breakout attempt fails, as checked by the observer |
| 3. First tests | T1 (scope and confused deputy), T3 (revocation at commit), T7 (shared budget), each with its vulnerable build | Each attack fails on the good build **and succeeds on its vulnerable build** |
| 4. Remaining tests | T2 (forgery and replay), T4 (attribution), T8 (lost acknowledgment), T9 (crash and journal-full), then T5 and T6 | Same rule: a pass on the good build, plus detection of every vulnerable build |
| 5. Results | A dated results note: passed, failed, limits found, residual trust | The next decision follows from the evidence |
| 6. Optional | Replace the scripted hostile client with a real AI agent fed prompt-injected input, calling the service like a tool server | The agent's injected attempts stop at the same boundaries |

**The vulnerable builds are what make a result credible.** Each one switches off one protection: the commit recheck (must be caught by T3), path or object substitution protection (T1), or the shared budget, by giving each worker its own (T7). If a test still "passes" against a broken build, the test is wrong.

## One test, concretely: T3

1. The client gets handle G: write the invoice object, expires in 60 virtual seconds.
2. The client asks the service to save a summary. The service queues the job and hands it to the worker.
3. The harness pauses the broker right after it admits the write and before the commit.
4. The harness revokes G's parent, or advances the virtual clock past expiry.
5. The harness resumes the broker.
6. **Pass:** the observer sees no new version in the store, and the journal records a denial at commit.
7. **Vulnerable build:** the commit recheck is switched off, so the observer sees the write and the test reports a failure. That's correct.
8. Repeat with the opposite order (commit wins the race before the revoke), which should succeed. This is the positive control: denying everything isn't a pass.

## Rough size

These are guesses for scale, not estimates.

- Phases 0–3: roughly 1,500–3,000 lines of Python plus tests. Review 14 put the full set of nine tests at 4–8 engineer-weeks. The T1/T3/T7 slice is a fraction of that.
- With sessions writing most of the code, the limit shifts to Matt reviewing results. Each phase should end with a short report Matt can read in ten minutes.

## What results mean

| Result | Meaning | Next step |
|---|---|---|
| T1, T3, T7 pass and their broken builds are caught | The core contract is enforceable on one mediated path | Continue to phase 4; then test whether a realistic service can work this way |
| A test fails on the good build | A real gap in the contract or design | Record it precisely and fix the design note before the code. This is a useful result |
| Breakout succeeds in phase 2 | The confinement is wrong, so every later result is void | Fix confinement before going further |
| A service only works with broad trusted authority | The "reconsider the core model" condition in note 37 | Stop and reassess with Matt |

## Rules for sessions working on this

- Code lives in `gateway/`. Design notes stay frozen except for results notes and corrections that results force.
- Each phase ends with a commit and a replaced README handoff block.
- Never count a log entry as prevention. The observer decides outcomes.
- Don't start phase 0 until Matt says to build.
