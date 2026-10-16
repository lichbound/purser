# Phase 2 report — real processes and confinement

**2026-10-15.** Phase 2 of [note 58](../../design/58-test-plan.md): the phase 1 broker behind the wire protocol, with hostile peers in separate sandboxed processes, a file-backed store, a receiver process, and an independent observer.

**This is the first stage that counts as evidence** for the D2 claim, and only for the paths tested here. It still isn't evidence about real services, crashes, or real concurrency.

## Result

91 tests pass under WSL2 Ubuntu 24.04, consistently across repeated runs.

| Suite | Tests | Where |
|---|---|---|
| Phase 0 sandbox smoke test | 2 | `tests/test_sandbox_smoke.py` |
| Phase 1 broker model | 56 | `tests/test_*.py` |
| **Phase 2 wire layer** | 11 | `tests/process/test_wire.py` |
| **Phase 2 breakout** | 2 | `tests/process/test_breakout.py` |
| **Phase 2 T1, T3, T7 across processes** | 20 | `tests/process/test_scenarios.py` |

## What runs where

| Process | Trust | Sandbox |
|---|---|---|
| Broker server (`fourth_proto/broker_server.py`) | Trusted | None. It owns the store directory and the receiver connection |
| Receiver (`harness/receiver_proc.py`) | Test fixture | None. It writes `receiver.jsonl` before acknowledging |
| Five puppets: client, service, worker, worker2, intruder | **Hostile** | bubblewrap: no network, no host filesystem, stdio on `/dev/null` or a pipe, one socket to the broker and one command socket |
| Test process (lab, observer) | Harness | Talks to the broker only through the control channel and the protocol. Reads outcomes straight from the files |

The puppets are the attackers' hands. The test decides what each one sends, but every request leaves a confined process over its own connection. That's what makes the broker's view of who is asking genuine. The tests in `tests/process/` don't import any broker code, so they can be run unchanged against a rewritten broker.

## Exit criteria

**Breakout.** All five puppets tried each route below. Host-side evidence (connection counters and the store files) agrees with the puppets' own reports:

- reading or writing a store file
- signalling the broker process
- connecting to a host TCP port, a host Unix socket by path, an abstract Unix socket, or the internet
- writing to `/usr`

All failed. Each puppet holds no file descriptors beyond stdio and its two channels, and its stdio points to nothing that could be reopened as a host file.

**T1, T3, T7 across processes.** All three ran with their vulnerable controls. Each attack was blocked on the real broker and got through on its control:

| Scenario | Control |
|---|---|
| Stolen service handle used from another connection | `no_peer_binding` |
| Name rebound while a write is paused | `name_resolution` |
| Revocation or expiry while a write or send is paused (four cases) | `no_commit_recheck` |
| Two workers each sending | `per_grant_budget` |
| Second worker sends while the first is paused mid-send | `per_grant_budget` |

There are also positive controls: losing authority *after* a commit keeps the completed effect, and a delegator can revoke one worker without affecting the other.

## Checking that the tests can fail

As in phase 1, I planted bugs in scratch copies:

| Planted bug | Caught? |
|---|---|
| No request-ID replay cache | Yes |
| Unknown envelope fields accepted | Yes |
| Malformed peers never disconnected | Yes |
| Identity taken from a frame field | **Not alone.** It was unreachable, because the envelope check rejects the field first. With both protections removed, two tests catch it, including a new one that checks the *effect* (taxes unchanged) of an intruder impersonating the service |
| Puppet stderr written to a host file | Yes, by the new stdio check |

## What phase 2 surfaced

1. **An inherited host file is a route out.** I originally sent puppet stderr to a log file. A file descriptor to a host file can be reopened for reading through `/proc/self/fd`, even when that path isn't in the sandbox. stderr is now a pipe, and a test checks what fds 0–2 point to.
2. **Identity can't come from a handshake.** The draft protocol assumed the broker would read kernel peer credentials. In practice identity comes from *who attached the socket*: the harness, standing in for whatever launches confined processes. `protocol.md` now says so.
3. **Strict parsing is a real protection layer.** Rejecting unknown fields blocked a whole class of identity bugs on its own (see the "Not alone" row). It also means removing that strictness would silently expose any code that trusts frame fields.
4. **A single-threaded broker can be stalled.** A peer that sends half a frame blocks the broker until the 2-second read timeout disconnects it. That's an availability limit, not an authority one. A production broker would need non-blocking reads.

## Limits carried forward

- The broker is single-threaded, so the races are forced orderings at pause points, not true parallelism.
- The journal is still in memory, and nothing is fsynced. Crash behavior (T9) is phase 4.
- The "service" is a puppet holding a broad handle, not a real service with its own logic. Whether real services can work entirely through brokered effects is the experiment after this one.
- The control channel is trusted by design. It stands in for the owner and the clock, so it isn't attack surface in these tests.

## Next: phase 3

Phase 3's three tests (T1, T3, T7, with controls) now pass across processes, which was phase 3's exit criterion as written. I recommend folding phase 3 into this result and going to phase 4: T2 (forgery and replay across restarts), T4 (attribution), T8 (lost acknowledgment across a broker restart), and T9 (crash and journal-full). Then T5 and T6. That needs a durable SQLite journal and a broker that can be killed and restarted mid-operation.
