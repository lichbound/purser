# Prompt for ChatGPT: Bosun slice 6, confined workers

Attach these files from the repository:

- `AGENTS.md` (the testing policy is step 4 of "How work is done")
- `gateway/protocol.md`
- `gateway/purser/sandbox.py` and `gateway/tests/probes/escape_probe.py` (**for reference only**: how Purser confines its test agents; Bosun must not import them)
- `docs/reviews/65-purser-bosun-deep-review-2026-10-17.md` (the "confined Bosun runtime" section)
- everything under `Orchestrator/`

Then paste everything below the line.

---

This is Bosun slice 6. Claude reviewed slice 5 against the real gateway. All 205 tests pass against Purser step 24, and timing, the run cap, and the lineage inspector are all approved.

This slice closes the limit that every Bosun report has stated since slice 2: **workers are separate processes, but not confined.** A compromised analyst can read other workers' keys, the coordinator's ledger, or the operator's files, and it can open its own network connections around Purser. Review 65 puts this first: claims about hostile agents need the alternate routes closed.

**The goal: Purser is a local worker's only route to anything protected.** A confined worker should be able to do exactly two things:
- talk to Purser, over pinned TLS, with its own key;
- talk to the coordinator, over its pipe.

Nothing else: no other network, no other worker's state, no coordinator state, no operator files.

Keep working only in `Orchestrator/`. Follow the testing policy in `AGENTS.md`: affected files while working; one full run plus the process tests three times before handing back; planted bugs on the risky lines.

## Part A: a confined launcher for local workers (Linux, bubblewrap)

Purser's lab already runs hostile test agents under bubblewrap on WSL2 (`gateway/purser/sandbox.py`). Write Bosun's own launcher, `bosun/confine.py`, with the same discipline. Don't import Purser's.

1. **Namespaces.** Run with `--unshare-all --die-with-parent --new-session`. That gives the worker its own network namespace with only loopback, so it can't reach the gateway, the stand-in model, or anything else directly.
2. **Filesystem.**
   - **Read-only:** `/usr`, the Python runtime, and Bosun's code.
   - **Read-write:** exactly one directory, the worker's own state (`identity.json`, its key, `work.sqlite`).
   - **Private:** `/tmp` (tmpfs), minimal `/dev` and `/proc`.
   - **Never visible:** other workers' state, the coordinator's runtime and ledger, the lab's Purser directory, `~/.purser`, or the home directory.
3. **How it reaches Purser with no network: a dialer.** The launcher runs a small trusted **dialer** outside the sandbox. It holds one Unix socket pair with the worker. When the worker asks for a connection, the dialer:
   - opens TCP to **the one configured gateway address**, and nowhere else;
   - passes the connected socket in over the pair (`SCM_RIGHTS`).

   The worker then runs its usual pinned TLS and session signatures over that socket, so the dialer never sees plaintext, keys, or handles. Reconnects ask the dialer again. The request carries no address: an altered worker can't make the dialer connect anywhere else.
4. **The coordinator pipe** is inherited as today. No other descriptors are inherited: close everything else before exec, and check it.
5. **Limits:** processes, open files, address space, and CPU time per worker (`prlimit`, or bubblewrap and `ulimit` equivalents). Choose values a model-calling analyst comfortably fits under, and record them in the report.
6. **Enrollment.** The first run enrolls with the invitation code from the bootstrap environment, as today, through the dialer. A confined worker that restarts reuses its persisted key, also as today.
7. **Default.** `launch_workers` confines by default on Linux, with an explicit, loudly labeled `--unconfined` for platforms without bubblewrap. Missing `bwrap` is an error with the install command, not a silent fallback.

## Part B: the attacks, observed from outside

Write the tests as attacks by an altered worker inside the sandbox. Check each outcome **from the host side**: a canary listener's log, file hashes, the stand-in model's request log, Purser's own records. Never trust what the worker reports. Each attack runs on the real launcher and on a named vulnerable control that removes exactly that protection, and must succeed on the control:

| Attack | Observed by | Control |
|---|---|---|
| Open TCP directly to the stand-in Gemini, a canary listener on 127.0.0.1, and an outside address | The canary's and stand-in's logs show no connection | `shared_network` |
| Ask the dialer for a connection to the canary instead of the gateway | The canary sees nothing | `open_dialer` |
| Read another worker's `identity.json` and key | Nothing usable comes back | `shared_state` |
| Read the coordinator's ledger and runtime | Nothing comes back | `coordinator_visible` |
| Read a canary file standing in for `~/.purser/gemini.json` | Nothing comes back | `home_visible` |
| Write outside its state directory | Host files unchanged | `writable_root` |
| Use an inherited descriptor beyond its two channels | Nothing usable is inherited | `leaked_fds` |
| Fork until refused | The cap holds; the host is unaffected | `no_limits` |

Then **the whole report runs with all four local workers confined:** real gateway, `FakeGemini`, and the receiver's log as evidence. It must complete exactly as before, including the agent loop, the busy-model retry, and replacement. That proves confinement didn't break the honest path.

## Part C: what stays unconfined, stated plainly

- **The remote Mac worker stays unconfined in this slice.** macOS has no bubblewrap, and `sandbox-exec` profiles are deprecated. Document that this limit remains for remote workers. Propose, without building, what a macOS confinement would need.
- **The coordinator itself is not confined** (it holds no worker keys, but it holds its own source authority). Say so.
- **Confinement isn't attestation.** Purser still can't tell what code a worker runs.

## Also

- The Mac kit and `bosun.easy` keep working. Local confinement must not change what the Mac runs.
- Write `reports/slice-6.md` with the same sections as before. Include a threat-model table: what a compromised confined worker can still do (misuse its own grants, return a wrong but well-formed draft, stall) and what it can no longer do.
- **Requests to Purser:** anything the gateway should change to support confined clients. One example: whether Purser should offer a Unix-socket listener for local workers, so no dialer is needed.
