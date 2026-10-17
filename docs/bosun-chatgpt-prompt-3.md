# Prompt for ChatGPT: Bosun slice 3

Attach these files from the repository:

- `AGENTS.md`
- `gateway/protocol.md`
- everything under `Orchestrator/` (slices 1 and 2)
- `gateway/device/README.md` and `gateway/device/forward.ps1` (how the Mac reaches the gateway today)

Then paste everything below the line.

---

This is Bosun slice 3. Claude reviewed slice 2 against the real gateway. All 92 tests pass against Purser step 19, and every brief item was met. Your D23 wording correction was right: the second *approved send* is refused, not the second approval.

Two things for this slice. Keep working only in `Orchestrator/`.

## Part A: workers that refuse what isn't theirs

**The finding.** `bosun/worker.py` relays any allowed operation (`obj.read`, `obj.write`, `mail.send`, `approval.request`, and so on) with its own key, on **any handle the coordinator sends**. So the coordinator holds no keys but can still drive every worker's authority. Keeping keys with workers doesn't yet protect against a compromised coordinator. Fix that on the worker side:

1. **Assignments are explicit.** The coordinator sends one `assign` message per attempt: `{run, role, generation, handles: {kind: token}, inputs, output, base, idem}`. The worker records it durably in its own state directory. It accepts later operations only on handles from its current assignment, and only for the current generation. A higher generation replaces a lower one; a lower or equal stale generation is refused.
2. **Operations follow the role:**

   | Role | Allowed |
   |---|---|
   | Analysts and the assembler | `obj.read` on their read handle, `obj.write` on their write handle, nothing else |
   | Sender | `obj.read` on its read handle; `mail.send`, `approval.request`, `approval.status`, and `status.get` on its send handle |

   No worker accepts `handle.derive`, `handle.revoke`, `agent.invite`, or anything not listed.
3. **The worker checks its grants before using them.** On `assign`, it calls `handle.describe` on each handle and refuses the assignment if a grant is wider than the role needs. Examples: a read handle that can write; a write scope that includes an input; an analyst handle with `send`; objects outside the assignment; pins that differ from the assigned input versions; a sender grant with a recipient not in the assignment. The worker is the last line of defense against a coordinator that hands out too much.
4. **The worker keeps its own record** of what it did, with operation IDs, so a later audit can compare the worker's account with Purser's.

Each rule gets a test with a named worker vulnerable control that switches it off and shows the attack succeeding:

- a foreign handle;
- a disallowed operation;
- a stale generation;
- an over-broad grant accepted;
- an analyst induced to send mail.

## Part B: a worker on another machine, over Bosun's own channel

Matt chose: **the coordinator talks to workers over its own authenticated channel, not through Purser.** Handle tokens are useless without the worker's Purser key, so the channel carries assignments and results, never authority.

Design, keeping to the standard library plus `cryptography`:

- **Direction:** the worker connects *out* to the coordinator, so it works from behind NAT. The coordinator runs a TLS 1.3 listener with its own certificate, which the worker pins. Reuse your pinned-TLS code.
- **Bootstrap bundle.** For each remote worker, the coordinator writes a secret bundle file (mode 0600) containing:
  - the Purser gateway address and pin;
  - the invitation code (with `idem`, reissue if lost);
  - the coordinator channel address and pin;
  - a one-time **channel token** (random, 32 bytes);
  - the expected worker peer name.

  The operator copies the file to the worker's machine. Never on a command line, never in logs.
- **Worker channel identity.** The worker generates a separate Ed25519 **channel key**, never reusing its Purser session key, and saves it with its other state.
  - **First connection:** it sends its channel public key with the one-time token. The coordinator records that key for that worker and burns the token, which is single-use and expires.
  - **Every connection after that:** the coordinator sends a fresh challenge, and the worker signs `bosun-channel-v1\n<challenge>\n<peer>\n` with its channel key.
  - **Messages:** each carries an increasing sequence number per connection, and replies correlate by ID, as on your pipe today.
- **Messages:** the same `assign`, `compute`, and operation messages as the local pipe, with Part A's rules enforced on the worker. Make the pipe and the network channel two transports behind one interface, so the local tests keep working.
- **Results:** the coordinator still checks every result through Purser itself: exact version, digest, and `written_by.peer` equal to the worker's Purser peer. Nothing the worker says is trusted on its own.
- **Disconnects:** the worker reconnects with its channel key and gets its current assignment again. Combine that with operation IDs so a reconnect never repeats an effect. A worker that loses its state directory can't come back as the same identity; it needs a new invitation and a new peer name.
- **Ports:** pick a fixed default channel port (8744). Document it in your README next to Purser's 8742 and 8743. On Windows, a second copy of `forward.ps1` passes 8745 through to 8744 in WSL (`-ListenPort 8745 -TargetPort 8744`).

**A runnable path for Matt.** Matt has a Mac on the same network as the PC, and has already run the Purser device demo from it. Add the following:

- `python3 -m bosun.remote_demo coordinator` runs in WSL. It starts nothing in Purser itself; it uses Purser's existing `gateway/device/demo_gateway.py`-style lab, or a documented equivalent. It prepares a run with **one** remote worker, `analyst_b`, and the other three local. It then writes the bundle for the remote worker, prints the bundle's path, and waits.
- `python3 -m bosun.worker --remote --bundle FILE` runs on the Mac with a copy of `Orchestrator/bosun/`. It enrolls, connects, takes its assignment, computes, and reports.
- Steps go in `Orchestrator/README.md`, matching the style of `gateway/device/README.md`. Say which Python the Mac needs: Purser requires TLS 1.3, and macOS's built-in Python has LibreSSL, which can't do it.

**Tests** (all local, with the network channel over 127.0.0.1 between separate processes):

- the full report with `analyst_b` as a network worker;
- a wrong coordinator pin, a reused channel token, a replayed or out-of-order channel message, and a channel signature from another key are all refused;
- the worker disconnects mid-compute and reconnects: still exactly one new output version;
- a coordinator that tries to give the remote worker a foreign handle or an over-broad grant is refused by the worker (Part A over the network);
- bundle files are mode 0600, and the token works once.

## Constraints (unchanged)

- Work only in `Orchestrator/`, using the standard library plus `cryptography`.
- No `gateway/` imports, and never read Purser's database. The real-gateway tests start Purser as a subprocess, as now.
- **The baseline profile:** stop editing `FEATURES` inside the broker. Purser now has an official option for this: `--advertise none`, or `--advertise a,b,c`, changes only what `hello` lists. Use that.
- A vulnerable control and a test for every new protection; run the unmodified tests first before planting bugs; three full runs.
- Anything Purser should change goes in "Requests to Purser", with the exact shape.

## Hand back

1. Every changed or new file under `Orchestrator/`.
2. `Orchestrator/reports/slice-3.md`: tests, planted bugs, the real-gateway runs, and the remote-worker channel's threat model in a short table (what each piece stops, and what it doesn't).
3. Steps for Matt to run the Mac worker.
4. Any "Requests to Purser".
