# Prompt for ChatGPT: build Bosun's first slice

Attach these files from the repository (they are the ground truth; the prompt summarizes them):

- `AGENTS.md`
- `gateway/protocol.md`
- `docs/proposals/64-bosun-capabilities-and-purser-integration.md`
- `gateway/device/purser_person.py` and `gateway/device/purser_agent.py` (a working wire client to copy patterns from)

Then paste everything below the line.

---

You're building the first slice of **Bosun**, an agent orchestration service. It sits on top of **Purser**, an authority gateway for AI agents that already exists and is attached. Purser gives each agent task bounded, expiring, revocable authority and performs every effect itself: mail, document writes, sends, and HTTP calls. Bosun coordinates the work: which step runs next, which worker does it, what happened, and how to recover after a crash.

Another engineer (Claude) is changing Purser at the same time. **You don't touch Purser.** Everything you build lives in a new top-level `bosun/` folder and talks to Purser only through its wire protocol.

## The creative direction

**Bosun is an untrusted client, not part of the trusted base.** That's the central design choice, and it differs from note 64's recommendation on purpose. Note 64 proposes a workflow contract enforced inside Purser. We're starting the other way round: Bosun holds ordinary Purser grants and uses ordinary operations. Purser enforces every limit. Where a property genuinely can't be expressed with ordinary grants, write it down as a finding. Don't work around it inside Bosun.

So, concretely:

1. **Bosun never decides authority.** It decides *scheduling*. If Bosun's database says a worker may do something, that means nothing; only a Purser grant does. A compromised Bosun can waste its own budget or schedule badly, but it can't exceed the grants it was given.
2. **Every authority split is a Purser `handle.derive`** (or `agent.invite` for remote workers), narrower than its parent. Each worker gets its own narrow handle. Never hand a worker the coordinator's handle.
3. **Bosun's state is a scheduling ledger, not a second authority ledger.** Purser is authoritative for grants, budgets, versions, and effect outcomes. Bosun stores references to those facts and reconciles from Purser after a crash.
4. **Durable before acting.** Every command Bosun sends to Purser is first written to an outbox with a stable command ID. Mutating Purser operations carry that ID as `idem` where the protocol supports it. After a crash, Bosun replays the outbox with the same IDs and never mints a new ID for an operation that might already have happened.
5. **Uncertain is a real state.** If Purser returns `uncertain` for a send, the step stays `uncertain` until reconciled. It is never "probably failed, try again".
6. **Workers are hostile until proven otherwise.** A worker's "done" is a claim. The result counts when Bosun reads the exact object version from Purser and checks it.
7. **Small and finite.** One fixed workflow, finite limits on everything, no general planner, no plugin system, no distributed anything. One process, one SQLite file.

## The first workflow (D22)

A **report workflow** with a fixed graph:

```
analyst-A  (reads input-A, writes draft-A) ─┐
                                            ├─> assembler (reads draft-A, draft-B; writes report)
analyst-B  (reads input-B, writes draft-B) ─┘                 │
                                                              v
                                       sender (reads report; mails it to one recipient)
```

- **Analysts** may read only their own input and write only their own draft.
- **The assembler** may read both drafts and write only the report.
- **The sender** may read only the report and send it once, to one recipient.
- Anything outside the sender's grant (say, another recipient) goes through Purser's approval step. A person approves on their paired device. Bosun only relays the approval ID and never signs anything.
- **Workers are deterministic Python functions** for now: the analyst upper-cases its input, the assembler concatenates the drafts with headings. No model calls. Enforcement results must not depend on model behavior.

## Purser operations you can use

These exist today. See `protocol.md` for exact arguments and replies.

- `handle.derive {for, ops, objects?, recipients?, expires_in, max_sends?, max_recipients?, endpoints?}`
- `handle.revoke`
- `handle.describe`
- `obj.read {object, version?}`
- `obj.write {object, expect_version, data}`
- `mail.send {to, subject, body, idem, cc?, bcc?, attachments?, approval?}`
- `approval.request {op, args}`
- `agent.invite {name, ops, expires_in, ...}` and the remote `{"enroll": ...}` frame (see `purser_agent.py`)
- `status.get {decision}`: reconcile one of *your own lineage's* decisions (as of today, other lineages are refused with `unknown_decision`)

These are **landing in Purser soon**. Design for them now, behind a flag or a clear seam:

- **Object views on derive and invite:** `writes: [object ids]` limits which objects `obj.write` may change, and `pins: {object id: version}` makes an object readable only at that version. Use both: analysts get `writes=[their draft]` and `pins={their input: v}`.
- **`idem` on `obj.write`:** the same ID returns the first result instead of writing twice.
- **Approvals also count against the requester's own budget pools**, so one-send pools hold across approvals.
- **HTTP results** separate "the request was delivered" from "the service said 2xx". You don't need HTTP in this slice.

## What to build

In `bosun/`:

1. **`bosun/client.py`**: a `PurserClient` *protocol* (a `typing.Protocol` with one method per Purser operation Bosun uses), plus:
   - **`WireClient`**, the real implementation over the remote signed protocol. Copy the patterns from `purser_person.py` / `purser_agent.py`. Don't import them, so Bosun stays standalone.
   - **`FakePurser`**, an in-memory test double that enforces the same rules Purser does for the operations used. It narrows on derive, binds handles to peers, checks scope on read and write, keeps object versions, keeps budgets, and replays `idem`. It should support switches that make it misbehave: lose a reply, crash between steps, report `uncertain`.
2. **`bosun/ledger.py`**: the SQLite ledger with these tables:
   - runs;
   - steps (states: blocked, ready, assigned, running, result_available, failed, cancelled);
   - attempts (with a generation number);
   - the outbox (command ID, exact request, status, reply);
   - artifact references (object, version, digest).

   Every state change is one transaction. Keep scheduling state separate from effect state: a step can be `result_available` while its send is `uncertain`.
3. **`bosun/workflow.py`**: the fixed report template and the scheduler. It finds ready steps, derives each worker's narrow handle, runs the worker, and checks the result by reading the exact version back.
4. **`bosun/recovery.py`**: startup reconciliation. Replay the outbox with the same command IDs, rebuild step state from Purser facts (versions via `obj.read`, effects via `status.get`), and never invent success.
5. **`bosun/cli.py`**: `bosun run`, `bosun status <run>`, `bosun stop <run>` (stop revokes the run's handles through Purser, then records it), `bosun resume <run>`.
6. **`bosun/README.md`** and **`bosun/protocol.md`**: what Bosun stores, the states, and exactly which Purser operations it calls with which arguments.
7. **Tests** (`bosun/tests/`, pytest, run against `FakePurser`). Each one checks state through the fake's records, not Bosun's own claims:
   - the happy path: four steps, one mail sent;
   - Bosun crashes after every outbox write, and on restart replays and ends with exactly one mail;
   - a lost reply on `mail.send` yields `uncertain`, which reconciliation settles;
   - an analyst tries to write the other analyst's draft, or its own input, and Purser refuses;
   - a worker claims "done" without writing, and Bosun doesn't advance;
   - a stale attempt (generation 1) returns after replacement, and its result is ignored;
   - `stop` revokes, and later worker calls are refused;
   - the sender tries a second recipient, and it's refused without an approval.

   Mirror the repository's testing style: each important protection gets a test that **fails** when that protection is switched off in Bosun or in the fake. Say which switch proves which test.

## Constraints

- Python 3.12, standard library plus `cryptography` only.
- Bosun must not import anything from `gateway/` and must never read Purser's database.
- No invented Purser operations. If you need one, list it under **"Requests to Purser"** in `bosun/README.md`, with the exact shape and why. That list is the most valuable output after the code.
- Match the style in `AGENTS.md`: plain names, short docstrings, no framework, finite limits as named constants.
- Don't edit anything outside `bosun/`.

## What to hand back

1. Every file under `bosun/` in full.
2. A short **design note**: the states, the crash-recovery argument (why a restart can't send twice), and the places where ordinary grants weren't enough.
3. **"Requests to Purser"**: each needed operation or field, with its exact shape and the attack or failure it prevents.
4. Anything in `protocol.md` or note 64 you think is wrong or unclear.
