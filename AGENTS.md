# AGENTS.md

Instructions for AI coding agents and new contributors working in this repository. Read this first, then the handoff block at the top of [README.md](README.md), [STATUS.md](STATUS.md), then [SPEC.md](SPEC.md).

## What this project is

**Purser** is an authority gateway for AI agents. It sits between agents and the tools that act for them: mail, documents, plain messages, and HTTP APIs. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself and records who authorized it.

**Bosun**, in `Orchestrator/`, is an agent orchestrator built on Purser as an ordinary, untrusted client. It never imports Purser code. It has its own [README](Orchestrator/README.md), tests, and reports. Purser's invariants below don't bend for it: if Bosun needs something, it's a request to Purser.

It's a **research prototype in Python**, tested against sandboxed, hostile agents. It is not production software.

**Matt is the sole decision-maker.** Decisions are logged in [docs/decisions.md](docs/decisions.md) as D1, D2, and so on. Don't make a design decision that belongs to him. Propose it, with a recommendation, and wait.

## The ideas you need

| Idea | In one line | Where |
|---|---|---|
| **Grant / handle** | A grant is a bounded piece of authority: operations, objects, recipients, endpoints, an expiry, and budget pools. A handle is the secret token that names it, bound to one peer | `purser/broker.py` (`Grant`) |
| **Narrowing** | A derived grant can only be narrower than its parent, never wider. Every grant in the chain must stay live | `_check_narrower` |
| **Shared budgets** | Pools are shared down a whole delegation tree. "One email" means one, across sub-agents, retries, and crashes | `pools` table |
| **The commit path** | Every external effect goes through: admit → pause point → recheck → reserve and record a durable intent (one transaction) → prepare → final check → hand off → settle. A failure during handoff is `uncertain`, never assumed harmless | `Broker._dispatch` |
| **Operation IDs** | `idem` makes a request safe to repeat: the same ID returns the first result; the same ID with different content is `replay_mismatch` | `_replayed` |
| **Approvals** | An agent can ask for one exact effect outside its grant. Only a delegating *person* can approve it, signing the exact text they were shown with their key or passkey. It's single use, and never widens which operations a grant has (D18, D19) | `approval_*`, `display.py` |
| **People and devices** | People are enrolled with keys or passkeys on their own devices. They add and remove devices with signed actions. The operator can enroll only a first key; after that, recovery waits 72 hours and any device can cancel it (D20) | `register_human*`, `person_*`, `begin_enrollment` |
| **Remote sessions** | Remote agents sign every request with a session key, over TLS with a pinned certificate. A delegator invites one with a single-use code | `broker_server.py`, `remote.py`, `invite` |
| **Elapsed time** | Two counts (D7). `now()` is for deadlines that end authority and takes the larger estimate. `measured()` is for waits that grant authority and counts only measured time. An uncertain clock pauses deadline work | `purser/clock.py` |
| **Tools** | Mail (the gateway composes and reads back every message), plain sends, document writes, and HTTP (the gateway holds the credential and redacts it) | `mail.py`, `http_tool.py`, `adapters/` |

## Layout

```
README.md          gateway-first overview; the handoff block at the top is replaced each session
STATUS.md          shared current status, review/hardware/deployment evidence, outstanding work and integration requests
SPEC.md            the current specification: authority model, gateway, evidence, limits, open questions
AGENTS.md          this file
docs/decisions.md  every decision, dated, with explicit amendments
docs/              numbered design notes, proposals, and reviews (background)
archive/           historical reviews and filed proposal packets (see archive/README.md)
gateway/
  purser/          the package
    broker.py        all authority checks, the commit path, approvals, people, invitations, HTTP
    broker_server.py the broker as a process: wire protocol, control channel, remote/TLS listener,
                     pairing and enrollment frames, pause points
    clock.py         VirtualClock (tests) and ElapsedClock (a real gateway)
    http_tool.py     endpoints, strict URL parsing, the HTTP client, redaction
    mail.py          address grammar, composition, read-back check
    display.py       the exact text a person approves
    remote.py        signed messages: remote requests, approvals, person actions
    webauthn.py      passkey assertion checks
    portal.py        the portal's sessions, views and decisions
    fronts.py        starts the two sandboxed listeners and checks all they send
    portal_web.py, agent_front.py, in_sandbox.py   what runs in those sandboxes; imports no gateway code
    store.py, filestore.py, journal.py, receiver.py, wire.py, sandbox.py
  harness/         the lab: starts the broker process, sandboxed puppets, receiver, observer,
                   test web service. Never imports broker code
  adapters/        untrusted tool renderers, run sandboxed
  sdk/             purser_client, the agent-side SDK (D27); purser_mcp, an MCP server on it (D29);
                   examples/expense_filer.py; speaks only the wire protocol
  service/         setup.sh: a new gateway from one command (D36); install.sh: the gateway as a systemd user service (D28); purser/service.py
                   and purser/admin.py are the service and its operator CLI; purser/pane.py,
                   operator_views.py, health.py, and pane_assets/ are the operator pane
  device/          the person's device helper, a remote agent CLI, the Mac demo
  redteam/         attack scripts and outside red-team rounds
  tests/           model tests (in-process broker)
  tests/process/   tests across real processes, sandboxes, TLS, crashes
  reports/         dated step reports and documentation/review records
  protocol.md      the wire protocol, kept exact
Orchestrator/      Bosun: bosun/ (client, workers, workflow, channel, lab, easy mode), mac/, tests/, reports/
```

## Running the tests

Purser runs on Linux. On Windows, use WSL2 with Ubuntu 24.04:

```bash
wsl -d Ubuntu-24.04 -u root -- apt-get install -y bubblewrap python3-pytest python3-pytest-xdist python3-cryptography
```

While working, run only the files the change touches, from the checkout:

```bash
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/Purser/gateway && python3 -m pytest -q -rf tests/test_push.py tests/process/test_push_service.py"
```

Useful variants: `-x` to stop at the first failure, `--lf` to rerun only the last failures, `-m "not realtime"` to skip the tests that wait on the wall clock, `tests --ignore=tests/process` for the model tests alone. The test files changed since the last commit: `$(git diff --name-only --relative HEAD -- tests | grep "/test_.*\.py$")`.

At a checkpoint, run the suites from a copy on WSL's own disk. Importing from `/mnt/e` makes every process test several times slower, and the copy can't change under a long run:

```bash
wsl -d Ubuntu-24.04 -- sh /mnt/e/Concepts/Purser/tools/checkpoint.sh [gateway|bosun|all]
```

It holds `/tmp/purser-tests.lock`, so only one heavy run happens at a time, uses `-n auto` when xdist is installed, and keeps logs in `~/purser-run/logs/`.

From Git Bash, prefix with `MSYS_NO_PATHCONV=1` so paths aren't rewritten. Keep `-rf`, so a failure is named even when you only keep the last lines of output. pytest's cache lives in `/tmp/purser-pytest-cache/`, outside the repo. A few tests run in real time on purpose; they carry the `realtime` marker (`test_real_clock.py`, HTTP timeouts, slow acknowledgments).

The demo for a real Mac is in [gateway/device/README.md](gateway/device/README.md).

Bosun's tests run the same way from `Orchestrator/`; against the current Locker-enabled gateway, use the disposable file profile:

```bash
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/Purser/Orchestrator && PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p bosun_file_profile --basetemp=/tmp/bosun-tests"
```

Its whole demo is one command per machine; see [Orchestrator/README.md](Orchestrator/README.md#the-easy-way-one-command-on-each-machine). It uses Matt's own files, `~/.purser/icloud.json` (mail) and `~/.purser/gemini.json` (model key). He writes them with getpass scripts. **Never read or print them.** Real mail goes out only after Matt confirms it: typing `send`, or approving with Touch ID.

## Invariants that must never regress

If a change would weaken any of these, stop and ask.

1. **Agents never set their own identity.** The peer name comes from the connection, or from a verified session signature, never from anything the agent sends.
2. **Authority only narrows.** Derive, invite, and approve can never produce authority wider than the source. An approval never adds an operation. For one approved effect, the source is what the approving person could sign for themselves, under a root they signed (D19-C1).
3. **Every check is repeated at commit and again before handoff.** Admission alone proves nothing.
4. **Nothing is refunded on a guess.** A failure during or after handoff is `uncertain`, and keeps its budget until the receiver's own answer settles it.
5. **The gateway builds every effect itself** and checks it before handoff: composed mail is read back in full; HTTP requests are parsed strictly. Agent-supplied raw messages or headers are refused.
6. **Credentials and keys stay where they belong.** Agents never see HTTP credentials. A person's private key never leaves their device. An agent's session key never passes through its inviter.
7. **Only a person approves, and they sign what they saw.** An agent never approves, not even its own delegate's request.
8. **State survives a crash.** Grants, budgets, intents, people, devices, sessions, invitations, and the clock are all in SQLite. A restart never revives revoked authority or resets a wait.
9. **Estimated time can end authority, never grant it.** Waits count only measured time.
10. **Denials don't leak.** An unknown object and an out-of-scope object get the same answer.

## How work is done here

**Each step follows the same discipline. Keep it.**

1. **Vulnerable builds.** Each protection has a named switch in `VULNERABILITIES` (in `broker.py`) that turns off exactly that protection. Tests run the attack on the real build *and* on that switch. The attack must fail on one and succeed on the other. That's how a test proves it can see the failure.
2. **Planted bugs.** After a change, plant small bugs one at a time (a script in your scratch space that edits, runs the relevant tests, and restores) and confirm each is caught. **Run the unmodified tests first and stop if they fail**: a collection error once made every planted bug look "caught". When one survives, add a test, or explain why it's equivalent.
3. **Independent observation.** Process tests check outcomes through the observer (the store files and the receiver's log) or the test web service's log, not through what the broker says it did.
4. **Test runs, leanly (Matt, 2026-10-17; revised 2026-11-26).** The tests are slow and heavy on Matt's machine.
   - **While working:** run only the test files the change touches. Don't rerun anything if nothing relevant changed since it last passed; reuse that result.
   - **Planted bugs:** aim them at the risky lines, and run only the relevant files with `-x`.
   - **At a checkpoint (before committing a step or slice):** `tools/checkpoint.sh`. That is one full run, plus the four files where flakes have shown up (`test_concurrency.py`, `test_crash.py`, `test_real_clock.py`, `test_push_service.py` in `tests/process/`) **three times in a row**. Add `bosun` or `all` when Bosun or the gateway's client-facing surface changed.
   - **One heavy run at a time** on Matt's machine. The checkpoint script's lock enforces it; don't start a full suite by hand while it is held.
   - **Speed:** run with `-n auto` (xdist). If a realtime test turns flaky under load, run it in a separate serial pass rather than slowing everything.
   - **Reviewing another agent's work:** run its suite once, in an isolated copy against the current gateway, rather than repeating its runs.
5. **Write it down.**
   - A short report in `gateway/reports/`.
   - Update `SPEC.md` (evidence, limits, open questions) and `gateway/protocol.md` (exact wire behavior).
   - Replace the handoff block in `README.md`, and add the step's row to `gateway/README.md`.
   - Update affected rows in `STATUS.md`, separating implementation/tests, independent review, hardware evidence and deployment. Link decisions and outstanding cross-project requests; do not rewrite dated reports as current status.
6. **Commit** (below).

## Conventions

- **Python**, idiomatic, matching the surrounding code. Matt is fluent; don't explain basics.
- **Test file basenames must be unique** across `tests/` and `tests/process/`. pytest can't collect two files with the same name.
- **Harness code never imports `purser.broker`** or anything behind it. It talks to the broker only through the control channel and the wire protocol.
- **The SDK (`gateway/sdk/purser_client`) never imports `purser`** at all. It depends only on `cryptography`, and never resends a request or invents an operation ID.
- **New tests** prefer the existing fixtures: `Office` in `tests/test_approval.py`, `make_setup` in `tests/process/conftest.py`, `Lab` in `harness/lab.py`.
- **Schema changes go through `purser/migrations.py`:** append a numbered migration, never edit or reorder a released one, and only add (no dropping or rewriting stored state). Save a database written by the previous step's code under `tests/fixtures/` when a migration needs one.
- **Line endings are LF.** When editing files from Windows, write with `newline="\n"`.
- **For multi-line edits from a shell**, write a small Python edit script to your scratch space and run it, rather than inline heredocs with nested quotes. Have it assert each old string occurs exactly once.

## Git

- **Commit with explicit paths.** Never `git add -A` or `git add .`.
- **Never commit `.obsidian/workspace.json`.** Matt keeps the folder open in Obsidian, and that file always changes.
- **Commit message:** a short summary line ("Gateway step N: …"), a paragraph on what changed and why, the test and planted-bug results, then the attribution line the session asks for.
- **Commit only when the step is done and verified,** or when Matt asks.

## Don't

- **Don't add new proposal notes** under `docs/proposals/` unless Matt asked for the decision they serve. Writing once outran deciding (review 56).
- **Don't change system or security settings** (firewall, WSL networking, certificates outside the lab). Give Matt the command and let him run it.
- **Don't weaken a check to make something work.** An example: the Mac's Python lacked TLS 1.3; the fix was a better Python, not TLS 1.2.
- **Don't force-kill Matt's apps.** If a folder is locked (VS Code, an Explorer window), ask him to close it.

## Where things stand

Use [STATUS.md](STATUS.md) for current implementation, validation, review, hardware and deployment status across Purser and Bosun. The README handoff identifies active work; SPEC.md §7–9 defines evidence, limits and open questions. Dated reports retain the results recorded at each step. Do not infer the live service's version or configuration from the checkout.

- **Record authority:** use [README.md](README.md) for the active handoff, [STATUS.md](STATUS.md) for current implementation/review/hardware/deployment state, [SPEC.md](SPEC.md) for current behavior and limits, and [docs/decisions.md](docs/decisions.md) for accepted decisions. Dated reports and older proposals are evidence/history, not a newer override.
- **Before adding a gateway test:** compare basenames across `gateway/tests/` and `gateway/tests/process/` to avoid pytest collection collisions; `test_basename.py` may appear in only one of the two directories.
