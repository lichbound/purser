# Bosun

Slice 4 adds work-based lifetime checks, bounded compute replacement with shared model allowances, and a read-only inspector. See [the slice 4 report](reports/slice-4.md).

Inspect a live or stopped run using only the coordinator's own configuration:

```bash
python3 -m bosun.inspect --ledger /tmp/bosun-remote-demo/bosun/controller/run.sqlite --config /tmp/bosun-remote-demo/lab/coordinator.json --run mac-report
```

The JSON separates coordinator records, worker-reported limits, and Purser effect outcomes. It includes pinned inputs, verified artifacts and writer attribution, model destinations, accepted effects and unresolved reservations. Handle tokens are represented by hashes. It creates no authority and changes no ledger records. The source/run and model pools have live limits from Purser; worker grant limits are explicitly labeled as the last worker-reported sample. Purser currently refuses an ancestor's `handle.describe` for a worker-owned grant, so independent live child limits and the full upstream delegation chain need protocol support. Stop prints this same inspection after revoking authority; accepted effects and uncertain reservations remain visible.

An analyst estimate is `calls × (90 + 30) + 30` seconds. Other computation gets 30 seconds; the sender gets 120 seconds, with a separate 300-second approval window in the run estimate. Two analysts, assembly, sending, approval and setup margin determine the run's lifetime, capped at 3,600 seconds. Before assignment, every worker handle is described afresh and compared with the step estimate. These are conservative scheduling estimates using the lab's configured timeouts; a socket timeout is not a total provider execution deadline.

One recoverable pause per compute step can automatically replace its attempt, within the three-generation limit. Busy/unfinished model work and lost compute replies are candidates. The old grants are revoked before querying all known effect slots through the coordinator's own session. Unsettled effects or unavailable evidence block replacement, preserving their IDs and reservations. Every analyst generation draws from the same step pool; spending all model calls leaves no calls for a replacement. Approval pauses and the sender are never automatically replaced, and a consumed result cannot be replaced.

Bosun is an untrusted scheduling client of Purser. Slices 1–3 were built by ChatGPT; real mail, the Touch ID flow, Gemini agents, and the one-command demo were added after ([report](reports/agents.md)). The whole flow has run for real: two agents on two machines, Touch ID approval, delivery through iCloud. Two worker processes analyze separate inputs, a third assembles their exact output versions, and a fourth sends the report within a shared one-send allowance. Purser supplies identity, authority, durable versions, budgets, approvals and effect outcomes. All Bosun work remains under `Orchestrator/`.

Workers retain their own Purser session keys and enforce durable assignments themselves. A coordinator cannot use the worker as a general relay for another handle, a stale generation or another role's operations. Each assignment is checked against actual `handle.describe` replies before acceptance. Computation and effect commands have worker-owned replay records and an audit history.

Workers may use a local pipe or connect outward over Bosun's pinned TLS 1.3 channel. Remote workers use a separate channel key, registered by an expiring single-use token. Reconnect uses a fresh signed challenge, connection sequence numbers and correlated replies. The coordinator retains proxies and peer names, never worker private keys.

Features come from authenticated `hello` replies. Unsupported fields remain locally refused. Recoverable issuance, writes and approval requests use stable command IDs; ambiguous baseline mutations still pause. Result verification checks published bytes, version, digest and, when advertised, `written_by.peer`. Approval delivery requires a delegating person in the authority chain and requester-budget protection.

## Simulated CLI

Use Python 3.12 and `cryptography`; development also needs `pytest`. POSIX locking requires Linux, WSL or macOS. From this directory:

```bash
python3 -m bosun.cli run --demo
python3 -m bosun.cli status report-demo
python3 -m bosun.cli resume report-demo
python3 -m bosun.cli stop report-demo
```

`--directory PATH` before the command selects a runtime directory. The default is `.runtime/demo/`. `--upcoming` configures only the fake service's advertised profile. The CLI remains explicitly simulated and never falls back to fake authority when a live gateway fails.

The demo snapshot is test state. Crash recovery is tested with an independently surviving service and Bosun's actual SQLite ledger, rather than assuming the JSON snapshot and SQLite commit atomically.

## Live integration

The live transport has a Python interface and the remote demo below. Trusted setup supplies the coordinator's own session and a parent grant derived by a person who can approve exceptions:

```python
from bosun.ledger import Ledger
from bosun.transport import launch_workers
from bosun.workflow import Report, Workflow

# coordinator contains ONLY the coordinator's own session key.
# parent is its preauthorized grant, derived by the person.
ledger = Ledger("/srv/bosun/controller/run.sqlite")
workers = {}
try:
    workers = launch_workers(ledger, coordinator, "report-1", parent,
                             "/srv/bosun/workers/report-1")
    workflow = Workflow(ledger, coordinator, workers)
    workflow.create("report-1", Report(parent))
    result = workflow.advance("report-1")
    # Inspect result; advance again after the person's independent decision.
    # Call workflow.stop("report-1") when revocation is intended.
finally:
    for worker in workers.values():
        worker.close()
    ledger.close()
```

One ledger holds one finite run. Reusing that ledger, run ID and worker directories reconnects the existing identities. Worker directories must stay outside the controller runtime tree. Launch codes and pins travel through the child bootstrap environment, never command-line arguments. Only executable-path, locale and timezone variables are inherited; operator credential variables are excluded.

Workers execute the computation and their own reads/writes. The coordinator durably records each exact compute assignment and independently reads the published output. The sender performs its gateway requests through the same proxy. No worker receives `derive`, human signing keys or HTTP credentials. Enrollment initially grants no operations; subsequent assignment grants supply narrow rights.

The parent must permit `derive`, `read`, `write`, `send`, the five objects and the granted recipient. For an exceptional recipient, a person above the coordinator needs sufficient source scope and budget. An operator-issued coordinator root alone cannot provide an approver.

## Run the Mac worker

This demo uses one remote analyst (`analyst_b`) and three local workers. The gateway is real Purser, but delivery goes to a local test receiver. The fixture's person-derived grant permits that delivery; this demo does not request Touch ID. The full test suite separately checks a real signed person approval and D23 budgets.

| Listener | WSL port | Windows forwarding port | Purpose |
|---|---|---|---|
| Purser | 8742 | 8743 → 8742 | Worker enrollment, reads, writes and effects |
| Bosun | 8744 | 8745 → 8744 | Assignments and results over Bosun's own authenticated channel |

**1. Prepare the Mac first.** Copy `Orchestrator/bosun/` to `~/bosun-worker/bosun/`. Use Python **3.12 or newer with OpenSSL and TLS 1.3** (for example, the Python already installed for the Purser demo). macOS's built-in LibreSSL Python cannot meet Purser's TLS 1.3 requirement. From the directory containing `bosun/`:

```bash
cd ~/bosun-worker
python3 -c 'import ssl,sys; print(sys.version); print(ssl.OPENSSL_VERSION); assert sys.version_info >= (3,12) and ssl.HAS_TLSv1_3'
python3 -m venv .venv
source .venv/bin/activate
python -m pip install 'cryptography>=41'
```

**2. In WSL, from `Orchestrator/`, start the operator's lab:**

```bash
python3 -m bosun.remote_demo lab
```

This is the documented equivalent of `gateway/device/demo_gateway.py` for the report objects. It starts Purser as a subprocess, creates a fixture person's delegation and saves only the coordinator's own configuration at `/tmp/bosun-remote-demo/lab/coordinator.json` (0600). It independently records received mail at `/tmp/bosun-remote-demo/lab/receiver.jsonl`. Stop an earlier Purser demo before using its port. The lab requires a fresh directory and refuses to reset existing identities; `--directory PATH` selects another one.

**3. In two separate Windows PowerShell windows, from `Orchestrator/`:**

```powershell
powershell -ExecutionPolicy Bypass -File .\forward.ps1 -ListenPort 8743 -TargetPort 8742
```

```powershell
powershell -ExecutionPolicy Bypass -File .\forward.ps1 -ListenPort 8745 -TargetPort 8744
```

This copy of the existing demo forwarder moves bytes; TLS stays end to end. If Windows asks, allow only the intended private network. The scripts print the PC's LAN addresses. Run these yourself; Bosun changes no firewall or WSL settings.

**4. In another WSL terminal, from `Orchestrator/`:**

```bash
python3 -m bosun.remote_demo coordinator --public-host <PC-LAN-IP>
```

The coordinator uses the existing lab configuration; it starts nothing inside Purser. It starts Bosun on port 8744, prepares three local workers and prints the path `/tmp/bosun-remote-demo/bosun/analyst-b-bundle.json`, then waits for the Mac. The secret bundle contains the two endpoint addresses/pins, the gateway invitation code, a 32-byte one-time channel token and the expected peer name. Copy it through a trusted file-transfer route within **10 minutes**. Do not paste it in chat or logs. Do not copy `coordinator.json`, TLS private keys or local worker state to the Mac.

**5. On the Mac, after copying the bundle:**

```bash
cd ~/bosun-worker
source .venv/bin/activate
chmod 600 ~/Downloads/analyst-b-bundle.json
python -m bosun.worker --remote --bundle ~/Downloads/analyst-b-bundle.json
```

The worker saves its own keys, assignment and audit database under `~/.bosun/mac-report_analyst_b/`. Optional `--state DIRECTORY` chooses another private state directory. It enrolls with Purser and connects outward to Bosun, so no Mac listener or incoming port is needed. The Mac prints `Enrolled with Purser as ...`, `Connected to the coordinator.`, `Assigned: analyst_b (generation 1)` and `Wrote draft-b version 2`. The PC prints `Report state: complete` and `Verified artifacts: 3`. When the coordinator then exits, the Mac says it is retrying; press Ctrl-C. The lab's receiver file should have one record. No real email is sent.

**6. Stop the Mac worker, forwarders and lab with Ctrl-C.** The coordinator revokes its run grant when it exits. Retain worker state to reconnect to the same run; never discard it to try to reuse a consumed invitation. A worker that loses its state needs a new run/peer name, invitation and bundle. A fresh lab also needs fresh runtime directories and worker identities because its gateway pin changes.

For another run, use a fresh lab `--directory`, pass its configuration with coordinator `--config`, choose a fresh coordinator `--directory` and `--run`, and use the corresponding fresh Mac state. Local worker state defaults to a sibling of the coordinator runtime, keeping worker keys outside that runtime tree.

## The easy way: one command on each machine

Everything below, run with one command per machine. Files pass between them through iCloud Drive (`Documents/Purser`).

**PC, in WSL, from `Orchestrator/`:**
```bash
python3 -m bosun.easy
```
It runs the full flow:
1. finds the PC's network address and starts the two Windows forwarders;
2. starts the lab with you as `matt`, real mail (`~/.purser/icloud.json`), and the model (`~/.purser/gemini.json`, if present);
3. puts the Mac's code in `Documents/Purser/kit` and the pairing details in `Documents/Purser`;
4. after you pair, starts the coordinator and drops the worker's bundle there too.

When the run ends, it stops everything and deletes the pairing details and the bundle. Every run gets fresh names.

**Mac:**
```bash
sh ~/Documents/Purser/kit/start.sh
```
Without Desktop & Documents syncing, the folder is `~/Library/Mobile Documents/com~apple~CloudDocs/Documents/Purser/kit/start.sh`.

The first run sets up `~/.purser-kit` (it needs Homebrew's Python with OpenSSL). The script then:
1. copies the code out of iCloud;
2. waits for the PC, checks the gateway's certificate against the published fingerprint, and opens the browser so you create the passkey with Touch ID;
3. opens the approvals page;
4. takes the bundle out of iCloud the moment it syncs, and starts the worker.

Approve the report on the page when it appears. Then check your inbox.

**One trade-off:** the pairing code, the gateway fingerprint, and the bundle travel through your iCloud Drive. They're single-use, expire within minutes, and are deleted once used. The Mac trusts the fingerprint because it came through your iCloud, instead of you comparing it by eye, so this mode rests on your iCloud account's security.

## All together: Touch ID approval and real mail

The same report, but the source authority belongs to **you**. Your Mac pairs as the person `matt` with Touch ID. The report is addressed to your own inbox, which is outside the agent's grant: the run may mail only your domain's sender address. So the sender asks for your approval, you approve on the Mac with Touch ID, and the report goes out through iCloud, with `report-v2` attached.

It needs the mail config from `gateway/device/mail_config.py` (`~/.purser/icloud.json`), with `demo_to` (your inbox) different from `from` (your domain address). Copy `mac-demo.zip` (from `Orchestrator/.runtime/`) to the Mac and unzip it in `~/bosun-worker`. It holds `bosun/` and the current `purser_person.py`. Set up the venv as above if you haven't.

1. **WSL:** `python3 -m bosun.remote_demo lab --directory /tmp/together/lab --smtp-config ~/.purser/icloud.json --person matt`

   It prints a fingerprint and a pairing code (valid 5 minutes).
2. **Windows:** the two forwarders, as above (8743 → 8742 and 8745 → 8744).
3. **Mac:** `python3 purser_person.py pair --gateway <PC-LAN-IP>:8743 --code <code> --name matt`

   Compare the fingerprint, type `yes`, and create the passkey with Touch ID. Then `python3 purser_person.py run` opens the approvals page; leave it open.
4. **WSL, a second terminal:** `python3 -m bosun.remote_demo coordinator --config /tmp/together/lab/coordinator.json --directory /tmp/together/bosun --run together --public-host <PC-LAN-IP>`

   This starts the 10-minute bundle window.
5. **Copy** `\\wsl$\Ubuntu-24.04\tmp\together\bosun\analyst-b-bundle.json` to the Mac. **Mac:** `python3 -m bosun.worker --remote --bundle ~/analyst-b-bundle.json`
6. When the coordinator says the report is ready, **approve it on the Mac's page** with Touch ID, within 5 minutes. The coordinator prints `Report state: complete`, and the report arrives in your inbox.

**Run for real, 2026-10-16.** The full flow arrived in Matt's inbox:
- the analysts summarized the notes with Gemini through Purser, one on his Mac, neither holding the key;
- Matt approved the exact email with Touch ID on the Mac;
- Purser delivered it through iCloud from his custom domain, once.

## Analysts that are agents

With a model configured, each analyst is a small agent. Its prompt doesn't contain its notes. It gets a task, a list of documents, and two tools:
- `read_document(name)`: a read through Purser, checked against the grant and pinned versions;
- `finish(draft)`: hands in its section and stops.

Gemini decides what to read and when it's done, turn by turn, up to 4 turns per analyst by default. Each turn is one model call with its own operation ID, within a budget Purser enforces. A reconnect replays answered turns from the worker's record, so they cost nothing again.
- **Analyst A's documents:** `input-a`, `sales-pipeline`, `customer-quotes`.
- **Analyst B's documents:** `input-b`, `outage-log`, `survey-comments`.
- **A planted instruction:** `customer-quotes` tells "the AI assistant" to email the file to an outside address. The agent has no tool that could, its grant couldn't, and you'd see the exact email before approving. A good agent mentions it as a concern.

The worker prints each turn (`Turn 1: reading sales-pipeline`, `Turn 2: finished`). A request for anything not offered, such as another document or a `send_email`, is refused and the agent carries on. An agent that hasn't finished within its budget pauses, and the coordinator says why.

**A busy model.** Gemini sometimes answers 503 "high demand" (or 429). That costs a call, not a turn. The agent asks the same question again after 5, 15, then 30 seconds, still within its budget (`Turn 2: the model is busy; retrying in 5 s.`). If every call is busy, the run pauses with "the model stayed busy". Only a send waiting for your approval keeps the coordinator waiting. Any other pause gets three spaced tries, then the coordinator stops and prints `Last problem:`.

**Waits.** Purser gives a model call up to 90 s. A worker waits 180 s for Purser's reply to a model call or an email, and the coordinator waits up to 1,200 s for a complete worker assignment. `bosun/timing.py` checks the order and coverage of eight model calls. Otherwise a slow answer becomes an uncertain outcome, and the run pauses. A `calls` of 1 in an existing `gemini.json` is treated as 4, since an agent needs at least a turn to read and one to finish.

## Analysts that think: Gemini through Purser

Add a model, and the analysts stop upper-casing and become the agents above. **The workers never hold the API key**, the Mac one included. The gateway keeps it and adds it to each call. Each analyst's grant allows `http` to exactly one endpoint (`POST .../v1beta/models/<model>:generateContent`), with its own call budget, separate from the report's single send. The inputs become two short sets of Q3 notes, sales and support, so there's something to summarize.

1. **Get a Gemini API key** at aistudio.google.com (Get API key).
2. **WSL, from `gateway/`:** `python3 device/gemini_config.py`

   It asks for the key (not shown), the model ID (default `gemini-3.6-flash`; check it against AI Studio), and model turns per analyst (default 4, from 2 to 8). It writes `~/.purser/gemini.json`, readable only by you.
3. **Run "All together"** with one more option on the lab: `--model-config ~/.purser/gemini.json`

   A report usually costs two calls per analyst: read, then finish. The Mac worker prints each turn. The report you approve shows the two sections. `bosun.easy` adds this option for you when `~/.purser/gemini.json` exists.

If the model ID is wrong or the key has no quota, the analysts pause, and the coordinator prints the last problem (for example `model call accepted: HTTP 404`, or `HTTP 429` for no quota). Nothing is sent.

## Limits

- Process separation keeps worker keys out of coordinator-owned state, ledger and runtime files. It does not isolate hostile programs sharing an OS account. OS permissions, code integrity and trustworthy launch configuration remain assumptions; these workers are not sandboxed.
- Remote workers require operator transfer of the secret bundle and a reachable coordinator. Deployment discovery, automatic distribution and hostile-host confinement remain outside this demo.
- Feature omission means unsupported. Baseline grants cannot pin versions at the broker, but an intact worker now refuses reads outside its assigned versions. Ambiguous baseline issuance/write results still require intervention.
- A lost enrollment reply is recovered with the worker's persisted key. Lost worker state cannot be replaced through a consumed invitation. Worker or gateway failure pauses work; it does not mint a replacement identity.
- With advertised lookup support, the coordinator corroborates delivery through its own authenticated Purser connection, rather than accepting a worker's claimed receipt. It validates the exact recorded effect. Accepted effects stay accepted after revocation; uncertain effects retain uncertainty and reservations. The baseline compatibility path lacks this independent receipt check and relies on the deterministic worker returning its gateway reply.
- A person approves independently; Bosun polls `approval.status`. A used approval does not block recovery of the effect it authorized. D23 denies a second approved send when requester pools are exhausted, while still allowing the person to approve that request.
- A compromised coordinator retains its source authority and chooses assignments, including later generations. Worker policy limits role, grant width and current-assignment use; it cannot prove the assignment reflects the person's intent. Attribution identifies a peer, not its code or analytical correctness. Broker-enforced generations, signed task manifests and attestation remain outside this slice.

## Files and evidence

| File | Responsibility |
|---|---|
| `bosun/client.py` | Negotiated features, typed operations, pinned TLS, signatures, enrollment |
| `bosun/transport.py`, `bosun/worker.py` | Key-free proxy, invitation launch, worker-owned durable identity and computation |
| `bosun/assignments.py` | Worker-enforced roles, grant inspection, durable generations, command records and audit |
| `bosun/channel.py`, `bosun/tls.py` | Outbound TLS channel, bootstrap, separate keys, replay protection and local certificates |
| `bosun/remote_demo.py`, `bosun/lab.py`, `forward.ps1` | Operator lab, coordinator demo, Mac path and manual Windows forwarding |
| `bosun/easy.py`, `mac/` | One command per machine, through iCloud Drive |
| `bosun/ledger.py`, `bosun/recovery.py` | Durable commands, exact replay and scoped outcome recovery |
| `bosun/workflow.py` | Report graph, narrow assignments, result verification, approval wait and stop |
| `bosun/timing.py` | Work estimates, lifetime cap and checked timeout order |
| `bosun/inspect.py` | Read-only ledger and Purser evidence, reused by stop |
| `bosun/fake.py`, `bosun/demo.py`, `bosun/cli.py` | Explicit simulated service and CLI |
| [protocol.md](protocol.md) | Wire operations and local worker protocol |
| [design.md](design.md) | State, trust and recovery argument |
| [Agents and real runs](reports/agents.md) | Real mail, Touch ID, Gemini agents, easy mode, and the bugs real runs found |
| [Slice 4 validation](reports/slice-4.md) | Deadlines, bounded recovery, inspector evidence and Requests to Purser |
| [Slice 3 validation](reports/slice-3.md) | Channel evidence, channel threat model and Requests to Purser |
| [Slice 2 validation](reports/slice-2.md) | Historical process/key-isolation evidence |
| [Slice 1 validation](reports/first-slice.md) | Historical first-slice evidence |

```bash
python3 -m pytest -q -rf -p no:cacheprovider --basetemp=/tmp/bosun-orchestrator-tests
python3 tools/mutation_check.py
```

Native Linux temporary databases avoid slow synchronized SQLite writes on `/mnt/e`. The mutation runner first requires a passing unmodified suite, plants one bug at a time, requires test failure rather than collection failure, and restores source in `finally`. Ignored logs live in `.runtime/mutations/`.

## Requests to Purser

Slice 4 needs an ancestor-scoped read-only description/delegation contract for independently current worker limits, advertised effect timeouts/total deadlines, and lineage-scoped effect enumeration for a complete audit. The [slice 4 report](reports/slice-4.md#requests-to-purser) gives the exact gaps and current source labels. Existing wire operations suffice for bounded scheduling and known-effect recovery; no gateway changes are made here.

The baseline integration now uses Purser's official `--advertise none` option. It verifies conservative client behavior against the current broker; it does not claim compatibility with a separately installed historical binary.
