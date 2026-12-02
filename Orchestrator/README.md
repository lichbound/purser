# Bosun

See [the shared project register](../STATUS.md) for current validation, review,
hardware/deployment evidence and outstanding Purser integration requests. The
dated handoff below records slice 9's original delivery; its later
[Claude review](reports/slice-9.md#review-claude-2026-10-19) added regression tests.

**Slice 12 (2026-12-02, [report](reports/slice-12.md), D34-C1):** `python3 -m bosun.golden --person P --inbox ADDRESS` goes from a fresh install to one report and its one email: preflight, install with `init` answers, the first passkey in the portal, the mail account, connecting the agent, signed setup and the report, each approved on the phone, then evidence from the gateway's views. It is resumable, and it prints anything needing sudo, the portal or the phone. The hermetic run comes first (a loopback mailbox, `bosun.golden_sink`), then `--real` (your mail account and typed Gemini), then `--rehearse TAG` (upgrade, snapshot, restore, renewal). The VM run is next.

**Slice 11 (2026-11-26, [report](reports/slice-11.md), D34):** under a person-signed root, analysts call Gemini through Purser's typed `gemini.generate`: `python3 -m bosun.signed ... --model NAME [--max-output-tokens 8192] [--model-calls 2]` asks for that one operation, with one model and a token ceiling, and no raw endpoint. Workers refuse a wider model grant and send only the assigned model's `op.call`. Interim setups keep raw `http.send`. Next: `bosun golden` (slice 12).

**Slice 10 (2026-11-24, [report](reports/slice-10.md), D34):** `python3 -m bosun.signed` sets up a coordinator on a person-signed service. The person admits it with a zero-operation invitation; it asks for its exact scope; it adopts only that approval; and the scheduler renews it 24 hours before expiry, between runs, waiting rather than widening. Interim `service_setup` is unchanged. Next: typed Gemini (slice 11) and `bosun golden` (slice 12).

Slice 9 versions Bosun's persisted state, migrates legacy databases with a
saved copy, and refuses state written by newer Bosun versions. See [the slice 9
report](reports/slice-9.md). Slice 8 joined the standing service and scheduled
reports; slice 7 added evidence/metrics; slice 6 confined local workers.

> **Handoff (2026-10-19):** all three SQLite stores now use `user_version=1`:
> coordinator ledger, each worker's assignments/receipts/audit, and the remote
> channel registry. Writer opens save a mode-0600 sibling copy before migrating
> existing version-0 state, preserving IDs, keys, held effects and history.
> Read-only inspection/metrics never migrate. JSON formats declare schema 1;
> legacy reads are explicit and a schema field alone cannot invalidate an old
> schedule reservation. Historical fixtures come from slices 5, 7 and reviewed
> 8. Validation: **331 tests passed**, **252 subprocess-heavy tests passed
> three consecutive times**, and **12 planted bugs were caught**. No live
> service, identity, credential, Mac, timer or real provider was operated.

The first writer open upgrades old state; merely inspecting it does not. Copies
are `NAME.vVERSION.bak` beside each SQLite database (numbered suffixes avoid
overwriting an existing copy). Keep copies with the corresponding identities
and configuration. Restoring a database alone cannot undo external effects.
An unsupported future state version requires the matching newer Bosun or an
operator-coordinated restore. The full state/version contract is in
[protocol.md](protocol.md#persistent-state-formats-slice-9).

## Against the standing service

**Current integration boundary:** this setup uses interim operator-issued roots.
Purser step 36 implements signed root requests and refuses operator issuance
after configured signed-mode cutover. Bosun adoption/renewal is still outstanding
([W05/X01](../STATUS.md#bosun--purser-integration-requests)); these commands do not
provide a signed-mode setup flow. Existing finite authority keeps its original
expiry/revocation rules. This is separate from the earlier real manual demo.

Run these commands yourself in WSL from `Orchestrator/`. The service already holds mail/model credentials; Bosun never reads those files. Choose input files explicitly, or omit them for harmless sample notes:

```bash
python3 -m bosun.service_setup --state ~/.purser/service --person matt --recipient YOUR-INBOX --input-a /path/to/a.txt --input-b /path/to/b.txt
python3 -m bosun.schedule --config ~/.bosun/service/coordinator.json --directory ~/.bosun/service/runs --name weekly-report
```

Setup invokes `purser-admin doc add` to create five namespaced objects: two inputs, two drafts and a report. `--prefix`, `--peer` and `--directory` select a separate enrollment. It issues one interim person-owned root, invites `bosun-coordinator`, and enrolls with its own key. The directory is 0700 and configuration 0600. Inputs stay at their explicit initial versions. `--model-endpoint 'POST URL' --model-calls N` uses a credential already held by Purser; no model-key file is loaded. Lifetime is at most seven days; the default budget covers seven reports, including model calls. Advertised timing must still fit each finite run.

By default the coordinator may mail only `approval-required@bosun.invalid`, while the root also names your inbox. Mail to your inbox needs your signed approval on a paired device. To deliberately preauthorize unattended mail, give the same inbox as `--grant-recipient` and add `--confirm-send`. This explicitly authorizes that finite grant; setup itself sends nothing. The scheduler advances once and exits with 2 when paused. After approval, invoke it again to resume. It never approves or renews authority.

Install a systemd **user** timer explicitly:

```bash
sh service/install.sh --config ~/.bosun/service/coordinator.json --directory ~/.bosun/service/runs --name weekly-report --calendar weekly
```

Add `--print` to preview the units. There is no sudo, gateway-unit change or system setting change. `systemctl --user start bosun-weekly-report.service` resumes pending work immediately; use `journalctl --user -u bosun-weekly-report` to inspect it. A weekly timer does not extend a seven-day grant. Renewal needs fresh authority; phase 4's person-signed renewal is a Purser request. For a new interim enrollment use a fresh directory, prefix and peer after inspecting/revoking the old root. Never delete unfinished run state to restart it.

All schedule names/directories using the same coordinator configuration share one process lock and durable reservation beside it. An unfinished or uncertain run resumes its original ledger, workers and effect IDs. A completed run's effect-capable branches are revoked before another may reuse its outputs; unavailable evidence or held effects keep the reservation. Each ledger has atomic `controller/metrics.json` beside `controller/run.sqlite`, containing slice 7 metrics and an availability envelope. No pane code changes here.

Operator issuance has no idempotency contract. Interrupted setup records its last attempted phase and any known root in `setup.json`. A rerun refuses rather than issuing another root or key. Inspect the operator views, revoke unwanted roots, and use a fresh prefix/peer/directory. A lost enrollment reply may need operator assistance; Bosun never guesses a handle.

## Two machines on the service

```bash
python3 -m bosun.easy --service ~/.purser/service --public-host PC-LAN-IP --recipient YOUR-INBOX
```

This uses the same enrollment and scheduling reservation. It publishes the existing Mac kit and opens pairing through the operator CLI, or tells the Mac to reuse its device. An existing identity for another gateway/person/certificate is refused. Three local workers remain confined; analyst B uses Bosun's outbound TLS channel. Pauses retain the run for the next invocation, and Bosun leaves the gateway running. Default `python3 -m bosun.easy` still starts the original lab.

Service mode prints these commands for **you** to run in Windows PowerShell from the repository root; it does not launch forwarders or change networking:

```powershell
powershell -ExecutionPolicy Bypass -File .\Orchestrator\forward.ps1 -ListenPort 8753 -TargetPort 8753
powershell -ExecutionPolicy Bypass -File .\Orchestrator\forward.ps1 -ListenPort 8745 -TargetPort 8744
```

Keep both open. The PC checks the published gateway address and pin before publishing Mac startup files. The Mac checks reachability and the pin from its own network before starting its worker. A PC check alone cannot prove Mac reachability. On the Mac use `sh ~/Documents/Purser/kit/start.sh`. No physical Mac/service demonstration was attempted by the tests.

After the kit and person are already paired, schedule the Mac variant by adding `--remote-host PC-LAN-IP --share /path/to/Documents/Purser --person matt` to either the schedule command or timer installer. This mode publishes existing-device metadata and a worker bundle; it never calls the operator. The Mac helper must be running for the scheduled invocation and be started again for later runs. The default schedule uses four confined local workers. Both variants reserve the same outputs. Keep one active shared-folder/Mac flow at a time.

**Local workers are confined by default.** Each one sees only its own state directory (read-write), Bosun's code and the Python runtime (read-only), and a private `/tmp`. It has no network: a trusted dialer in the launcher hands it connected sockets to the one gateway address, and it runs its own pinned TLS over them. It can't see other workers, the coordinator's ledger or runtime, or your home directory, including `~/.purser`. This needs bubblewrap (`sudo apt-get install bubblewrap`). Without it, launching fails rather than falling back; `--unconfined` is an explicit, warned opt-out. The Mac worker is unchanged and unconfined.

Inspect a live or stopped run using only the coordinator's own configuration:

```bash
python3 -m bosun.inspect --ledger /tmp/bosun-remote-demo/bosun/controller/run.sqlite --config /tmp/bosun-remote-demo/lab/coordinator.json --run mac-report
```

The JSON separates coordinator records, worker claims, and Purser evidence. With `lineage_view`, current worker limits come from `handle.tree` through the coordinator's own connection. `effects.list` enumerates the run branch and the separate model allowance branches, including unassigned IDs and held reservations. Input selections, generation and assignment labels come from the coordinator ledger; Purser supplies grant IDs, holders, limits, outcomes and reservations. No handle tokens are printed. Stop prints this same inspection after revocation. If the feature is absent, descriptions remain explicitly labeled as stale worker reports, and effects can only be checked by known IDs.

Mail receipts come from Purser's journal (`mail_answer`) through the coordinator's own `status.get`, never from a worker's claim. A send settled with `evidence: "mailbox_copy"` is labeled **settled by the provider's copy**. An unsettled mail reservation stays held: Bosun never resends it under a new ID. The summary and inspector say **waiting for the provider's copy**. Purser does not advertise lookup configuration, so availability is explicitly unknown unless optional operator metadata `Report(mail_lookup=True/False)` supplies it; false displays **no lookup available**. This hint changes no authority or recovery rule.

`Workflow.reconcile()` only reads `status.get`. Purser's control-channel `reconcile` belongs to the operator. `DemoLab.reconcile_mail(ledger_path, run)` performs one operator lookup when the inspection contains unresolved mail, then re-inspects using the coordinator's own session. `bosun.easy` calls it after coordination and stop, before closing the lab. The stop snapshot and scheduling result remain historical even if evidence arrives afterwards. The operator operation scans Purser's uncertain effects; it is not a new mail-only wire API. The coordinator receives neither the lab nor its control socket. `easy` passes the SMTP configuration path to the gateway unchanged; rerun `gateway/device/mail_config.py` yourself to add iCloud's IMAP fields. The Mac kit and commands are unchanged.

Measure a run using the same coordinator configuration:

```bash
python3 -m bosun.metrics --ledger /tmp/bosun-remote-demo/bosun/controller/run.sqlite --config /tmp/bosun-remote-demo/lab/coordinator.json --run mac-report
```

Omit `--run` for every run in the ledger and its completion rate (a controller still creates one finite run per ledger). The JSON includes outcome and step wall times, operator pauses, automatic/manual replacements, recovered commands, approval counts and observed latency, effects by status, held reservations and observed unresolved intervals, per-step grant/usage comparisons, and the authority/effects snapshot at stop. It opens SQLite read-only and makes only read-only calls over the coordinator's own connection.

New ledgers durably record scheduling/outbox state transitions and pre-assignment `handle.tree` samples. Times use the coordinator host's wall clock, including waits and downtime; they do not measure Purser's authority clock. Purser currently exposes no journal timestamps or worker read accounting: exact approval/effect durations and total reads are **unavailable**, and observed intervals/subsets are labeled. Shared remaining budgets are never added across grants. Without lineage enumeration, usage totals are unavailable rather than guessed. Old ledgers still open, but missing history is not reconstructed.

An analyst estimate is `calls × (advertised HTTP bound + 30 queue + 15 transport + 30 retry) + 30 I/O` seconds. Purser's model-lab bound is 180 seconds: connect/TLS and send/reply each get up to 90. Effect waits add 45 seconds; the coordinator wait covers the complete assignment plus 30 seconds. Two sequential analysts, assembly, sending, the person's 300-second approval window and setup margin determine run lifetime. The cap stays 3,600 seconds. With a local receiver, eight-call runs need 4,576 and are refused; six calls fit at 3,556. With SMTP's 60-second bound, six calls need 3,615 and are refused; five fit. Other gateways can advertise different bounds. Without the feature, lab configuration travels in coordinator configuration and worker bootstrap metadata, with its fallback source stated. If that configuration is also absent, legacy defaults (180-second HTTP, 60-second mail) are labeled as such. Nonstandard legacy gateways need explicit configuration. Queueing allowances are finite planning margins, not a guarantee about arbitrary broker load.

One recoverable pause per compute step can automatically replace its attempt, within the three-generation limit. Busy/unfinished model work and lost compute replies are candidates. Old grants are revoked before outcome enumeration; unsettled effects, including unassigned IDs, or unavailable evidence block replacement. A settled publication can be independently verified and reused without another version. Every analyst generation draws from the same step pool. Approval pauses and the sender are never automatically replaced, and a consumed result cannot be replaced.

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

**Waits.** With the model lab's advertised 180-second HTTP bound, a worker waits 225 seconds per call. The coordinator's four-call compute wait is 1,080 seconds. Both are derived from authenticated `hello` metadata; `bosun/timing.py` checks the queue margin and complete-assignment coverage. Missing metadata uses labeled lab configuration. A `calls` of 1 in an existing `gemini.json` is treated as 4, since an agent needs at least a turn to read and one to finish. The kit is republished every run; the Mac still needs only its existing Python/OpenSSL and `cryptography`.

## Analysts that think: Gemini through Purser

Add a model, and the analysts stop upper-casing and become the agents above. **The workers never hold the API key**, the Mac one included. The gateway keeps it and adds it to each call. Each analyst's grant allows `http` to exactly one endpoint (`POST .../v1beta/models/<model>:generateContent`), with its own call budget, separate from the report's single send. The inputs become two short sets of Q3 notes, sales and support, so there's something to summarize.

1. **Get a Gemini API key** at aistudio.google.com (Get API key).
2. **WSL, from `gateway/`:** `python3 device/gemini_config.py`

   It asks for the key (not shown), the model ID (default `gemini-3.6-flash`; check it against AI Studio), and model turns per analyst (default 4, from 2 to 8). It writes `~/.purser/gemini.json`, readable only by you.
3. **Run "All together"** with one more option on the lab: `--model-config ~/.purser/gemini.json`

   A report usually costs two calls per analyst: read, then finish. The Mac worker prints each turn. The report you approve shows the two sections. `bosun.easy` adds this option for you when `~/.purser/gemini.json` exists.

If the model ID is wrong or the key has no quota, the analysts pause, and the coordinator prints the last problem (for example `model call accepted: HTTP 404`, or `HTTP 429` for no quota). Nothing is sent.

## Limits

- Local workers on Linux are confined (slice 6). A compromised confined worker can still misuse its own grants, return a wrong but well-formed draft, or stall. The coordinator isn't confined: it holds no worker keys, but it holds its own source authority. Remote (Mac) workers aren't confined. Confinement isn't attestation, and trustworthy launch configuration remains an assumption.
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
| `bosun/confine.py` | Bubblewrap launcher, fixed-address dialer, seccomp filter, descriptor and limit checks |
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
| [Slice 6 validation](reports/slice-6.md) | Confined local workers, host-observed attacks and threat model |
| [Slice 5 validation](reports/slice-5.md) | Advertised timing, D25 lineage evidence, unassigned-effect attacks and lean validation |
| [Slice 3 validation](reports/slice-3.md) | Channel evidence, channel threat model and Requests to Purser |
| [Slice 2 validation](reports/slice-2.md) | Historical process/key-isolation evidence |
| [Slice 1 validation](reports/first-slice.md) | Historical first-slice evidence |

```bash
PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p no:cacheprovider -p bosun_file_profile --basetemp=/tmp/bosun-orchestrator-tests
```

Run the suite from `Orchestrator/`; the test-only profile supplies disposable file-backed Locker configuration to gateway subprocesses. Native Linux temporary databases avoid slow synchronized SQLite writes on `/mnt/e`. Dated reports identify each slice's mutation runner; use the runner relevant to the change after a passing unmodified baseline. It must require test failure rather than collection failure and restore source in `finally`. Ignored logs live in `.runtime/mutations/`.

## Requests to Purser

The shared [integration request register](../STATUS.md#bosun--purser-integration-requests)
reconciles requests from slices 6–9, including gateway capability versus Bosun
adoption. Dated reports retain their original requests and evidence.

Purser steps 23 and 24 answer the slice 4 requests: `effect_seconds`, `handle.tree` and `effects.list` are used when advertised. No new wire operation is requested by slice 5. Older profiles retain labeled limitations.

Slice 6 asks, optionally, for a Unix-socket listener for local clients, with the same signed sessions. It would replace the dialer and the seccomp `connect` filter; see [the report](reports/slice-6.md#requests-to-purser).

The baseline integration now uses Purser's official `--advertise none` option. It verifies conservative client behavior against the current broker; it does not claim compatibility with a separately installed historical binary.
