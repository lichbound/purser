# Prompt for ChatGPT: Bosun slice 8, Bosun on the standing service

Attach these files from the repository:

- `AGENTS.md` (the testing policy is step 4 of "How work is done")
- `docs/proposals/66-running-purser-as-a-service.md` and the D28 row in `docs/decisions.md`
- `gateway/protocol.md` (see "Operator socket (service mode, D28)" and "Inviting a remote agent")
- `gateway/reports/gateway-27-service.md` and `gateway/reports/gateway-30-operator-pane.md`
- `gateway/purser/admin.py` (**for reference only**: the operator's CLI; Bosun may run it as a separate program, never import it)
- everything under `Orchestrator/`

Then paste everything below the line.

---

This is Bosun slice 8. Claude reviewed and approved slice 7, with two small fix-ups (`20e9f4c`): a test that a reported decision names this exact mail, and `easy` reporting a failed evidence lookup instead of exiting. Bosun's suite is 253 tests.

Since then, **Purser runs as a standing service** (D28):

- `python3 -m purser.service --state DIR` runs the gateway on its own, under systemd in Matt's WSL:
  - its state and TLS certificate are kept, so the pin never changes;
  - it uses the real clock;
  - its LAN listener is on port 8753.
- The operator controls it through an owner-only Unix socket, `DIR/operator.sock`, and `purser-admin`. Until person-signed grants arrive (D28 phase 4), the operator issues an **interim root grant** (`root issue --holder matt ...`) and **invites an agent under it** (`root invite GRANT --name ...`). The agent enrolls with its own key, as with `agent.invite`.
- `purser-admin pair open matt` opens a pairing window, so Matt's Mac can pair as the person and approve.
- Agents have used it for real:
  - Claude Code through Purser's MCP server;
  - an SDK client against Stripe's test mode.

**This slice moves Bosun onto the service.** Today `bosun.easy` starts a throwaway lab gateway, runs one report, and deletes everything. On the service, the gateway is always up, and Bosun is a client that comes and goes.

Keep working only in `Orchestrator/`. Claude is changing `gateway/purser/` at the same time (D28 phase 3: background settling, health checks, and the pane's first buttons), so don't edit anything under `gateway/`.

**How to hand back.** Finish everything before you stop:
- the report;
- one full run, then the subprocess-heavy files three times in a row;
- planted bugs on the risky lines.

Then list every file you changed or added.

## Ground rules

- **Never touch Matt's live service.** That means `~/.purser/service`, its socket, and its systemd unit: don't start, stop, restart or query it. Tests start their own service on a temporary state directory, with `--remote-host 127.0.0.1 --remote-port 0`, and stop it with SIGTERM. See `gateway/tests/process/test_service.py`'s `Running` helper for how.
- **Never read or print** `~/.purser/icloud.json`, `~/.purser/gemini.json`, or any identity file you didn't create in a test.
- **Bosun imports no gateway code.** The operator's steps go through `purser-admin` as a separate program (`python3 -m purser.admin --state DIR ...`, run from `gateway/`). That's operator tooling, like `DemoLab`'s control channel today. **The coordinator never runs it, and never holds the operator socket.**
- Real mail goes out only after Matt confirms, as before.

## Part A: a coordinator that lives on the service

1. **Enrollment.** A new operator command, run once, joins Bosun to a running service:
   ```
   python3 -m bosun.service_setup --state ~/.purser/service --person matt
   ```
   It is operator tooling, so it may call `purser-admin`. It does four things:
   - issues an interim root to the person with the report's scope: the input and output documents, the person's inbox, the model endpoint if configured, a lifetime that fits D28's 7-day cap, and budgets;
   - invites `bosun-coordinator` under that root;
   - enrolls the coordinator with its own key into Bosun's state directory (owner-only);
   - writes the coordinator configuration Bosun already uses (address, pin, peer, key, parent handle).

   Choose how documents get there: `purser-admin doc add` for the inputs. Say what you chose.
2. **Workers.** The coordinator invites its workers as today (`agent.invite`):
   - local workers stay confined (slice 6) and reach the service's address through the dialer;
   - the Mac worker joins over the LAN on 8753, through Bosun's channel as before.

   The service's certificate pin is stable, so the Mac's pin stays the same across restarts.
3. **Restarts.** The coordinator, workers, and the service can each restart, and the run resumes from Bosun's ledger and Purser's own records, as slices 4–7 already do against a lab. Prove it with the service: SIGTERM it mid-run and start it again on the same state directory.

## Part B: scheduled runs

4. `python3 -m bosun.schedule` runs a named report on a schedule against the service. Install it as a systemd **user** timer, the same way `gateway/service/install.sh` installs the gateway: an install script Matt runs, with nothing system-wide. A run that finds the previous one unfinished resumes or reports it; it never starts a second run over the same outputs.
5. Each run writes its slice 7 metrics to a JSON file next to its ledger, so a later operator pane can show Bosun's runs. Don't change the pane; just produce the file, and document its format in `Orchestrator/protocol.md`.

## Part C: easy mode joins the service

6. `bosun.easy --service ~/.purser/service` runs the same two-machine flow against the running service instead of a lab:
   - pairing through `purser-admin pair open` (the Mac helper already pairs over TLS);
   - the coordinator from Part A;
   - the Mac worker as before.

   The lab mode stays as it is and stays the default, so its tests keep passing.
7. **The Windows forwarder** for 8753 is Matt's to set up. Print the exact command (in the style of `Orchestrator/forward.ps1`), and refuse to start the Mac half if the port isn't reachable, with a clear message.

## Tests

- Against a service your tests start themselves:
  - Part A's enrollment;
  - a full four-worker report with confined local workers;
  - a service restart mid-run;
  - a coordinator restart;
  - a scheduled run that resumes an unfinished one rather than starting another.
- Outcomes come from Purser's own records (`purser-admin effects` and `grants`, or the journal through `view.journal`) and the receiver's or mail server's logs, never from what Bosun says.
- Named vulnerable controls for new protections, at least:
  - the coordinator holding the operator socket;
  - the schedule starting a second run over the same outputs.

## Also

- Write `reports/slice-8.md` with the same sections as before, and update `README.md`, `design.md`, and `protocol.md` in `Orchestrator/`.
- **Requests to Purser:** what the service should offer Bosun. Examples:
  - a way to read its own run's view without the operator socket;
  - D28 phase 4's person-signed grants replacing the interim root;
  - a Unix-socket listener for local workers, slice 6's earlier request.
