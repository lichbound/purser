# 66 Running Purser as a service, with panes to watch and steer it

> **Filed in the archive 2026-10-21:** Accepted service plan D28. Service, panes, signed requests and notices have implementation evidence. W02/W05/W06 still track hardware, Bosun adoption and deliberate rollout; original phase numbers are historical.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

**Status:** decided as **D28**, 2026-10-19. Matt asked for it, to run services as the project grows and to test and observe them in real time. He took every recommendation below except decision 1, where he chose systemd in WSL, and decision 7, where the expense filer follows the report.

## Where things stand

The authority core is ready: grants, narrowing, shared budgets, the commit path, approvals with Touch ID, invitations, confined workers, mail evidence (D26), and an SDK (D27). But nothing runs as a standing service.

- **The gateway can't start on its own.** `broker_server` requires `--control-fd`, the socket to the trusted test harness. The harness (`Lab`, Bosun's `DemoLab`) is the operator. It creates documents, issues root grants, stores credentials, opens pairing, runs `reconcile`, and, in tests, arms pause points and advances the virtual clock.
- **Every real run is a fresh lab.** `bosun.easy` and `device/demo_gateway.py` start a new gateway with new names and delete it at the end.
- **Root grants are hard-coded.** `bosun/lab.py` issues the person's grant with fixed operations, objects, recipients, endpoints, lifetime, and budget. The person never sees or signs it.
- **Uncertain effects settle only when a test asks.** `reconcile` is a control-channel call.
- **The person sees approvals only while the Mac page is open.** Nothing tells them something is waiting.

## The goal

A gateway that is always up on the PC. Agents and Bosun come and go as clients; the person grants and approves from their own device. Two panes show what's happening as it happens: one for the operator, one for the person. Each step below leaves the service running, so later work is tested and watched on it, not only in a fresh lab.

## Principles for the panes

1. **No pane is an authority bypass.** The operator pane can do only what the operator could already do (D20 and the owner-only rules still hold). Approving, granting, and managing a person's devices stay on the person's device, signed with their key, over text the gateway rendered.
2. **Read-only first.** Every reporting pane reads the gateway's own records: the journal, grants, pools, sessions, approvals. It never reads what an agent claims, so a pane shows the same evidence the tests check.
3. **No secrets on screen.** No handle, credential, session key, or pairing code after its window closes. Credentials show as present, absent, or rotated, never their value.
4. **Local by default.** The operator pane listens on 127.0.0.1 only, behind a random login token printed when it starts. The person's pane stays on their own device.
5. **Test-only controls never reach a service.** Pause points, virtual-clock advances, and vulnerable builds stay in the lab. A gateway started in service mode refuses them.

## Reporting panes (read-only)

| Pane | What it shows | From |
|---|---|---|
| **Live activity** | A streaming feed of decisions as they happen: who did what, under whose grant (the delegation chain), allowed or denied, and the outcome when it lands. Filter by agent, operation, or outcome | The journal, tailed from a cursor |
| **Grants** | The tree from each root grant down: holder, operations, objects, recipients, endpoints, time left (live countdown), status, and each pool's limit, reserved, and spent. Revoked and expired branches greyed, not hidden | Grants and pools (the D25 lineage view, from the top) |
| **Effects** | Every effect by state: in flight, uncertain (with its age, held reservation, and what it waits for, such as "the provider's copy" or "an idempotent resend"), accepted, failed, cancelled. Receipts (`mail_answer`, `http_answer`) and evidence settlements alongside | Sends, the journal, and mail evidence |
| **Approvals** | Pending, approved, used, declined, expired; who asked, through which chain; time to decision | Approvals |
| **Agents and sessions** | Known peers, remote sessions and when they last spoke, open invitations, each person's devices, recovery waits counting down | Sessions, invitations, devices, recoveries |
| **Denials** | Refusals by reason over time: out of scope, revoked, budget exhausted, replay mismatch, bad proof, wrong peer. A burst of `bad_proof` or `out_of_scope` is worth seeing at once | The journal's denials |
| **Health** | Uptime and version, clock certainty, journal room, advertised features and effect deadlines, and each tool's reachability (mail server, IMAP mailbox, each HTTP origin, without sending an effect) | The service itself |
| **Bosun runs** | Each run's steps, generations, waiting reasons, and slice 7's metrics: completion, interventions, approval burden, unresolved-effect time, scope granted against used | Bosun's inspector and metrics, through the coordinator's own connection |

## Control panes

**Operator pane** (local browser, and the same actions in a `purser-admin` CLI):

| Action | Notes |
|---|---|
| **Documents:** add one, or publish a new version | Attributed to the operator in the journal |
| **Credentials:** add or rotate an HTTP origin's credential, mark it idempotent | The value is typed into the CLI, never shown in the pane |
| **Pairing:** open a window for a person | The code shows once |
| **Recovery:** start one for a person who lost their devices | The 72-hour wait still applies (D20); any of their devices can cancel |
| **Settle now:** run `reconcile` | Normally on a timer |
| **Emergency stop:** revoke a root grant, or every grant | Revocation only narrows; a stop ends authority, it never grants any |
| **Sessions:** revoke an agent's session | Its connections close at once |
| **Service:** stop accepting new effects, drain, restart | In-flight effects settle as usual |

**Person pane** (the Mac helper, extending today's approvals page):

| Action | Notes |
|---|---|
| **Approve or decline** an effect | Exists |
| **Grant requests:** approve a scope a task asks for (the person-signed root grant, phase 4) | The exact text is shown and signed with Touch ID |
| **My grants:** see what you've delegated, with live use and time left, and revoke any branch | A revocation signed by the person |
| **Devices and recovery** | Exists |
| **Notifications** | A macOS notification when something waits for you |

## The plan

Each phase ends with the service still running, plus the usual discipline: vulnerable builds, planted bugs, one full run and the process tests three times, and a report.

**Phase 1: service mode** (gateway step 27)
- `python3 -m purser.service --state DIR` starts the gateway on its own with a fixed state directory, the real clock, the remote listener on the LAN, and a TLS certificate made once and kept. The pin stays the same across restarts.
- The trusted control socket becomes a local **operator socket**: a Unix socket, owner-only, with only operator operations. Test-only operations are refused in service mode.
- `purser-admin`, a small CLI on that socket: documents, credentials, pairing, recovery, reconcile, revoke, status.
- It runs under systemd in WSL (decision 1): Matt enables systemd in `/etc/wsl.conf` (Claude gives the exact lines and never changes the setting), and a user unit starts, stops, and restarts the gateway. Phase 1 also checks whether WSL stays up while idle, and adds a Windows logon task to keep it alive if not.
- The lab keeps its control channel for tests. A test starts the service the way a user would and checks that the test-only operations are refused.

**Phase 2: observe** (gateway step 28)
- Read operations on the operator socket: a journal stream from a cursor, grants and pools, effects, approvals, sessions and devices, health.
- `purser-admin watch`: the live feed in a terminal.
- **The operator pane, read-only:** a local web page (standard library, no build step) with the reporting panes above, updating live.
- From here on, each later step is watched on the running service as it's built.

**Phase 3: settle on its own** (gateway step 29)
- `reconcile` on a timer and after every start, an expiry sweep, and tool health checks.
- The Effects pane shows each uncertain effect's age and what it's waiting for.

**Phase 4: person-signed root grants** (gateway step 30, needs decision 5)
- A client asks for a scope. The gateway renders it as exact text, and the person approves it with Touch ID. Only then does the root grant exist, and the journal names the signature as its origin.
- `issue_root` stays in the lab for tests. In service mode it's refused, apart from any bootstrap the decision allows.
- The person pane gains grant requests, my grants (with revoke), and notifications.

**Bosun slice 8** (ChatGPT, in parallel with phases 2–3)
- A long-lived coordinator against the running service, enrolled once by invitation, instead of `bosun.easy` starting its own lab.
- A scheduled run (`bosun schedule weekly-report …`), and the Bosun runs pane fed by slice 7's metrics.

**Then the demonstration:** the report runs on a schedule against the always-on gateway. Two analysts on two machines; Matt approves with Touch ID from a notification; delivery through iCloud with mail evidence. Both panes are watched live, and slice 7's metrics come out at the end.

**Before an outside review:** encrypt stored credentials at rest, then freeze a version of the service.

## Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | **How the service starts.** WSL with systemd (Matt enables it in `/etc/wsl.conf`; Claude never changes system settings) and a user unit, or a plain launcher Matt starts from a terminal or Task Scheduler | A plain launcher first (`purser-service start/stop/status`), so nothing system-wide changes; systemd later if it proves worth it |
| 2 | **The operator's channel.** Keep the harness's control channel in service mode, or replace it with an operator socket that refuses test-only operations | The operator socket. A running service shouldn't accept a pause point or a clock jump |
| 3 | **Where the panes listen.** 127.0.0.1 with a login token, or the LAN | 127.0.0.1 with a token. The person's own pane stays on their device |
| 4 | **What the operator pane may do from the browser** | Read-only in phase 2. Then settle now, open pairing, and emergency stop. Credentials only through the CLI, never typed into a web page |
| 5 | **Person-signed root grants:** who may ask (any enrolled client, or only ones the operator lists), the broadest scope one request may ask for, the longest lifetime, and whether renewal is a fresh approval | Any enrolled client may ask. Each request is capped (Matt sets the caps), at most 7 days, renewed only by a fresh approval. `issue_root` refused in service mode, except one bootstrap grant for the person's first device |
| 6 | **Notifications** | A macOS notification from the Mac helper; no email, which would itself be an effect |
| 7 | **The first standing use case** | Bosun's report, weekly, as above. The expense filer second, once a real API with idempotency keys is chosen |

## What this doesn't change

The invariants in `AGENTS.md` stand:
- agents never set their own identity;
- authority only narrows;
- checks repeat at commit and handoff;
- nothing is refunded on a guess;
- the gateway builds every effect;
- credentials and keys stay where they belong;
- only a person approves;
- state survives a crash;
- estimated time never grants authority;
- denials don't leak.

The panes read the records those invariants protect; they don't add a new route to authority.
