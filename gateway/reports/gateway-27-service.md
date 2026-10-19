# Gateway step 27 report: Purser as a service (D28, phase 1)

**2026-10-19.** Until now every real run started a fresh lab: a gateway handed a control channel by the test harness, which acted as the operator and could also pause it, move its clock, and attach peers under any name. Matt decided **D28** (note 66): Purser runs as a standing service under systemd in WSL, controlled through an operator socket that takes operator operations only. This step is phase 1.

## What changed

- **`purser/service.py`:** `python3 -m purser.service --state ~/.purser/service`.
  - **No control channel.** It runs the same `BrokerServer` the lab does, with the real clock, the remote listener (default `0.0.0.0:8753`, clear of the lab's 8742–8745), and TLS 1.3.
  - **State that lasts.** Everything is in the state directory (mode 0700). The TLS certificate is made once in `tls/` (key mode 0600, valid 825 days), so agents' pins survive restarts.
  - **Settings** come from `service.json`, and command-line options override them.
  - **One process per state directory**, held by an exclusive lock.
  - **A clean stop.** SIGTERM or SIGINT removes the operator socket and closes connections; recovery on the next start resolves anything interrupted.
- **The operator socket**, `operator.sock`:
  - mode 0600, and only the service's own user may speak on it, checked through the kernel's peer credentials;
  - operator operations: status, documents, credentials, pairing, reconcile, session revoke, pools, the clock, and root grants;
  - each test-only operation from the lab's control channel is refused with `test_only` and journaled as `operator_refused`: pause points, clock changes, attaching a peer, receiver or adapter, the unfiltered journal, journal room, `issue_root` and `revoke_grant` by handle, registering or revoking keys directly, and shutdown;
  - operator actions are journaled as `operator`. Credentials keep only their origin, header, and idempotency flag; documents keep only their ID and name.
- **Interim root grants**, until person-signed grants (phase 4):
  - `root.issue` creates a root grant and returns only its ID; the handle never leaves the gateway;
  - `root.invite` invites an agent under it, which enrolls with its own key, as with `agent.invite`;
  - `root.list` and `root.revoke` (journaled as `by: "operator"`).

  A root issued to a person stands in for that person's grant, so approvals have a person in the chain.
- **`purser/admin.py`** (`purser-admin`): `status`, `doc add`, `credential set` (asks for the value without echo), `pair open`, `root issue|list|invite|revoke`, `session revoke`, `reconcile`, `pool`.
- **`service/install.sh`**: writes a systemd user unit (`~/.config/systemd/user/purser.service`) and a `purser-admin` command in `~/.local/bin`, then enables and starts the service.
  - The unit restarts on failure, stops with SIGTERM, and sets `UMask=0077` and `NoNewPrivileges`.
  - systemd is already on in Matt's WSL (`/etc/wsl.conf` has `[boot] systemd=true`), so nothing system-wide changes.
  - Keeping it running with no WSL terminal open needs `sudo loginctl enable-linger mryan`, once, which Matt runs.

**Vulnerable switches** (service-level, `--vulns`, tests only):
- `operator_test_ops`: the operator socket accepts the test-only operations;
- `open_operator_socket`: mode 0666, and any user may speak.

## Result

- **666 tests pass** (27 new). One full run (300 s), and the process tests three more times (235 each). Bosun's suite wasn't rerun: this step adds new modules and changes nothing Bosun calls.
- **New tests** (27):
  - `tests/process/test_service.py` (25). Each runs the service as its own process, the way a user does:
    - it starts alone, with owner-only state;
    - the socket is the owner's alone;
    - each of the 15 test-only operations is refused and journaled;
    - a service can't be paused or read unfiltered;
    - one service per state directory;
    - SIGTERM stops it cleanly;
    - an SDK agent invited under an interim root reads across a restart with the same pin, and is stopped by the root's revocation;
    - a credential is used by the gateway but never journaled or shown;
    - `purser-admin` drives it.

    Outcomes are checked through file modes, the state database read from disk, and a real agent.
  - `tests/test_service_units.py` (2): another user gets nothing, checked by faking the service's own user ID, since the tests can't run as a second account.
- **Planted bugs: 11, all caught:**
  - a test-only operation allowed;
  - a refusal not journaled;
  - the socket group-readable;
  - any user admitted;
  - no lock;
  - a new certificate each start;
  - a credential value journaled;
  - a revoke that does nothing;
  - the root list leaking a handle;
  - the socket left behind on stop;
  - a world-readable TLS key.

## Limits

- **Not yet running on Matt's machine.** The unit is written and tested by hand, not installed. `sh gateway/service/install.sh` installs and starts it.
- **No mail by default.** `smtp_config` in `service.json` points it at `~/.purser/icloud.json`. Without it, mail and plain sends fail honestly ("no receiver attached").
- **The LAN listener needs a Windows forwarder** for the Mac to reach it, like the lab's (8753 to the WSL address).
- **Roots are interim.** Phase 4 replaces `root.issue` with person-signed grants.
- **No reporting panes yet.** Phase 2 adds read operations on the operator socket, `purser-admin watch`, and the local operator pane.
- **WSL stops when idle** unless lingering is enabled or a terminal is open. Whether systemd keeps it up without lingering is to be checked on Matt's machine.
