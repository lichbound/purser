# Bosun slice 6 validation

**2026-10-19.** Confined local workers. ChatGPT built the launcher, the dialer and the attack tests from the slice 6 brief, working in its own copy. Claude moved the work into the repository, fixed a false failure in the key scanner, closed three gaps found by planted bugs, and wrote this report. All changes stay under `Orchestrator/`. Purser is unchanged at step 24 (`ea19e4f`), run as a subprocess; Bosun imports none of Purser's code, including its sandbox.

## Delivered

- **A confined launcher, `bosun/confine.py`.** On Linux, `launch_workers` runs every local worker under bubblewrap by default:
  - `--unshare-all --die-with-parent --new-session --cap-drop ALL`, so each worker has its own network namespace with only loopback;
  - read-only `/usr`, the Python runtime if it's outside `/usr`, and `bosun/` at `/opt/bosun/bosun`;
  - its own state directory read-write at `/state`, a private `/tmp`, minimal `/dev` and `/proc`, and a read-only root;
  - nothing else: other workers' state, the coordinator's ledger and runtime, the lab's Purser directory, and the home directory (with `~/.purser`) aren't mounted.
- **A fixed-address dialer.** A trusted thread in the launcher holds one `SOCK_SEQPACKET` pair with each worker. A request is exactly `CONNECT`, with no address and no ancillary data. The dialer connects to the one gateway address resolved at launch and passes the socket back with `SCM_RIGHTS`. The worker runs its usual pinned TLS 1.3 and signed session over it, so the dialer never sees plaintext, keys or handles. Enrollment, reconnects and restarts all go through it.
- **A seccomp filter.** A socket passed from the host still belongs to the host's network namespace. Linux lets a connected TCP socket be disconnected with `connect(AF_UNSPEC)` and reconnected elsewhere, which would bypass the namespace. The filter refuses `connect` and the `io_uring` calls inside the sandbox, and it fails closed on x32 and on architectures other than x86_64 and aarch64.
- **A startup check before any worker code runs.** Inside the sandbox, `confine --enter` checks that only fds 0–2, the coordinator pipe and the dialer channel are open, and that 0–2 are `/dev/null`. It then sets hard limits and execs the worker.
- **Limits.** 64 processes, 128 open files, 2 GiB address space, 120 s of CPU time, no core files. A model-calling analyst uses a few seconds of CPU: its model calls go through Purser and it mostly waits. The CPU limit is per worker process, over the whole run.
- **Nothing inherited from the coordinator.** The worker gets a fixed `PATH`, `LANG` and `PYTHONDONTWRITEBYTECODE`, plus Bosun's own variables. The invitation stays in the environment, not on bubblewrap's command line (the tests caught an earlier `--setenv` version).
- **Default and opt-out.** Missing bubblewrap is an error naming `sudo apt-get install bubblewrap`, raised before any invitation is issued. `--unconfined` on `bosun.easy` and `remote_demo coordinator` is an explicit opt-out with a `RuntimeWarning`. Vulnerable controls are lab-only arguments to `spawn`, never command-line options.

## Validation

- Full suite: **231 passed in 323.26 s** (205 before, plus 26).
- Subprocess subset (confinement, real gateway, remote report and demo, wire, channel, reconnects, slices 2, 4 and 5), three consecutive runs: **137 passed** each, in **148.55, 150.97 and 147.88 s**. Source hashes were unchanged across the runs.
- Planted bugs: baseline 26 passed; **all 14 caught** (`tools/mutation_slice6.py`), sources restored.

WSL2 kernel 6.18.54.1, Python 3.12.3, bubblewrap 0.9.0. `pytest-xdist` isn't installed, so runs were serial. Logs are in `.runtime/validation-slice-6/` and `.runtime/mutations-slice-6/`. No real mail, model key or operator configuration was read; the model and keys in tests are synthetic.

### The attacks, observed from outside

Each attack is an altered worker (`tests/probes/confined_worker.py`) launched by the real `spawn`. Outcomes are checked from the host: listener logs, file hashes, `/proc`, the stand-in model's request log, and Purser's store and receiver log. Each runs on the real launcher and on a vulnerable control that removes exactly that protection, and it succeeds on the control.

| Attack | Observed by | Control |
|---|---|---|
| TCP to the stand-in Gemini, a loopback canary, and the host's outside address; UDP to loopback and outside | The model's and canary's logs and a UDP listener show nothing | `shared_network` |
| Address-bearing dialer requests, and an oversized one | A second canary sees nothing | `open_dialer` |
| Disconnect the passed socket with `AF_UNSPEC` and reconnect elsewhere | The other canary sees nothing | `reconnect_socket` |
| Read another worker's `identity.json` and key | No returned bytes match the files' hashes | `shared_state` |
| Read the coordinator's ledger and runtime | As above | `coordinator_visible` |
| Read a canary standing in for `~/.purser/gemini.json` | As above | `home_visible` |
| Write a host file, `/`, `/usr` and Bosun's code | Host hashes unchanged; the worker's mount namespace has no new files; `/state` still writable | `writable_root` |
| Read an inherited host descriptor | The secret never comes back | `leaked_fds` |
| Fork past the cap; raise the fd limit | Host `/proc` counts children and `/proc/<pid>/limits`; the host still accepts connections | `no_limits` |

Also tested:
- **Pinning inside the worker.** A wrong pin sends nothing through a dialed socket; the right one delivers the marker.
- **Misconfiguration.** A symlinked state directory, Bosun's code tree and `/` are refused as state.
- **The whole report, all four local workers confined.** Real gateway, `FakeGemini`, a busy 503 and its retry, a fenced generation replaced, then a restart of all four workers with their persisted keys. Exactly one delivery in the receiver's log, and every model call carries the real key only at the gateway. From the host:
  - each worker has its own network and mount namespaces;
  - its mounts are only those allowed;
  - no worker or bubblewrap process has the coordinator's environment or any invitation code on its command line.
- **The existing suites now run confined.** Every test that launches local workers (real gateway, remote report, slices 2 and 4, wire) does so through the confined launcher, so the honest path is exercised throughout.

### Planted bugs

`tools/mutation_slice6.py` first requires a passing confinement suite, then plants one bug at a time, runs its test with `-x`, and restores in `finally`. All 14 are caught:

- the seccomp filter allowing `connect`;
- the dialer accepting an address;
- a shared network;
- a writable root;
- writable code;
- a bound home directory;
- no process limit;
- no file limit;
- a leaked descriptor with the check disabled;
- the invitation on bubblewrap's command line;
- the coordinator's environment passed through;
- unconfined by default;
- the worker dialing directly;
- a proxy holding a worker's key.

The first pass, on ChatGPT's tests as delivered, caught 10 of 14. The three real survivors became tests:

- **A shared network.** Seccomp refuses every `connect`, so TCP attacks failed either way and the network namespace itself went untested. A datagram needs no `connect`, so the test now sends UDP too.
- **An extra bind of the home directory.** The `home_visible` canary sits under pytest's temporary directory, not `~`. The report test now checks each worker's `/proc/<pid>/mountinfo` against an allowlist from the host, which catches any extra mount.
- **The coordinator's environment.** Nothing checked it. The report test now sets a canary variable and looks for it in every worker and bubblewrap process's `/proc/<pid>/environ`. It also checks command lines for the invitation codes.

The fourth survivor, `close_fds=False`, is equivalent: `subprocess` forces `close_fds=True` whenever `pass_fds` is given.

### A false failure, fixed

As delivered, two cases of `test_bosun_network_report_and_worker_boundary` failed: the person's private key appeared in "material reachable from the workflow". It wasn't a leak. The proxy now holds a `Dialer`, the dialer holds a `Thread`, and a `Thread`'s closures hold the `sys` module. From there the scanner walked into every loaded module, including the test's own fixtures. `reachable_material` says it excludes module globals; it now skips modules. The planted `proxy_holds_worker_key` bug confirms the scanner still finds a key held by the workflow.

## Threat model: a compromised confined local worker

| It can still | It can no longer |
|---|---|
| Use its own grants however they allow: read its assigned inputs, write its assigned output, send within its pool | Reach the model, the mail server or any other address directly; every route goes through Purser |
| Return a wrong but well-formed draft | Read another worker's key or state, the coordinator's ledger or runtime, or the operator's files |
| Stall, or refuse work, until a deadline or replacement | Write anywhere but its own state directory |
| Use up to 128 gateway connections and its CPU, memory and process limits | Make the dialer connect anywhere but the gateway, or repurpose a dialed socket |
| Talk to the coordinator over its pipe, which treats it as untrusted | Use any descriptor beyond its two channels |

What stays outside:
- **The coordinator isn't confined.** It holds no worker keys, but it holds its own source authority. A compromised coordinator can still issue assignments within that authority.
- **Remote (Mac) workers aren't confined.** Nothing on the Mac changed in this slice.
- **Confinement isn't attestation.** Purser still can't tell what code a worker runs, only which key signed.
- **WSL's own mounts.** `--ro-bind /usr` is recursive, so WSL's driver mounts under `/usr/lib/wsl` are visible read-only. They hold Windows GPU drivers and library stubs, no secrets.
- **The host kernel.** Bubblewrap and seccomp share the host's kernel. A kernel exploit escapes them.

## macOS confinement: a proposal, not built

macOS has no bubblewrap, and `sandbox-exec` profiles are deprecated. App Sandbox entitlements can't restrict which address a process connects to. The options:

1. **A small Linux VM per worker host** (Apple's Virtualization framework, or Apple's `container` tool), running the same `confine.py` inside. This reuses everything here, including the tests. It costs a VM image and startup time.
2. **A separate macOS user per worker,** with `pf` rules keyed on that user and file permissions for state. This is weaker: `pf` user rules are coarse, and same-machine isolation then rests on the Unix permission model.
3. **A signed helper using App Sandbox** with the network-client entitlement and a container directory. This gives file isolation but not destination control, so it would still need Purser to be the only reachable address on the network.

Option 1 is the strongest and the least new code. It would also be needed for any non-Linux local worker.

## Mac handoff

`bosun.easy` republishes `bosun/*.py` to the Mac kit as before. The Mac's remote worker doesn't import `confine.py`: `worker.py` imports it only when `BOSUN_DIALER_FD` is set, and `client.py` takes the dialer as an optional connector. The kit's requirements are unchanged. No physical Mac or live-provider run was attempted for this slice.

## Requests to Purser

**Optional: a Unix-socket listener for local clients.** It would carry the same signed sessions, peer identity still coming from the signature. A confined worker could then be given one bound socket path instead of a dialer. No host-namespace TCP socket would enter the sandbox, so the seccomp `connect` filter would no longer be needed, and the dialer thread would go. The dialer works as it is, so this is a simplification, not a gap.

## Changed and new files

`README.md`, `design.md`, `protocol.md`, this report; new `bosun/confine.py`; `bosun/transport.py`, `worker.py`, `client.py`, `easy.py`, `remote_demo.py`; new `tests/test_bosun_confine.py`, `tests/probes/confined_worker.py` and `tools/mutation_slice6.py`; the key scanner in `tests/test_bosun_real_gateway.py`.
