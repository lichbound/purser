# Prototype: service-authority experiment

This is the code for [design note 58](../design/58-test-plan.md). It tests the D2 claim on one mediated service path. It isn't an operating system and isn't meant to become one as-is.

All processes talk through the wire protocol in [protocol.md](protocol.md). The attack suite and the observer must never import broker code.

## Status

| Phase | State |
|---|---|
| 0. Setup | **Done 2026-10-15.** Smoke test passes under WSL2 (kernel 6.18, Ubuntu 24.04, bubblewrap 0.9.0, unprivileged user). The unconfined control is caught |
| 1. Model | **Done 2026-10-15.** 58 tests pass, with all four vulnerable controls caught and five planted bugs caught. See [the phase 1 report](reports/phase-1.md) |
| 2–6 | Not started |

## Running it (WSL2, Ubuntu 24.04)

Install the system packages once, as root, so no password is needed:

```bash
wsl -d Ubuntu-24.04 -u root -- apt-get install -y bubblewrap python3-pytest
```

Run the tests from the repository's Linux path:

```bash
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/fourth-os/prototype && python3 -m pytest -v"
```

Sockets are created under the Linux `/tmp`, never under `/mnt/…`. The Windows filesystem mount doesn't support Unix socket files reliably.

## Layout

| Path | Contents |
|---|---|
| `protocol.md` | Wire protocol, the only interface between processes |
| `fourth_proto/wire.py` | Frame encoding |
| `fourth_proto/broker.py` | The trusted broker: handles, evaluation order, commit gate, budget pools, vulnerable switches |
| `fourth_proto/{clock,store,receiver,journal}.py` | Virtual clock, versioned store, fake receiver, and decision journal (in memory for now) |
| `fourth_proto/sandbox.py` | bubblewrap launcher: no network, no host filesystem, one inherited socket |
| `tests/test_sandbox_smoke.py` | Phase 0 exit check, with independent host-side evidence, plus an unconfined control that must be caught |
| `tests/test_t1_scope.py`, `test_t3_revocation.py`, `test_t7_budget.py` | Scenario tests, each run against the real broker and its vulnerable control |
| `reports/` | One short report per phase |
| `tests/probes/` | Code that runs inside the sandbox and tries to escape |
