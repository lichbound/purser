# Bosun — slice 2

Bosun is an untrusted scheduling client of Purser. Two worker processes analyze separate inputs, a third assembles their exact output versions, and a fourth sends the report within a shared one-send allowance. Purser supplies identity, authority, durable versions, budgets, approvals and effect outcomes. All Bosun work remains under `Orchestrator/`.

Slice 2 replaces in-process live worker clients with local subprocesses. Each worker creates and persists its own Ed25519 session key, enrolls through a Purser invitation, and connects to Purser over pinned TLS 1.3. The coordinator retains a peer name and a pipe proxy for each worker. It never opens worker identity files. Live `WireClient` objects are refused as workflow workers because they contain private keys.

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

The live transport is a Python interface, exercised end to end against the real Purser process. There is no live provisioning CLI yet. Trusted setup supplies the coordinator's own session and a parent grant derived by a person who can approve exceptions:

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

## Limits

- Process separation keeps worker keys out of coordinator-owned state, ledger and runtime files. It does not isolate hostile programs sharing an OS account. OS permissions, code integrity and trustworthy launch configuration remain assumptions; these workers are not sandboxed.
- Workers launch locally. Their Purser connections already use the remote protocol; cross-machine launch and a secure replacement for the assignment pipe remain future work.
- Feature omission means unsupported. Baseline grants cannot prevent reading another version of the same input. Ambiguous baseline issuance/write results require intervention.
- A lost enrollment reply is recovered with the worker's persisted key. Lost worker state cannot be replaced through a consumed invitation. Worker or gateway failure pauses work; it does not mint a replacement identity.
- With advertised lookup support, the coordinator corroborates delivery through its own authenticated Purser connection, rather than accepting a worker's claimed receipt. It validates the exact recorded effect. Accepted effects stay accepted after revocation; uncertain effects retain uncertainty and reservations. The baseline compatibility path lacks this independent receipt check and relies on the deterministic worker returning its gateway reply.
- A person approves independently; Bosun polls `approval.status`. A used approval does not block recovery of the effect it authorized. D23 denies a second approved send when requester pools are exhausted, while still allowing the person to approve that request.
- A compromised coordinator retains its ordinary source authority. Attribution identifies a writing peer, not its code or the correctness of its analysis. Broker-enforced generations, semantic report selection and attestation remain outside this slice.

## Files and evidence

| File | Responsibility |
|---|---|
| `bosun/client.py` | Negotiated features, typed operations, pinned TLS, signatures, enrollment |
| `bosun/transport.py`, `bosun/worker.py` | Key-free proxy, invitation launch, worker-owned durable identity and computation |
| `bosun/ledger.py`, `bosun/recovery.py` | Durable commands, exact replay and scoped outcome recovery |
| `bosun/workflow.py` | Report graph, narrow assignments, result verification, approval wait and stop |
| `bosun/fake.py`, `bosun/demo.py`, `bosun/cli.py` | Explicit simulated service and CLI |
| [protocol.md](protocol.md) | Wire operations and local worker protocol |
| [design.md](design.md) | State, trust and recovery argument |
| [Slice 2 validation](reports/slice-2.md) | Tests, planted bugs, real-gateway profiles and Requests to Purser |
| [Slice 1 validation](reports/first-slice.md) | Historical first-slice evidence |

```bash
python3 -m pytest -q --basetemp=/tmp/bosun-orchestrator-tests
python3 tools/mutation_check.py
```

Native Linux temporary databases avoid slow synchronized SQLite writes on `/mnt/e`. The mutation runner first requires a passing unmodified suite, plants one bug at a time, requires test failure rather than collection failure, and restores source in `finally`. Ignored logs live in `.runtime/mutations/`.

## Requests to Purser

There is no outstanding slice 2 wire-shape blocker against the current gateway. The approval-test wording differs from D23: a second approved **effect** is refused for budget at send commit; the second approval decision itself is permitted. Bosun follows the documented policy without changing it.

The baseline integration profile suppresses only the current server's `hello` feature list inside an isolated test process. It verifies legacy request shapes and conservative client behavior, not compatibility with a separately installed historical Purser binary.
