# Bosun first slice

Bosun is an untrusted scheduling client of Purser. This slice implements the fixed report workflow authorized by Matt using [the first-slice brief](../docs/bosun-chatgpt-prompt.md), with all source work under `Orchestrator/`. Purser remains responsible for identity, grants, budgets, object versions, and external outcomes.

Two deterministic analysts uppercase separate inputs. An assembler combines their exact draft versions. A sender mails the report within its run's shared one-send allowance. Each worker receives separate narrow handles, never the coordinator's handle. Bosun never imports gateway modules or opens Purser's database.

This slice contains a complete **simulated workflow and CLI** using `FakePurser`, plus a standalone **signed TLS `WireClient`** implementing the actual used Purser operations. The CLI sends no real mail. Tests cover both an independent signature-verifying TLS listener and the complete workflow against an isolated real Purser process, observing its store and an external test receiver. An unattended remote-worker transport and live four-worker CLI are not implemented. A deployment must establish separately bound worker clients without transferring their private keys to the coordinator.

The scheduler accepts `PurserClient` instances bound to distinct peers; the demo supplies fixture-bound clients. Its deterministic functions do not sandbox hostile Python code. Tests exercise hostile requests against the service model, rather than OS isolation. The fake is never a fallback for an unavailable real gateway.

## Run the demo

Use Python 3.12 with `cryptography`; tests also need `pytest`. The ledger uses POSIX locking, so run this slice on Linux, WSL, or macOS. From this directory:

```bash
python3 -m bosun.cli run --demo
python3 -m bosun.cli status report-demo
python3 -m bosun.cli resume report-demo
python3 -m bosun.cli stop report-demo
```

`--directory PATH` before the command selects a separate runtime directory. The default is `Orchestrator/.runtime/demo/`. One ledger holds one finite run. `run --demo --upcoming` explicitly simulates forthcoming Purser support; it does not enable features on a real gateway.

Status omits handles and request bodies. Exit status 2 indicates paused, incomplete, or refused work. The demo saves its fake environment beside SQLite for ordinary separate CLI invocations. That JSON snapshot is test state, not durable real authority; abrupt-process-loss guarantees are not established for the combined demo snapshot. Recovery tests keep the fake service alive independently while reopening Bosun's actual ledger.

## Files

| File | Responsibility |
|---|---|
| `bosun/client.py` | Typed client protocol, compatibility profile, pinned TLS 1.3, framing, signatures, enrollment |
| `bosun/fake.py` | Test-service authority, versions, budgets, approvals, replay, observations and vulnerable controls |
| `bosun/ledger.py` | Runs, steps, attempts, outbox, artifacts, full synchronization and single-controller lock |
| `bosun/workflow.py` | Fixed graph, deterministic workers, grants, result checks, replacement and stop |
| `bosun/recovery.py` | Exact replay, ambiguity handling and checked status settlement |
| `bosun/demo.py`, `bosun/cli.py` | Explicit demo fixtures and commands |
| `tests/` | Workflow, crash, hostile-call, TLS, CLI and ledger checks |
| `tools/mutation_check.py` | Baseline-first planted bugs with restoration |
| [protocol.md](protocol.md) | Exact calls and compatibility seams |
| [design.md](design.md) | State, recovery argument and trust limits |
| [Validation report](reports/first-slice.md) | Evidence and remaining integration work |

## Compatibility

`Features()` defaults to all future fields disabled. The baseline uses separate read and write grants, preventing workers from writing inputs. Workers request exact versions, but baseline grants cannot prevent reading other versions of that same input.

`Features(object_views=True, write_idem=True, requester_budget=True)` is an explicit integration declaration, not negotiated evidence. Views add `pins` to read grants and `writes` to write grants. Write replay adds stable `idem`. Approved sends pause unless requester-budget protection is enabled, since the older approval funding path can bypass a task's own one-send pool.

Scoped `status.get` landed first, and object-view implementation was arriving during this slice. Write replay and approval-pool changes still require explicit compatibility checking. Purser is changing concurrently; verify the deployed profile. Unsupported fields are never silently stripped. No workflow contract is added to Purser: the authorized client-only direction deliberately differs from the stronger proposed boundary in [note 64](../docs/proposals/64-bosun-capabilities-and-purser-integration.md).

## Requests to Purser

These are proposed changes to existing operations, not invented calls sent by Bosun.

| Request | Proposed shape | Failure prevented |
|---|---|---|
| Object views, expected in the brief | Optional `writes: [object_id]`, `pins: {object_id: version}` on derive/invite | Input mutation through combined grants; reading unintended versions |
| Write replay, expected | Optional `idem` on `obj.write`; identical content returns the original version, changed content is `replay_mismatch` | Ambiguous writes causing duplicate publication or guessed success |
| Requester approval pools, expected | Existing `mail.send {..., approval: id}`; reserve distinct union of requester and approver pools while preserving D19 funding | Multiple funded approvals escaping a task's allowance |
| Decision ID in send replies | Existing `mail.send` result gains `decision` alongside `status`; replay returns the same ID | A revoked caller currently cannot discover the ID needed for status lookup |
| Scoped operation lookup | `status.get` accepts exactly one of `{decision: id}` or `{idem: operation_id}`, scoped by the presented handle | Recovery without guessing sequential IDs; approved effects must remain requester-visible |
| Issuance replay | Optional `idem: command_id` on `handle.derive` and `agent.invite`, bound to exact content | Lost replies minting extra grants, pools or invitations |
| Invitation recovery | Protected retrieval of the same open code, or atomic cancel-and-reissue that cannot replace a redeemed peer | Existing hashed code storage cannot simply return the original code after loss |
| Approval request replay/inspection | Optional `idem` on `approval.request`; requester-scoped state, expiry and effect fingerprint lookup | Unidentified pending approvals and repeated requests after reply loss |
| Read attribution | `obj.read` optionally returns `attribution: {decision, grant, peer}` bound to exact version/digest | Matching bytes alone cannot prove which attempt wrote them |
| Feature description | Versioned support profile; transport shape to agree | Client flags alone do not prove server semantics |

Broker-enforced generations, selected-report binding and one logical effect slot would be stronger separate features. Current generation checks constrain an honest scheduler; actual loss of rights requires broker revocation. A compromised coordinator can still misuse its ordinary source grants, choose an in-scope wrong report, or start more work if its source permits it.

## Findings

- A durable outbox ID is not automatically a server replay key. Baseline writes, derives, invites and approval requests pause after ambiguous dispatch. Per-connection IDs do not establish cross-connection replay.
- Current successful `mail.send` replies contain `status`, without the decision ID required by `status.get`. `Workflow.reconcile(run, decision)` checks the returned mail's peer, `idem`, recipients, subject, body hash and attachment versions before recording its outcome. It never executes provider reconciliation itself.
- An acknowledged `uncertain` result remains uncertain after a later denial or revocation. Stop preserves prior outputs and never refunds effects.
- Person approval occurs independently on Purser's paired device. Bosun relays the approval ID and has no human-signing or `approval.decide` method.
- The fake covers used authority/version/budget/replay semantics. It does not implement Purser's MIME checks, real clock, cryptographic person approvals, sandbox or power-loss durability.
- There is no remote work listener, discovery, queue protocol, network confinement or attestation in this slice. These require explicit integration; no such Purser operations are invented here.

## Verify

```bash
python3 -m pytest -q --basetemp=/tmp/bosun-orchestrator-tests
python3 tools/mutation_check.py
```

Native Linux temporary test databases make full SQLite synchronization faster than `/mnt/e`. Source, reports and mutation logs stay under `Orchestrator/`. No system or Purser setting is changed. The mutation runner requires an unmodified passing baseline, asserts each edit occurs once, requires assertion failure rather than collection failure, and restores in `finally`. Logs are in ignored `.runtime/mutations/`.
