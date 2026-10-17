# Bosun slice 2 design

Bosun stores scheduling facts and uses ordinary Purser grants. This authorized client implementation differs from note 64's proposed broker workflow contract. It does not claim equivalent protection against a compromised coordinator.

## State

The fixed graph is two analysts, then assembler, then sender. Steps use `blocked`, `ready`, `assigned`, `running`, `result_available`, `failed`, `cancelled`. Attempts retain generations and actual handle references. Effects are separate: a sender can have `state=result_available` and `effect=uncertain` simultaneously.

Runs can be `ready`, `running`, `paused`, `complete`, `failed`, `stopping`, `stopped`. Confirmed terminal runs do not schedule on resume. SQLite tables store runs, steps, attempts, commands, artifacts and schema metadata. State transitions are transactional, with WAL and full synchronization. A POSIX lock excludes a second mutable controller.

## Crash-recovery argument

Before acting, Bosun commits an exact command and stable ID. It commits `sending` before the call and the response afterward. A process disappearing between these commits leaves explicit ambiguity.

Mail always uses the same `idem` for its run, sender generation and effect. Sender replacement is refused. Advertised status lookup by operation ID or a known decision validates the exact effect before settling it, including after revocation. Without lookup, unknown outcomes may replay only the same operation. A refusal never erases prior uncertainty. Accepted receipts are terminal even if step state was not yet advanced.

An accepted effect ends this path. Failed/cancelled operations do not automatically receive a new effect ID. No coordinator path refunds budgets. Ordinary shared pools bound the run; requester-pool protection is required before exercising approvals.

The outbox ID cannot make other operations idempotent. Authenticated hello determines supported replay contracts. Derive, invite, write and approval request use their stable command IDs when advertised. A command still `pending` has not been dispatched and can run. Baseline mutations found `sending` pause. Stop can recover an ambiguous grant by exact advertised issuance replay, then revoke that same grant; otherwise it remains unconfirmed.

Expected-version conflicts do not prove who published a write. A lost compute response can repeat the same pinned assignment and idempotent publication, yielding the original version. It cannot switch to a new write ID or newer base version. A stale ledger never overrides service revocations or consumption.

## Results and replacement

A worker result names the expected object, an actual version newer than the starting version, and a matching digest. Bosun reads that exact version from Purser before storing the artifact reference or advancing. A false `done` claim or digest mismatch pauses.

Replacement first revokes old handles, then advances generation. A consumed result cannot be replaced through this API, and attempts are finite. An honest scheduler rejects stale generations. With advertised read attribution, the exact version must name the expected worker peer. Without it, digest checks cannot prove authorship. Attribution does not prove a generation or code identity; broker-enforced fencing remains outside this slice.

## Process ownership and approvals

Live workers are separate processes with separate state directories outside the coordinator runtime. They generate and durably save their keys before enrollment. The coordinator uses invitations and pipe proxies and never receives those keys. Key-owning worker WireClients are refused. A lost enrollment response is recovered by authenticating with the worker's existing persisted key. The coordinator never repairs identity by generating a replacement worker key.

Computation, reads and writes occur in the worker process. The controller's durable compute assignment contains exact input versions, output base, narrow handles and stable write ID. Pipe replies correlate to request IDs; a broken or ambiguous pipe closes rather than allowing a late response to settle a later command. The caller can relaunch the same worker state and resume.

Approvals require a person above the coordinator in the delegation chain. An operator-issued coordinator root has no such approver. Bosun requests an exact effect and polls requester-scoped status; the independent person signs Purser's displayed text and effect fingerprint. Once an effect is dispatched, a used approval must not block recovery of its outcome. Requester and approver pools both constrain approved sends under D23.

When receipt lookup is advertised, the coordinator also corroborates a worker's delivery claim through its own session and ancestor handle. A fabricated worker receipt cannot mark the report delivered. Reconciliation uses that same independent connection. Baseline compatibility lacks this corroboration and relies on the deterministic worker returning the gateway's reply; it does not prove outcomes against a hostile worker implementation.

## Trust limits

The local worker processes are not hostile-process sandboxes. A malicious program sharing an OS account may access other process memory or files. This slice proves that the application does not copy worker keys into coordinator-owned state; deployment still needs host isolation for hostile code. Basic child environment allowlisting avoids forwarding operator credential variables. The fake models used authority/version/budget/replay semantics; its fixture approvals are not production signatures.

Independent TLS tests verify signatures, correlation, pinning, enrollment loss and reconnects. Real broker subprocess tests cover baseline advertisement, all features and a person's signed approval. They launch four enrolled workers, independently observe published store files and receiver records, and scan coordinator-owned state/files for the worker key bytes. Bosun imports no gateway module and reads no Purser database. The baseline target is the current broker with hello features suppressed inside that test process, not a historical binary. Cross-machine dispatch, hostile-process confinement and deployment remain separate work.

The demo's JSON service snapshot exists for ordinary CLI continuity, not power-loss-safe authority. Crash tests preserve the external service model while reopening the real Bosun database. Full receiver/provider persistence remains Purser's responsibility.
