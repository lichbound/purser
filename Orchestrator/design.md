# Bosun first-slice design

Bosun stores scheduling facts and uses ordinary Purser grants. This authorized first slice differs from note 64's proposed broker workflow contract. It does not claim equivalent protection against a compromised coordinator.

## State

The fixed graph is two analysts, then assembler, then sender. Steps use `blocked`, `ready`, `assigned`, `running`, `result_available`, `failed`, `cancelled`. Attempts retain generations and actual handle references. Effects are separate: a sender can have `state=result_available` and `effect=uncertain` simultaneously.

Runs can be `ready`, `running`, `paused`, `complete`, `failed`, `stopping`, `stopped`. Confirmed terminal runs do not schedule on resume. SQLite tables store runs, steps, attempts, commands, artifacts and schema metadata. State transitions are transactional, with WAL and full synchronization. A POSIX lock excludes a second mutable controller.

## Crash-recovery argument

Before acting, Bosun commits an exact command and stable ID. It commits `sending` before the call and the response afterward. A process disappearing between these commits leaves explicit ambiguity.

Mail always uses the same `idem` for its run, sender generation and effect. Sender replacement is refused. Unknown outcomes may replay only the same operation; Purser returns the authoritative outcome. An acknowledged uncertainty remains unknown after subsequent denial, expiry or revocation. A known decision permits checked read-only status settlement without resending.

An accepted effect ends this path. Failed/cancelled operations do not automatically receive a new effect ID. No coordinator path refunds budgets. Ordinary shared pools bound the run; requester-pool protection is required before exercising approvals.

The outbox ID cannot make other operations idempotent. A command still `pending` has not been dispatched and can run. A baseline write, derive, invite or approval request found `sending` might already have happened and pauses. An acknowledged grant can be recovered from its saved response; an unknown one cannot. Stop then remains unconfirmed rather than revoking an unrelated parent.

Expected-version conflicts do not prove who published a write. The optional write replay profile helps only when Purser implements it. A stale Bosun ledger must never override the service's revocations or consumption.

## Results and replacement

A worker result names the expected object, an actual version newer than the starting version, and a matching digest. Bosun reads that exact version from Purser before storing the artifact reference or advancing. A false `done` claim or digest mismatch pauses.

Replacement first revokes old handles, then advances generation. A consumed result cannot be replaced through this API, and attempts are finite. An honest scheduler rejects stale generation results. Producer attribution and broker-enforced generation fencing are still interface gaps; hashes and versions alone do not prove authorship.

## Trust limits

The deterministic functions are not hostile-process sandboxes. Narrow job methods are programming structure, not an isolation boundary. The test service models the used authority/version/budget/replay checks and is inspected separately from Bosun's ledger. Its fixture approval method does not implement production cryptographic approval.

Independent TLS tests verify wire signatures, response correlation, pin enforcement, enrollment and reconnects. A separate test launches the real Purser broker as a subprocess and drives the full baseline report through five signed sessions, independently observing its file store and receiver. It imports no gateway module and changes no gateway file. That establishes a bounded end-to-end integration result, while worker dispatch across machines, hostile-process confinement and deployment remain separate work.

The demo's JSON service snapshot exists for ordinary CLI continuity, not power-loss-safe authority. Crash tests preserve the external service model while reopening the real Bosun database. Full receiver/provider persistence remains Purser's responsibility.
