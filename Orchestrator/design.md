# Bosun design through slice 7

## Mail evidence and measurements

Mail effects are enumerated through the coordinator's existing lineage view, then enriched from its own `status.get`: `mail_answer.receipt` is the mail server's reply, whereas an accepted outcome with `evidence: "mailbox_copy"` is settlement by the provider's copy. The inspector and stop summary retain that distinction and the provenance. The sender's existing `Commands.reconcile_mail` still validates peer, operation ID and the exact mail summary before accepting any outcome. Worker-provided receipt/evidence fields never establish delivery. A held send retains its original ID and allowance; neither resuming, inspecting, measuring nor stopping can resend it under another ID.

The operator's `DemoLab.reconcile_mail` owns the control-channel operation, followed by a fresh wire inspection. `easy` invokes it once after coordination has stopped and before the lab closes. The coordinator is never given the lab/control socket. That operation asks Purser about all uncertain effects in this operator-owned lab; the wire client has no reconciliation mutation. A copy arriving after stop changes current evidence, not the recorded state at stop or the coordinator's completed/paused scheduling history. SMTP configuration passes through unchanged and the Mac worker needs no new behavior.

The protocol cannot reveal whether IMAP is configured. Optional `Report.mail_lookup` is operator display metadata only: false means "no lookup available", true means "waiting for the provider's copy", and omission explicitly labels lookup availability unavailable. No hint is used to settle, release or replay an effect. Only Purser's own outcome does that.

An additive `events` table records run, step and outbox state changes using SQLite triggers, in the same transaction as each transition. Explicit events record automatic/manual replacements atomically with generation changes, recovered commands, pre-assignment `handle.tree` samples and the first stop inspection. Outbox history retains only replies needed for mail/status/approvals, omitting document-read bodies and issuance handles. The existing outbox remains secret state. There is no timestamp backfill for older ledgers and no new schema version requirement for these additive tables.

`metrics.run_metrics` and `metrics.metrics` only read the ledger and use read-only operations on the coordinator's own session. They never instantiate workers, call the control channel, approve, revoke or reconcile. Counts distinguish scheduling completion from subsequent stop cleanup. Replacement and recovery events retain their classification; repeated unresolved lookups do not count as recoveries. A stop snapshot preserves already-accepted and held effects even after later settlement.

Grant samples come from `handle.tree` before an assignment is dispatched; current limits come from a new tree view. Each sample retains operations, read/write objects, pins, endpoints, shared sends remaining, lifetime remaining and status. No sum of inherited budgets is meaningful. Usage comes from `effects.list` with ledger step associations; reads visible in the ledger are explicitly a subset because worker-internal reads are not advertised. Missing lineage coverage makes totals unavailable.

Host wall-clock history supplies elapsed observations, including pauses and downtime. The gateway journal has no timestamps, so metrics never claim exact approval latency or effect-uncertainty duration. The first recorded uncertain observation and first terminal observation bound the reported observed interval; an unrecorded settlement leaves that interval unavailable. Missing old history stays unavailable. Clock corrections can distort these measurements, and backwards start/end intervals are refused. These are research measurements, never authority inputs.

Only coordinator-owned status queries establish terminal observation times. A worker's mail reply, embedded journal entries or claimed source labels cannot settle a timing interval. Approval readiness now uses the coordinator's ancestor-scoped `approval.status`, with a new stable `approval-observation` command tag to preserve old outbox identities. Metrics ignore older worker-owned approval polls when deriving decision history. Person signatures and exact-mail corroboration remain unchanged.

## Scheduling and evidence

`timing.py` validates `effect_seconds` from authenticated `hello`. Effect waits exceed the advertised bound by 30 seconds for queueing and 15 for transport; coordinator waits cover the full assignment plus 30 seconds. An analyst includes every permitted call, its maximum retry pause and a fixed I/O margin. `check_waits` enforces the order whenever a timing profile is constructed. The model lab's two 90-second HTTP phases give a 180-second bound and a 225-second effect wait. Eight-call runs need 4,576 seconds and are refused under the unchanged 3,600-second cap; six calls fit. A faster advertised service can fit eight. Without the feature, explicit lab configuration propagates through coordinator configuration, local bootstrap, saved worker identity metadata and remote bundles, and is labeled as fallback. No dependency is added to the refreshed Mac kit.

The lab sizes source duration and total send allowance from configured bounds before startup. The client sizes the run from negotiated bounds, and rechecks the cap on resume without renewing old authority. Each assignment checks current lifetime through the worker's authenticated session. Relative issuance bounds stay frozen in the durable outbox.

Each analyst step derives one coordinator-owned `derive,http` pool from the source, with `model_calls` sends. Its generations derive `http` grants from that pool. This sibling branch preserves the report's separate one-send pool and is revoked explicitly at stop, including an issuance whose reply was lost. Replacement revokes only generation grants, retaining the step pool and its consumption.

Recoverable pauses carry an explicit worker retry hint. The coordinator fences old grants, enumerates effects under the run and model allowance branches, and refuses to advance generation if the step has any unresolved effect or incomplete evidence. Enumeration includes IDs invented by an altered worker. Step associations and assigned-ID labels come from the coordinator ledger, with grant ancestry and holders supplied by Purser. The single automatic replacement marker and generation transition commit together. Manual replacements remain bounded by three generations. Superseded commands retain their identities and leave the replay queue. The sender stays unreplaceable; a successor consuming a result closes replacement.

Before automatic replacement, a gateway-confirmed publication whose worker reply was lost is read and independently verified. Its artifact and recovered compute receipt commit together in the original generation, preserving its effect identity and avoiding another output version. Recovery first checks for an already settled publication without changing its assignment. If replacement is still needed, it checks again after revocation so a racing old publication cannot slip between inspection and generation advancement.

`inspect.py` opens Bosun SQLite read-only and uses only the coordinator's session. D25's `handle.tree` supplies current worker-bound grants and the holder names above the source. It supplies no handles, no sibling lineages and no authority above that source. `effects.list` supplies all decisions under the task's run/model branches, with pagination, independent of Bosun's ID policy. Invalid or incomplete pages fail closed; enumeration is bounded at 100 pages per branch. Live grant data replaces stale worker samples. Without `lineage_view`, the known-ID/status and explicitly stale worker-description fallback remains. Input selections, generations, role/ID associations and verification records retain ledger provenance; gateway grant IDs do not attest a generation or worker program. Writer attribution comes from the coordinator's exact-version read. Revocation does not prevent either view. Old ledgers without additive pause/attribution tables remain readable.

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

Computation, reads and writes occur in the worker process. Before any work, the worker accepts one explicit durable assignment after inspecting each actual grant. It binds run, role and generation, read/write/send handles, exact input versions, output/base, stable operation ID and permitted recipients. Only higher generations replace it; an exact assignment-command replay returns its saved receipt. Operations must match the current assignment and role. Foreign handles, widened grants, stale requests and analyst send authority are refused independently of the coordinator ledger.

Worker SQLite records command content, intent and result plus an append-only audit. A lost response may replay the same command, with gateway idempotency providing a second recovery layer. The worker never guesses that a failed handoff was harmless. The audit can be compared to Purser's write/send records by operation ID; Purser does not provide per-read journal evidence.

Pipe and TLS transports share the same dispatcher and proxy interface. Remote workers connect outward to Bosun, pin its certificate and enroll a separate channel key through a single-use expiring token. Reconnect signs a fresh challenge, starts new frame sequences and restores the same assignment. Existing keys and command IDs survive; lost state requires a new peer. A channel token or TLS certificate does not mint Purser authority: the gateway still binds every handle to the worker's separate session key.

Approvals require a person above the coordinator in the delegation chain. An operator-issued coordinator root has no such approver. Bosun requests an exact effect and polls requester-scoped status; the independent person signs Purser's displayed text and effect fingerprint. Once an effect is dispatched, a used approval must not block recovery of its outcome. Requester and approver pools both constrain approved sends under D23.

When receipt lookup is advertised, the coordinator also corroborates a worker's delivery claim through its own session and ancestor handle. A fabricated worker receipt cannot mark the report delivered. Reconciliation uses that same independent connection. Baseline compatibility lacks this corroboration and relies on the deterministic worker returning the gateway's reply; it does not prove outcomes against a hostile worker implementation.

## Trust limits

Since slice 6, local workers on Linux run under bubblewrap, and Purser is their only route to anything protected: they see their own state directory, read-only code and runtime, and nothing of other workers, the coordinator or the operator's home. They can't open network connections; a fixed-address dialer hands them sockets to the gateway only. A compromised worker can still misuse its own grants, return a wrong but well-formed draft, or stall. The coordinator, and remote (Mac) workers, are not confined. Confinement isn't attestation: Purser still can't tell what code a worker runs. The fake models used authority/version/budget/replay semantics; its fixture approvals are not production signatures.

Independent TLS tests verify channel signatures, token expiry/reuse, challenge and sequence replay, pins, key separation and registry restart. Real broker process tests cover official baseline advertisement (`--advertise none`), all features, person approval and a report with one network worker. The disconnect test cuts the channel while Purser is paused before the remote write commits, then independently observes exactly one output version and delivery. The operator-lab/coordinator/worker demo commands also run as real processes in tests. Bosun imports no gateway implementation and opens no Purser database.

The Mac instructions use the same commands over the LAN and manual Windows forwarders; physical Mac, firewall and NAT behavior are not exercised by the local tests. The coordinator chooses assignments and retains its source rights, so worker policy cannot establish the person's semantic intent. It constrains how a worker uses its key; it is not a signed task manifest or code attestation. Host isolation, production certificate lifecycle, connection-rate limits and stronger operational availability remain deployment work.

The demo's JSON service snapshot exists for ordinary CLI continuity, not power-loss-safe authority. Crash tests preserve the external service model while reopening the real Bosun database. Full receiver/provider persistence remains Purser's responsibility.
