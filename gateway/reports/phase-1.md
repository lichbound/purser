# Phase 1 report — broker model

**2026-10-15.** Phase 1 of [note 58](../../docs/design/58-test-plan.md): the broker's authority logic in a single process, with unit and scenario tests.

**This is design checking, not security evidence.** Everything runs in one process, and the "attackers" are test code calling the broker directly. Nothing here shows the broker can't be bypassed. That starts in phase 2.

## Result

58 tests pass under WSL2 Ubuntu 24.04 (Python 3.12.3, pytest 7.4.4): the 56 below plus phase 0's two sandbox tests.

| Area | Tests | What they establish in the model |
|---|---|---|
| Handles | 19 | Narrowing only, peer binding, revocation cascade, revocation of a single delegate, elapsed-time expiry along the chain, pause on an uncertain clock, shared pools across repeated issuance |
| Effects | 6 | Versioned writes with attribution (decision, chain, holders), version conflicts, no existence leak in denials, journal-full refused before any effect |
| T1 scope | 5 | A worker can't reach taxes with an invoice handle, borrow the service's handle, or have a renamed path redirect its write |
| T3 revocation | 15 | Revoking or expiring between admission and commit stops both writes and sends; losing authority *after* commit keeps completed effects |
| T7 budget | 11 | Forked and racing workers share one send; a repeated operation ID never sends twice; a lost acknowledgment stays uncertain with no refund; a definite rejection releases the reservation |

## Vulnerable controls

Each scenario runs again with one protection switched off, and the attack must then succeed. All four do:

| Control | Caught by |
|---|---|
| `no_commit_recheck` | T3: late writes and sends land |
| `name_resolution` | T1: a write admitted for the invoice lands on taxes |
| `no_peer_binding` | T1: a worker uses the service's handle to write taxes |
| `per_grant_budget` | T7: two workers each send |

The controls only cover the protections they target. So I also planted five other bugs in a scratch copy of the broker, one at a time, and confirmed the suite fails on each: no operation-ID recheck at commit, refunding on a lost acknowledgment, checking expiry and revocation on the handle only (not its parents), ignoring the parent's expiry when deriving, and not requiring journal room. All five were caught.

## What the model forced us to decide

These came up while writing code. The notes didn't settle them. All are reflected in [protocol.md](../protocol.md); none changes an accepted decision.

1. **Duplicate operation IDs must be checked again at commit.** Note 19 says an operation ID is used once but not *where*. Checking only at admission lets two paused copies of the same send both go out. Caught by a test.
2. **Operation IDs are scoped to the root lineage.** Forked workers retrying the same operation dedupe against each other, and unrelated callers can't collide. Note 19 binds IDs to "caller, grant, service…". Choosing the root rather than each child is a judgment call worth confirming.
3. **Denials don't reveal whether an object exists.** An unknown object and one out of scope give the same answer. Not in the notes; added.
4. **Passing authority on needs its own operation (`derive`).** This stands in for note 53's "declared route". A worker without it can't hand anything further.
5. **Equal-scope delegation is allowed.** The draft protocol said "strictly narrower", which would stop a service passing a caller's exact scope to its worker.
6. **A delegator can revoke one delegate.** Previously revocation was holder-only, so cutting off one worker meant revoking yourself and every other worker. Now the holder of any ancestor can revoke a descendant, never upward.

## Limits carried forward

- Single process, so no confinement, no real concurrency, and no crash behavior. Pause points are deterministic callbacks.
- The store, receiver, and journal are in memory. The journal moves to SQLite for crash tests in phase 4.
- No wire layer yet. Callers pass their peer ID directly; in phase 2 the connection supplies it.
- Leases, approvals, human confirmation, and output restrictions are out of scope for the D2 claim.

## Next: phase 2

Put the broker behind the wire protocol. Run the service and hostile worker as separate processes under bubblewrap, and point the observer at a file-backed store and receiver log. Then expand the breakout suite. Every T1, T3, and T7 scenario should then be re-run across real process boundaries.
