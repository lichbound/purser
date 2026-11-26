# Gateway step 57: snapshot and restore with a fence

2026-11-26. The fourth deployment step of [D35](../../docs/decisions.md#d35): an operator can roll a
service back to a snapshot, and the restore never revives authority (invariant 8). Matt accepted the
seven recommendations of the proposal as [D35-C3](../../docs/decisions.md#d35-c3), which amends
D35(5): a restore **ends** authority from before it instead of suspending it. No schema change; one
operator-socket operation, one admin command and one denial reason (`restored`) are new. The live
service, its state and Matt's private files were not touched.

## What it does

**`purser-admin snapshot DIR`** (C1) asks the running service. Holding the broker's lock, so no
request commits halfway through, it writes SQLite's online backup of `broker.db` and copies the
document store, then `service.json`, the TLS certificate and key (agents' pins still hold after a
restore) and, for the lab `file` Locker only, `locker.kek`. The Locker's wrapped data key is inside
the database. A manifest records every file's SHA-256, the schema, host UTC, the gateway's elapsed
time, the Locker kind and the state path. Files are owner-only. `DIR` must be new and outside the
state.

**A `tpm` snapshot is a rollback, not a migration** (C2). The Windows TPM key is named from the state
directory and can't leave the machine, so such a snapshot restores only to the same path on the same
machine. Moving to new hardware stays with W04.

**`purser-admin restore DIR`** (C3) runs on its own, with the service stopped (it takes the state's
`service.lock`, which a running service holds). It checks the manifest and every file (no extra,
missing, changed or linked file, no path outside the snapshot, no newer schema), renames the current
state to `STATE.before-restore-TIME`, never deleting it, and copies the snapshot into a new state
directory. Its lock stays held until the fence is in place.

**The fence** (C4), one transaction on the restored database:
- every grant is revoked, and later refused as `restored`, not `revoked`, so an agent can tell why;
- everything waiting ends: approvals (pending or approved but unused) are voided, invitations
  cancelled, root requests and account changes expired, unused person-action nonces used up,
  waiting recoveries cancelled, pending devices discarded;
- a new epoch and the snapshot's details go into `meta` and a protected journal entry, `restored`.

Uncertain effects keep their budgets and stay held until the receiver's answer settles them
(invariant 4). Re-confirming means signing fresh root requests, which Bosun's renewal and MCP's
`request_access` already do. Resuming an old root would also revive the operation IDs and budgets
the snapshot forgot, which is why D35-C3 ends rather than suspends.

**Revocations carry forward** (C5). When the replaced database is readable (the usual case: rolling
back a bad upgrade), the restore copies forward what it revoked since the snapshot:
- devices revoked, retired or discarded;
- agent sessions cut off, or whose key was replaced;
- shares and Locker credentials revoked;
- notices switched off.

When it isn't readable, or there is no state, `--previous-lost` is required. That is journaled, and
the portal shows each person a card: restored from a snapshot of a given time; remove again any
device removed since. `--previous-lost` is refused when the state is readable, so revocations are
never dropped by accident.

**People, devices and agent sessions stay** (C6). With every grant ended they can only ask. **Time
needs nothing new** (C7): the elapsed clock carries on from the snapshot under D7, measured within a
boot and estimated (the larger estimate) across one.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `snapshot_unlocked` (service) | the snapshot holds the broker's lock | a write racing the snapshot leaves the store ahead of the database |
| `restore_unchecked_manifest` | every file is checked against the manifest | a replaced TLS key is taken |
| `restore_keeps_roots` | grants from before are ended | an agent reads with its old handle |
| `restore_no_epoch` | everything waiting is ended | an invitation from before is redeemed |
| `restore_forgets_revocations` | revocations made since carry forward | a retired device, cut-off session, revoked share and credential, and switched-off notices all come back |

## Result

- **25 model tests** in `tests/test_snapshot.py`:
  - what a snapshot holds: files, modes, manifest, a `tpm` snapshot without a key file;
  - where it may be written; a write racing it, on the real build and without the lock;
  - checking: changed, extra and linked files, unsafe paths, a missing file or manifest, a newer schema;
  - the fence: grants `restored`, approvals (pending and approved) voided, invitations, root
    requests, person actions and recoveries ended, the journal, people and sessions kept, a fresh
    request working; grants made after a restore unaffected; a second restore a second epoch;
  - carrying forward devices, sessions (cut off, or rekeyed), shares, credentials and notices, and a
    revoked device unable to sign afterwards;
  - when a restore may run: not while the service runs, `--previous-lost` only without a readable
    state, the replaced state kept whole, a `tpm` snapshot only to its own path, the portal notice;
  - each switch.
- **4 process tests** in `tests/process/test_snapshot_service.py`, against a real service with
  `purser-admin` as its own process:
  - **Full path:** snapshot; a session cut off and a document added after it; restore refused while
    running; restore after stopping; the replaced state kept whole; the pin unchanged; the old handle
    refused as `restored` over the wire while the agent can still say hello; the cut-off agent unable
    to connect; no live grant; the later document gone; the journal entry naming the manifest.
  - A tampered snapshot changes nothing.
  - `snapshot` refuses an existing directory or one inside the state.
  - Without the replaced state: refused until `--previous-lost`, then the portal's notice.
- Full gateway suite (`tools/checkpoint.sh gateway`, now with `-n auto`): **1539 passed** in 140.44 s,
  plus the TPM round trip from the checkout (1 passed): **1,540** (1,511 before, plus 29).
- Flake-prone process files, **three consecutive times**: **28 passed** each (16.21 s, 22.07 s,
  18.18 s). The checkpoint's own first pass of them hung for hours with no output; the run was
  stopped and the three passes rerun, each bounded to 15 minutes and verbose so a hang would name
  its test. All three passed quickly. The hang coincided with this session's machine going idle, and
  wasn't reproduced; if it recurs, `-v` and the time bound will show where.
- **34 of 34 planted bugs caught** after a clean baseline, each restored byte for byte. The first run
  caught 33: voiding only pending approvals survived, so a test now approves one before the
  snapshot. They were aimed at:
  - the snapshot's lock, destination checks, lab key, certificate, file modes;
  - every manifest check;
  - each restore precondition;
  - each part of the fence and of carrying forward;
  - the epoch count, the `restored` reason and its boundary;
  - the portal notice and the service's Locker kind.

## Limits

- **Not run on real TPM hardware or the fresh VM.** A `tpm` snapshot's restore was tested only for
  its path rule; unwrapping after a restore on the same machine is the existing TPM backend's
  behavior, not re-demonstrated here.
- **A rollback loses what happened after the snapshot**, apart from the carried-forward revocations:
  documents written since, grants and devices added since, credential rotations since (the older
  version is current again, unless revoked), and the journal since. The replaced state is kept aside
  for inspection; nothing merges it back.
- **Effects after the snapshot are forgotten.** An effect sent after it isn't in the restored journal
  or budgets. Nothing resends it (its grant and operation ID are unknown to the restored state), but
  an effect that was uncertain at restore time is settled only if it was in the snapshot.
- **A person whose every device was added after the snapshot** has none afterwards. If they had a
  device in the snapshot that was revoked since, adding one is a recovery (72 hours).
- **Mapped directories are outside the snapshot.** Their files are where the operator keeps them; the
  restored records of them may be older than the files.
- **A snapshot holds the TLS private key, and a lab snapshot the Locker key, in files.** It is as
  sensitive as the state directory; keep it owner-only.
- **The portal's restore card stays** until the next restore.
