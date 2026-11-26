# Gateway step 58: upgrades, release tags and the certificate timer

2026-11-26. The fifth deployment step of [D35](../../docs/decisions.md#d35), D35(6). Matt accepted the
six recommendations as [D35-C4](../../docs/decisions.md#d35-c4). No schema or wire change. New:
`purser-admin upgrade`, [RELEASES.md](../../RELEASES.md), a certificate timer written by `install.sh`,
and [gateway/service/README.md](../service/README.md). The live service, its state and Matt's private
files were not touched, and no tag was created: Matt creates and pushes them.

## What it does

**Releases** (C1) are annotated tags `vMAJOR.MINOR.PATCH`, the minor number following the gateway step.
The first is to be `v0.58.0`. `RELEASES.md` lists each tag's storage schema and wire protocol, and
`upgrade` reads it **at the tag it is about to install**. A tag must therefore list itself.

**`purser-admin upgrade TAG`** (C2), in order:
1. `git fetch --tags origin`, unless `--no-fetch`.
2. Refuse, changing nothing:
   - local changes to tracked files (`local_changes`);
   - a tag that isn't release-shaped (`bad_tag`), isn't annotated (`unknown_tag`), or isn't in its own
     `RELEASES.md` (`unlisted`);
   - a release whose schema is older than the database's (`downgrade`): going back is a restore.
3. `check` (through the running service) must pass (`check_failed`).
4. A snapshot to `~/.purser/snapshots/before-TAG-TIME` (step 57).
5. Stop the service, and wait until it has stopped (`still_running` otherwise, nothing changed).
6. `git checkout --detach TAG`; start the service, which migrates and keeps its own copy of the
   database; wait for it, giving up early if the unit stops being active; `check` again.

**Only the user unit** (C3): `systemctl --user stop|start|is-active purser`. With `--no-service`, the
operator is asked to stop and start it, and `upgrade` still confirms that they did.

**When the new release fails** (C4), to start or to pass its check, the previous commit is checked
out again:
- if the schema didn't change, the old code starts again and nothing else has changed;
- if it did, the old code can't open the database, so the service stays stopped and `upgrade` prints
  `purser-admin restore SNAPSHOT`. It never runs it, because a restore ends every grant (D35-C3).

**The certificate timer** (C5). When `service.json` has a portal, `install.sh` runs
`python3 -m purser.units cert-timer`, which writes `purser-cert.service` (a oneshot `tailscale cert
--cert-file CERT --key-file KEY HOST`) and `purser-cert.timer` (daily, up to an hour's random delay,
persistent), then enables the timer. Paths and the host must be plain (absolute paths of safe
characters, a dotted host name), so nothing can be smuggled into the unit's command line. It prints
`sudo tailscale set --operator=$USER` for Matt; that's a system setting. The portal already reloads a
renewed certificate. `check` already warned when the portal certificate ends within 14 days and failed
once it had ended, so it needed no change.

**Compatibility** (C6, closes X07) is in `RELEASES.md`: wire protocol 1 throughout `v0.x`, a newer
database refuses to start, upgrades only go forward, rollback is a restore.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `upgrade_skips_check` | a failing check stops the upgrade | the upgrade proceeds with a failing check |
| `upgrade_without_snapshot` | a snapshot comes first | no snapshot is taken |
| `upgrade_dirty_tree` | local changes stop the upgrade | a local edit runs as if it were the release |
| `upgrade_allows_downgrade` | an older release is refused | the older code is checked out (and, unable to open the database, rolled back) |
| `upgrade_restores_itself` | the operator decides on a restore | a failed upgrade restores its snapshot by itself |

## Result

- **18 model tests** in `tests/test_release_units.py`: the releases table, this checkout's table
  matching the current schema and protocol, release-shaped tags, the timer's units and their
  refusals of unsafe paths and hosts, the command writing units only with a portal.
- **18 process tests** in `tests/process/test_upgrade_service.py`. A throwaway repository holds the
  gateway at annotated tags: `v0.1.0` and `v0.2.0` (schema 13), `v0.2.1` (won't start), `v0.2.3`
  (starts, but its check fails), `v0.3.0` (a migration to 14) and `v0.4.0` (a migration to 15, then
  won't start), plus a lightweight tag. A stand-in `systemctl` runs the service from that checkout.
  - **Full path:** check, snapshot, stop, checkout, start, migrate, check; the journal and the stand-in's
    calls.
  - Refusals: going back, local changes, a lightweight, unknown, malformed or unlisted tag, a failing
    check; each leaves the old release running.
  - Failures: a release that won't start, and one whose check fails, put the old code back running; one
    that moved the schema leaves the service stopped with the restore command printed.
  - `--no-service` with an operator who didn't stop the service changes nothing.
  - Each switch.
  - Three consecutive runs passed; one earlier run failed when a status request met the stopping
    service's closing socket, which `upgrade` now counts as not running.
- Full gateway suite: **1575 passed** in 136.55 s, plus the TPM round trip (1 passed): **1,576**
  (1,540 before, plus 36).
- Flake-prone process files, **three consecutive times**: **28 passed** each (19.40 s, 15.91 s, 20.53 s).
- **A harness hang, found and fixed.** The first checkpoint's second flake pass hung (as step 57's had):
  `test_elapsed_time_carries_on_through_a_crash` sat in the lab's `Puppet.kill`, which waited for EOF
  on a killed puppet's stderr. Under parallel load, bwrap's sandboxed child had missed its
  die-with-parent signal and outlived the killed bwrap, holding stderr open while it waited on its
  command channel, which `kill` closed only afterwards. `harness/lab.py` now closes the command
  channel first (the puppet exits on its EOF) and bounds the wait. The checkpoint above ran with it.
- **20 of 20 planted bugs caught** after a clean baseline, each restored byte for byte. The first run
  caught 18: ignoring the check after the switch, and not waiting for the service to stop, survived,
  so the `v0.2.3` and `--no-service` tests were added. A twenty-first, not detecting an inactive unit
  early, only makes a failed start take the full wait: equivalent in outcome, so not counted. Aimed at:
  - the tag and table grammars, the annotated-tag, local-change, listed and downgrade refusals, and
    reading the table from the tag rather than the checkout;
  - both checks, the snapshot, the wait for the stop, a failed start;
  - going back: the commit, restarting the old code, the schema comparison, never restoring, the hint;
  - the units' path check, schedule and portal condition.

## Limits

- **No tag exists yet.** `v0.58.0` is listed for Matt to create from this step's commit and push.
- **Not run against real systemd or a real `tailscale cert`.** The stand-in `systemctl` starts and
  stops the service as the user unit would; the timer's units were checked as text. The fresh-VM
  golden path (slice 12) runs `install.sh` for real.
- **`upgrade` runs from the checkout it changes.** Its own code is the old release's; a change to
  `upgrade` itself takes effect from the next upgrade.
- **Tags are trusted as `origin` serves them.** They aren't signed yet; anyone who can push tags to
  the repository can offer a release.
- **A failed upgrade that moved the schema needs the operator**, and the restore ends every grant.
