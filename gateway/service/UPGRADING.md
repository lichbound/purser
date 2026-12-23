# Upgrading a Purser service

This is the user-facing upgrade guide ([D34(8)](../../docs/decisions.md#d34), [D35(6)](../../docs/decisions.md#d35)).
It was rehearsed on disposable state by `bosun golden --rehearse`
([Bosun slice 12](../../Orchestrator/reports/slice-12.md)). For the exact behavior of each command, see
[this folder's README](README.md#upgrading), [step 57](../reports/gateway-57-snapshot-restore.md) and
[step 58](../reports/gateway-58-upgrade.md).

## Before you start

1. **Know what you're running.** `git -C ~/purser describe --tags` should name a release tag, and
   `purser-admin status` shows the schema.
2. **Read the target's row in [RELEASES.md](../../RELEASES.md).** Upgrades only go forward. A release
   with a newer schema migrates the database when it starts, and keeps a copy beside it.
3. **Check the service is healthy:** `purser-admin check`. `upgrade` refuses to start if this fails.
4. **Let running work finish.** An upgrade stops the service for a few seconds. Agents reconnect and
   carry on, and nothing that was uncertain is redone. Still, a quiet moment is kinder: wait until
   Bosun's report has finished (`bosun.schedule` prints `complete`) and nothing is waiting for your
   approval.
5. **From a release before `v0.64.0`:** the gateway will take connections only from private networks and
   Tailscale. If an agent or phone reaches it from any other address, put that network in `networks` in
   `service.json` right after the upgrade, and restart ([step 63](../reports/gateway-63-private-networks.md)).
6. **From a release before `v0.65.0`:** the gateway needs Bubblewrap to take connections at all. Check that
   `bwrap --unshare-all --ro-bind / / true; echo $?` prints 0. If it doesn't, the upgrade finds a listener off and
   puts the old release back ([step 65](../reports/gateway-65-confined-listeners.md)).

## Upgrade

```bash
purser-admin upgrade v0.59.1
```

It fetches tags, runs `check`, takes a snapshot to `~/.purser/snapshots/before-TAG-TIME`, stops the
service, checks out the tag, starts it, and runs `check` again. Afterwards:

- `purser-admin status`: the new schema, and the clock certain (from `v0.64.0` it confirms itself when the
  machine has network time; otherwise run `purser-admin clock confirm`);
- `purser-admin check`: everything ok, or a warning you understand;
- a phone approval or one agent request: the portal and agents still work. **Your grants, people,
  devices, sessions and accounts are unchanged by an upgrade.**

## If it goes wrong

- **The new release won't start, and the schema didn't change:** `upgrade` puts the old code back and
  starts it. Nothing else changes. Tell whoever made the release.
- **It won't start, and the schema did change:** the service stays stopped, and `upgrade` prints the
  restore command for its snapshot. It never runs that command itself.

## Restore (rollback)

```bash
systemctl --user stop purser
purser-admin restore ~/.purser/snapshots/before-v0.59.1-TIME
systemctl --user start purser
```

What a restore means for you:

- **Every grant from before the restore ends** (the fence, D35-C3), and so does anything waiting:
  approvals, invitations, root requests. Agents see `restored`.
- **Agents ask again.** Bosun's scheduler notices its root has ended and asks for the same scope. You
  approve it on your phone, and the next report runs under the new root. An MCP agent calls
  `request_access` again. Nothing comes back by itself.
- **Revocations made since the snapshot carry forward**: removed devices, cut-off sessions, revoked
  shares and credentials. If the replaced state can't be read, `restore` needs `--previous-lost`, and
  the portal asks you to remove again any device you removed since.
- **The replaced state is kept** beside it, as `service.before-restore-TIME`. Remove it yourself once
  you're satisfied.
- **A `linux-tpm` or `tpm` snapshot restores only on the same machine.** Moving to new hardware is
  still open (W04).

## What the rehearsal showed

`bosun golden --rehearse TAG` runs, on the golden path's disposable install, an upgrade to `TAG`, a
second report, a snapshot and restore, and a third report under renewed authority. Its evidence file
(`~/.bosun/golden/evidence-rehearsal.json`) records that no root from before the restore became
active again, that a fresh root was approved, and that each of the three reports sent its one email.
The results of the VM run are in [slice 12's report](../../Orchestrator/reports/slice-12.md).
