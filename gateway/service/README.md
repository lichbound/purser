# Running Purser as a service

## A new gateway

On Ubuntu 24.04 or 26.04 with a TPM (a virtual one works), as your own user:

```bash
curl -fsSLo purser-setup.sh https://raw.githubusercontent.com/lichbound/purser/main/gateway/service/setup.sh
sh purser-setup.sh
```

This works from release `v0.64.0` on. It lists every system change it needs (type `show` for the exact commands) and asks once, asks three
questions, and ends with your phone signed in. On Ubuntu 24.04 it needs one restart partway. You need the Tailscale app on the phone, and MagicDNS and HTTPS
Certificates turned on in [Tailscale's DNS settings](https://console.tailscale.com/admin/dns). If it stops, run it
again: it keeps your answers.

To give another person access, run `purser-admin person add NAME`. It asks whom their agents may email, prints the message to send them, waits for their passkey, and asks you to compare the fingerprint they read to you. They then connect their own agents from the portal, and can remove them there.

Agents and phones can reach the gateway only from private networks and Tailscale. For a VPN with other addresses, add
its range to `service.json`, such as `"networks": ["198.18.0.0/15"]`, and restart the service.

## After the machine restarts

Purser starts again by itself. It pauses grants and approvals until Ubuntu says the machine's time agrees with network
time, usually within a minute, and then goes on (D7): only the machine's own clock knows how long it was off, and a wrong
one could keep a grant alive too long. Until then agents see `clock_uncertain`. If the machine has no network time
(`timedatectl` shows `System clock synchronized: no`), run:

```bash
purser-admin clock confirm
```

It shows the machine's time and goes on when you say it is right. `purser-admin check` warns while this is waiting.

## By hand

`install.sh` installs the gateway as a systemd user service in WSL or Linux (D28). On a new machine it
runs `purser-admin init` first (D35(2)). When a portal is configured it also writes
`purser-cert.timer`, which renews the portal's certificate daily with `tailscale cert`; the portal
picks up the new one without a restart. For the timer to work, this user must be allowed to run
`tailscale cert` (once: `sudo tailscale set --operator=$USER`). `purser-admin check` warns when the
portal's certificate ends within 14 days, and fails once it has ended.

On plain Linux with a TPM, `init` offers the `linux-tpm` Locker (step 59): before systemd 256 (Ubuntu 24.04) the service's
user needs `/dev/tpmrm0` (`sudo usermod -aG tss $USER`, then log in again), and systemd must be able to use the TPM
(`systemd-analyze has-tpm2` says `yes`; on Ubuntu 26.04, `sudo apt-get install -y libtss2-rc0t64`).
On systemd 256 and later (Ubuntu 26.04) the data key is a user credential, sealed with the host key and
the TPM together (step 60). See
[the Locker's README](../locker/README.md).

## Upgrading

Install from a git checkout of a release tag, never from a working branch. To move to a newer release:

```bash
purser-admin upgrade v0.59.0
```

It fetches tags from `origin`, then refuses if the checkout has local changes to tracked files, the
tag isn't annotated or listed in [RELEASES.md](../../RELEASES.md) at that tag, or the release is older
than the database. Then it runs `check` (which must pass), takes a snapshot to
`~/.purser/snapshots/before-TAG-TIME`, stops the service, checks out the tag, starts it (it migrates,
keeping a copy of the database), and runs `check` again. `--no-fetch` uses the tags already present;
`--no-service` asks you to stop and start the service yourself instead of running
`systemctl --user`.

If the new release won't start or its check fails, the previous code goes back. When the schema didn't
change, the old code starts again and that's all. When it did, the service stays stopped and
`upgrade` prints the restore command for its snapshot. It never runs it, because a restore ends
every grant (D35-C3): agents then ask for fresh authority.

## Snapshots and restores

```bash
purser-admin snapshot ~/.purser/snapshots/manual-1     # while the service runs
systemctl --user stop purser
purser-admin restore ~/.purser/snapshots/manual-1      # with it stopped
systemctl --user start purser
```

A restore keeps the state it replaces beside it, ends every grant and everything waiting from before
it, and carries forward revocations made since. A snapshot holds the gateway's TLS key, and with the
lab `file` Locker its key too, so keep it owner-only. A `tpm` snapshot restores only on the same
machine, to the same state path. See [step 57](../reports/gateway-57-snapshot-restore.md).
