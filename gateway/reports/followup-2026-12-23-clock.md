# Follow-up: the clock after a restart, and the first findings on setup

2026-12-23. Found by the W12(a) run on the Hyper-V VM, on `v0.60.1` and `v0.62.0`. No schema or wire protocol change.

## The bug

After a reboot the clock is uncertain by design (D7, [step 11](gateway-11-real-clock.md)): only the wall clock knows how
long the machine was off, so grants, approvals and invitations pause until the operator confirms the time. The protocol
said the operator does that with `clock.certain`. But a service refuses that operation as test-only (D28(2)), and
`purser-admin` had no command for it. **So any service stayed paused for good once its machine restarted.** Restarting
or upgrading the service didn't help. Step 11's test confirmed the time by setting the clock object directly, so it
couldn't notice.

**In setup:** its usual restart comes before Purser first runs, and does no harm. A restart after that, during setup or
any day later, left a new user stuck.

## What changed

- **It goes on by itself when network time agrees** ([D7-C2](../../docs/decisions.md#d7-c2)). While the clock is uncertain,
  the service looks at `timedatectl`'s `NTPSynchronized` every 2 seconds, and after 2 minutes every minute. Only a plain
  `yes` counts. The kernel starts each boot unsynchronized, so a yes is from this boot. It is journaled as
  `clock_confirmed`, by network time.
- **`purser-admin clock confirm`** is for a machine without network time. It says why work is paused, shows the machine's time, and confirms it only on `yes` or
  `y`. Anything else changes nothing and exits 1.
- **The operator socket takes `clock.confirm`,** which can only confirm, and is journaled. `clock.certain` and
  `clock.advance` stay refused.
- **`setup` asks the same question** when it finds the clock still uncertain after 5 seconds, before the phone.
- **`check` names the command** in its warning.

Time off still counts: a grant that ran out while the machine was off is expired once the time is confirmed, and a
recovery's 72 hours still count only measured time.

Two smaller findings from the same run:

- **`upgrade` hid why its fetch failed.** `git fetch --quiet` prints nothing when a tag made here differs from origin's.
  It now fetches without `--quiet`, and the message names the tag.
- **The second `test_init_service.py` failure (W12(b)) was the test's:** it needed port 8755, which the VM's own portal
  holds. It now takes any free port.

## Setup, from the first look on a real VM

A new Ubuntu 26.04 VM (systemd 259, virtual TPM) ran `setup.sh` as far as the list of changes, and answered no:

- **No `tss` group and no restart on systemd 256 and later.** There systemd's own service opens the TPM. On the VM, a
  user outside `tss` who couldn't open `/dev/tpmrm0` sealed and opened a key with the `linux-tpm` backend, and its key
  type included the TPM. The probe now reads systemd's version (`linux_tpm` is `service`), and `init` and `setup` ask
  for the group only before 256 (Ubuntu 24.04). **The TPM is still required (D35-C5, D35-C6):** a missing one is refused
  as before, and the running service's Locker must open.
- **The list of changes is in plain words.** `show` at the question prints the exact commands. The default is still no.
- **`setup.sh` picks up new code** until Purser has its settings. Before, a second run stayed on the first run's code
  without saying so. It never replaces local changes, says which version it runs, and once there is a `service.json`
  only `purser-admin upgrade` moves it.

## Vulnerable builds

`clock_confirmed_without_yes`: the time is confirmed whatever the answer. Caught in the command and in setup.

`clock_ignores_network`: the service goes on whether or not network time agrees. Caught by an unsynchronized machine.

## Tests

`tests/process/test_clock_confirm.py`: a real service with an enrolled agent, whose saved clock is changed to another
boot's. The agent is refused, then reads again after a yes; anything else changes nothing; two hours off ends a one-hour
grant. Setup is stopped at the phone, "restarted", and goes on. The setup changes have tests beside step 64's. Planted
bugs: 20 of 20 caught, one only after its test was made stricter (setup not waiting for network time).

## Result

One checkpoint run (`tools/checkpoint.sh gateway`) in a cloud container, Ubuntu 24.04 with Python 3.12 and xdist, on the
final code: **1,784 gateway tests pass**, and the four flake-prone files three times in a row. The Windows TPM round trip
was skipped there. Bosun wasn't run: nothing it uses changed.

## On a real VM (2026-12-23)

Three real reboots of the setup trial's VM (Ubuntu 26.04, chrony), as reported by the session that ran them. Seconds after boot:

| Commit | Network time | Result |
| --- | --- | --- |
| `13103fa` | on | service started at 7.5, synchronized at 13.9, confirmed at about 14.0 |
| `13103fa` | off, turned on at 45.5 | still paused at 36.8; `no` to `clock confirm` left it paused; synchronized at 52.1 and confirmed at about the same time |
| `dfbd5df` | on, nothing touched | confirmed at about 13.9; `check` said 22 ok |

## Limits

- **`bosun golden` still asks for the `tss` group** on every Ubuntu version. It does no harm there.

- **Not tried for real:** network time arriving more than 2 minutes after the start, and a machine whose clock is wrong at boot.
- **Someone who can fake network time at a restart** could set the clock back and keep an expired grant alive for as long as
  the clock is wrong. Matt accepted this (D7-C2). Purser can't tell which time server Ubuntu believed.
- **A machine that never gets network time** stays paused after a restart until someone runs the command, and nothing tells
  the person on their phone. That may include WSL, which wasn't tried.
