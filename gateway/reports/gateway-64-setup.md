# Gateway step 64: `purser-admin setup`

2026-12-23. Decisions 1 to 3 of [D36](../../docs/decisions.md#d36), and with [step 63](gateway-63-private-networks.md)
the first of its five slices. No schema change and no change for agents. No real system setting, service or
credential was touched: the system tools in the tests are stand-ins. It was [run on a fresh VM](#vm-trial-2026-12-23) the same day.
Changed the same day after a first look on a VM: [no restart on systemd 256+, a plainer list](followup-2026-12-23-clock.md#setup-from-the-first-look-on-a-real-vm).

## Why

Every piece of a new gateway existed, but the operator had to carry them: copy printed `sudo` commands, answer 14
questions, start over when a certificate was missing, then find `person add` and beat a 5-minute link
([slice 12's VM run](../../Orchestrator/reports/slice-12.md#vm-results-2026-12-05)).

## What changed

**`service/setup.sh`** is the one command. It fetches the newest release tag into `~/purser` and starts
`purser-admin setup`. It works from the first release that contains it.

**`purser-admin setup`** (`purser/setup.py`):

1. **System changes on one yes.** It looks at the machine as `init` does, lists each change with its exact commands,
   and asks once. Only `yes` or `y` runs them, and only listed commands can run. The list can hold: Ubuntu packages,
   Ubuntu's own AppArmor profile for bubblewrap (24.04), the `tss` group, Tailscale from its own package repository,
   `tailscale up`, the operator setting and certificate, and linger. The list says that the certificate puts the
   machine's name in public logs.
2. **It looks again** afterwards instead of trusting the commands, and asks for a restart when the TPM group needs one.
3. **Three questions:** name, whom agents may email, and the settings screen. Every setting is shown, and any can be
   changed by number.
4. **The service:** `init`'s own checks, validation and writing; the user unit; a wait until it answers and its
   Locker opens; the certificate's renewal timer.
5. **The first phone:** `person add`'s link, now good for 15 minutes, and a new one when it expires or the
   fingerprint doesn't match. The operator still compares the fingerprint (D20).
6. **Optional:** a folder and a mail account. The mail password passes to the service through a 0600 file in the 0700
   state directory, removed at once, and stays sealed until the person approves the account on the phone.
7. **`check`.** A failure there means setup isn't finished, and it exits 1.

It can stop anywhere and be run again. What's done is read from the machine; answers are kept in `STATE/setup.json`
(0600, no secret in it). It refuses root, other systems than Ubuntu 24.04 and 26.04, a machine without a TPM (before
changing anything), and a gateway it didn't start.

**Also:** `units.py` now writes `purser.service` and `purser-admin` for both `setup` and `install.sh`; the files were
compared byte for byte with the old `install.sh`'s. `install.sh` and `init` are otherwise as before, and `init` still
runs no system command. The helper's pairing code still lasts 5 minutes, because it enrolls at once.

## Vulnerable builds

| Switch | What it breaks | Caught by |
| --- | --- | --- |
| `setup_changes_without_yes` | the changes run whatever the answer | a "no", with the command log showing `usermod` |
| `setup_file_without_tpm` | without a TPM, the lab file backend is used | the running service reports `file` |
| `setup_adopts_existing` | a gateway it didn't start is taken over | the service is started on someone else's settings |
| `setup_keeps_mail_file` | the mail password's file stays | the password found in the state directory |

## Tests

`tests/test_setup.py` covers the plan, the questions, the refusals and the units. `tests/process/test_setup_service.py`
runs setup as its own process: a fresh machine, one yes, a restart, three answers, a real service, a software passkey
enrolling and approving the mail account, a mapped folder, a clean `check`, and a second run that asks and changes
nothing. `tests/process/test_setup_script.py` runs both shell scripts.

### Planted bugs

24 of 24 caught, steps 63 and 64 together. Three survived the first round (the helper's code lasting 15 minutes, no
second look after the changes, and the TPM checked only after them), and each got a test.

## Result

One checkpoint run (`tools/checkpoint.sh all`) in a cloud container, Ubuntu 24.04 with Python 3.12 and xdist: **1,757 gateway
tests pass**, and the four flake-prone files three times in a row. The Windows TPM round trip was skipped there.

Bosun: 419 pass, 3 fail. None points at this change, but it isn't a clean run:

- `test_forks_are_capped_and_host_remains_responsive` (both variants) fails the same way on `v0.62.0` in that
  container: the worker's killed children are still listed afterwards.
- `test_bosun_network_report_and_worker_boundary[True-all_features]` failed once in the full run ("assignment grant is not
  active") and passed alone, twice here and twice on `v0.62.0`. It looks like timing under load; the cause wasn't traced.

The WSL checkpoint on Matt's machine has not been run for these steps.

## VM trial (2026-12-23)

Written up from the report of the session that ran it. A clean Ubuntu 26.04.1 VM (QEMU in WSL, emulated TPM), on commit
`2c4a91d`. **It passed: `check` said 22 ok, 0 to look at, 0 failing.**

- **What it took:** three commands, one `yes`, the sudo password once, the Tailscale sign-in link, three questions, the
  passkey and its fingerprint, and a folder. No restart, no `tss` group, no hand edit.
- **The fingerprint check worked:** Matt mistyped its last group at first, and it was refused until it was right.
- **After a real restart** Purser and the portal came back by themselves. `purser-admin clock confirm` stayed paused on
  `no` and cleared on `yes`. Network time agreed between 7 and 14 seconds after boot, about 6 seconds after Purser
  started, so confirming by itself ([D7-C2](../../docs/decisions.md#d7-c2), built after `2c4a91d`) has to keep looking, as it does.
- **What it doesn't show:** how someone new would find it, since the session answering the prompts knew the code and Matt
  did the phone and Tailscale steps. MagicDNS and HTTPS Certificates were already on, no agent was connected, and no mail
  account was added.

Fixed from it: a finished setup no longer says to sign in a phone; it says that the certificate can take a minute (it was
silent for 38 seconds); a mail answer it doesn't know gets a reason. Left as it is: `apt`'s own output between setup's lines.

## Limits and choices to look at

- **Run for real only on Ubuntu 26.04,** once, with an emulated TPM.
- **The restart** is needed only before systemd 256 (Ubuntu 24.04), for the `tss` group.
- **24.04's AppArmor step is untested on a real 24.04 kernel** that has the limit. If the sandbox still doesn't start,
  setup says so and stops.
- **Gmail's servers are filled in but untried.** iCloud's are the ones used before.
- **git or Python missing:** `setup.sh` asks about installing them first, which is a second yes on such a machine.
- **WSL** still needs the Windows TPM helper built first.
- Declining the mail account on the phone isn't noticed until the 5-minute wait ends.
