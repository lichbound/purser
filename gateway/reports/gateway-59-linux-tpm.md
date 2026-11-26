# Gateway step 59: the Linux TPM Locker, through systemd-creds

2026-11-26. The last gateway step of [D35](../../docs/decisions.md#d35) (W11), building
[D35-C1](../../docs/decisions.md#d35-c1): a plain Linux machine, including a Hyper-V VM with a virtual
TPM, seals the Locker's data key with its own TPM. Matt chose `systemd-creds` and then option A, TPM
only, recorded as [D35-C5](../../docs/decisions.md#d35-c5). No schema or wire change. The live
service, its state and Matt's private files were not touched.

## What it does

**`"locker": "linux-tpm"`** (C2) selects `LinuxTpmBackend` in `purser/locker.py`. It wraps only the
32-byte data key (credentials never leave the Locker), and keeps the sealed result in `locker_key`
as the Windows backend does:

    systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs= --name=purser-locker-data-key - -
    systemd-creds decrypt --name=purser-locker-data-key - -

The key goes through stdin and stdout, never an argument.

- **TPM only** (C1). Never `auto` or `host`: on systemd 255 (Ubuntu 24.04) the host key is root-only
  (checked in WSL: "Permission denied"), the service is a user unit (D28(1)), and a host key on the
  same disk would protect less. Without a TPM, `init` offers only the lab `file` Locker, as before.
- **No PCR binding** (C3), so a firmware or Secure Boot change can't lock the Locker. The key is
  still this TPM's.
- **Named**: decrypting checks the credential's name, so another credential sealed by the same TPM
  can't stand in for the data key.
- **Any failure is a locked Locker** (`locker_locked`): no TPM, another machine's TPM, another name, a
  missing or failing tool, or a Locker made by another backend (C4: the backend is chosen once). The
  tool's own messages are never passed on; they may echo what they were given.

**`init`** reports `/dev/tpmrm0` as `ok` and offers `linux-tpm` by default when this user can open it;
if it's there but not openable, it prints `sudo usermod -aG tss USER (then log in again)`. Answers
naming `linux-tpm` are refused without an openable TPM. **`check`** counts `linux-tpm` as a real
backend. **Snapshots** (C5) of a `linux-tpm` service hold no key file and may be restored at another
path on the same machine; the TPM, not the path, binds them.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `linux_tpm_any_key` | the TPM is required | without a TPM, the key is quietly sealed with the host key |
| `linux_tpm_unnamed` | the credential's name is checked | a credential sealed for something else opens as the data key |

## Result

- **15 model tests** in `tests/test_linux_tpm.py`, with `harness/fake_systemd_creds.py` simulating a
  TPM per machine: sealing and reopening with a credential kept; the exact arguments; no TPM; another
  name; another machine; another backend's Locker; a failing or missing tool and its messages;
  settings; `check`; a snapshot without a key file, restorable at another path, and one with a key
  file refused; each switch.
- **2 process tests** in `tests/process/test_linux_tpm_service.py`: a real service on `linux-tpm`
  seals its key, keeps a credential across a restart (never in the database in the clear, no key
  file beside it) and reports the backend; without a TPM it reports the Locker locked.
- `tests/test_init.py` updated: `linux-tpm` accepted only with an openable TPM, offered by default
  there, and the prerequisite's new wording.
- Two process tests in `tests/process/test_init_service.py` still expected step 54's "step 59" wording;
  the first checkpoint caught them, and they now expect the new messages.
- Full gateway suite: **1593 passed** in 140.76 s, plus the TPM round trip (1 passed): **1,594**
  (1,576 before, plus 18).
- Flake-prone process files, **three consecutive times**: **28 passed** each (15.24 s, 14.13 s, 20.25 s).
- **13 of 13 planted bugs caught** after a clean baseline, each restored byte for byte. The first run
  caught 9; tests were added for a tool that fails after printing, a missing tool called directly,
  `check`'s wording, and a key file in a TPM snapshot. Aimed at: the key kind, PCRs, name, exit
  status, messages and missing tool; the service's backend choice and settings; `init`'s refusal and
  default; `check`; the snapshot's path and key-file rules.

## Limits

- **Not yet run against a real TPM.** WSL has none, so every test uses the stand-in. The evidence that
  closes this is a fresh install on Matt's Hyper-V Gen 2 VM with its virtual TPM, which the golden
  path (slice 12) does.
- **The service's user needs `/dev/tpmrm0`** (`tss` group), a system setting the operator makes.
- **A virtual TPM protects against a copied disk, not against the host's administrator.** Moving the
  VM needs Hyper-V's key protector too (D35-C1).
- **No host-key fallback** until systemd 256's per-user credentials (Ubuntu 26.04), and no move
  between backends (W04).
