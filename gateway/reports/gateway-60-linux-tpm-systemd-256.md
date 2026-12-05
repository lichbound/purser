# Gateway step 60: the Linux TPM Locker on systemd 256 and later

2026-12-05. Amends [step 59](gateway-59-linux-tpm.md) under
[D35-C6](../../docs/decisions.md#d35-c6). Slice 12's VM run, on Matt's Hyper-V VM with Ubuntu
26.04.1 (systemd 259) and a virtual TPM, stopped at the mail stage with `locker_locked`: step 59's
Locker can't seal its key there. Matt chose to target 26.04 and fix the Locker. No schema or wire
change. The live service, its state and Matt's private files were not touched.

## What the VM showed

- **systemd 256+ moved unprivileged `systemd-creds` behind a service.** As the `claude` user,
  `systemd-creds encrypt --with-key=tpm2` fails with `io.systemd.InteractiveAuthenticationRequired`:
  systemd's credential service asks polkit for a system credential. A user credential (`--user`)
  needs no authentication, but `--user --with-key=tpm2` is refused ("Selected key not available in
  --uid= scoped mode").
- **In user mode systemd picks the key, not the caller.** `--with-key=host`, `host+tpm2` and `auto`
  all gave the same credential: `HOST_AND_TPM2_HMAC_SCOPED` (`ef4ac136…`, 361 bytes) with a working
  TPM, and `HOST_SCOPED` (`55b9ed1d…`, 102 bytes, **no TPM**) without one. That quiet fallback is
  exactly what D35-C5 forbids, so the key type has to be checked.
- **Ubuntu 26.04 leaves out a TPM library.** `/dev/tpmrm0` opened, but `systemd-analyze has-tpm2`
  said `partial` (`-libtss2-rc.so.0`), and systemd reported the TPM unusable ("AES-128-CFB
  missing?"). Installing `libtss2-rc0t64` made it `yes`.

## What changed

**`LinuxTpmBackend`** (`purser/locker.py`) asks `systemd-creds --version` once:

- **systemd 255:** as step 59: `encrypt --with-key=tpm2 --tpm2-pcrs= --name=purser-locker-data-key - -`.
- **systemd 256+:** `encrypt --user --with-key=host+tpm2 --tpm2-pcrs= --name=… - -` and
  `decrypt --user --name=… - -`. The credential is scoped to the service's user and this machine, and
  sealed with the host key and the TPM together. No PCRs, as before.
- **Every credential's key type is checked**, on both paths, after sealing and before opening: its
  first 16 bytes, systemd's key-type ID from `src/shared/creds-util.h`, must be a type that includes
  the TPM (the four `TPM2_HMAC` types on 255; the four scoped `HOST_AND_TPM2_HMAC` types on 256+).
  A host-key-only credential, whether systemd fell back to it or someone put one in the database
  under Purser's name, leaves the Locker locked.
- An unreadable version is a locked Locker; Purser doesn't guess which way to call the tool.

**`init`** runs `systemd-analyze has-tpm2` (read-only) on plain Linux with a TPM device. When it isn't
`yes`, the `locker` prerequisite warns with `sudo apt-get install -y libtss2-rc0t64` (`libtss2-rc0`
on 24.04), and answers naming `linux-tpm` are refused.

**The stand-in** (`harness/fake_systemd_creds.py`) now writes systemd's key-type ID at the head of
each credential and simulates systemd 259 as found on the VM (`FAKE_SYSTEMD=259`): a system
credential needs authentication, `--user` ignores `--with-key`, and the host key alone is used
without a TPM.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `linux_tpm_any_key` | the TPM is required (now: the key-type check, and `auto` on 255) | without a TPM, on 255 and on 259, the key is quietly sealed with the host key; a host-key credential put in the Locker's place opens |
| `linux_tpm_unnamed` | the credential's name is checked | unchanged, now on 255 and 259 |

## Result

- **Real tool, real TPM:** on the VM (Ubuntu 26.04.1, systemd 259, Hyper-V virtual TPM, after
  `libtss2-rc0t64`), `LinuxTpmBackend()` chose user mode, sealed a 32-byte key (a 564-byte
  `HOST_AND_TPM2_HMAC_SCOPED` credential) and opened it again. Before the library, the same call was
  refused: systemd had sealed with `HOST_SCOPED`.
- `tests/test_linux_tpm.py`: **30 tests**, most now run on simulated systemd 255 and 259; new ones for
  the arguments on 256+, a host-key credential put in the Locker's place (with its switch), the version
  boundary (255, 256, 259), and an unreadable version.
- `tests/process/test_linux_tpm_service.py`: both service tests on 255 and 259 (4); on 259 every call
  carries `--user`.
- `tests/test_init.py`: the `has-tpm2` warning and refusal.
- **Planted bugs: 12 of 12 caught** (8 in the backend: the version boundary, the key-type check
  skipped, the two allow-lists swapped, a host-only type allowed, unwrap unchecked, decrypt without
  `--user`, a guessed version, `tpm2` asked in user mode; 2 in `init`; 2 in the Bosun fix). One
  survived the first pass (a guessed version, because the test's tool couldn't seal); the test now
  uses a tool that would seal.
- Checkpoint on the VM (`tools/checkpoint.sh all`, Python 3.14.4, cryptography 46): gateway **1,600
  passed**, 8 skipped, 2 failed; the four flake-prone process files three times, **28 passed** each;
  Bosun **405 passed**, 1 failed. All three failures fail the same way on the unchanged `v0.59.0` /
  `v0.59.1` checkouts on this VM: the two in `test_init_service.py` assume no usable TPM, and
  `test_newer_cryptography_uses_the_utc_fields` trips cryptography 46's deprecation warning.

## Limits

- **A distribution upgrade from 24.04 to 26.04 locks an existing `linux-tpm` Locker:** its system
  credential can't be opened unprivileged on 256+. Rewrapping is W04.
- **The host key is root's** (`/var/lib/systemd/credential.secret`) and systemd's credential service
  reads it; the user scope binds the credential to this user's UID and name and the machine ID. Root
  on the machine can open it, as before: a virtual TPM protects against a copied disk, not the host's
  administrator (D35-C1).
- `tests/process/test_init_service.py` has two tests that assume a machine without a usable TPM
  (WSL); on the VM, where `init` offers `linux-tpm` by default, they fail before and after this step.
