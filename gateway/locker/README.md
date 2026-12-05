# Locker key wrapper

From WSL, build the Windows helper with `python3 locker/build.py`. It uses the
installed Windows .NET Framework compiler; no PowerShell execution policy changes
are needed. `python3 locker/spike.py` creates a separate synthetic test key and
proves wrap/unwrap without opening any Purser state. The executable is a local
build artifact, not committed. Build it before selecting the TPM service profile.

The helper accepts one JSON object on stdin: `op` (`create`, `wrap`, `unwrap`),
`key`, and base64 `data` for wrap/unwrap. Only a 32-byte data key is wrapped;
credentials never enter the helper. Stdout carries the result and metadata. No
payload appears in arguments. WSL invokes the console executable through Windows
`cmd.exe /d /c` (direct executable interop failed on this machine).

The provider is Microsoft Platform Crypto Provider, RSA-2048, OAEP-SHA256,
non-exportable, current Windows user. Creation reopens a matching existing key;
it never overwrites one. The name is `Purser.Locker.State.<SHA256>` of the absolute
resolved WSL state directory; the spike uses `Purser.Locker.Test.<random hex>`.
Restore state at its original path under the original Windows user and TPM.
Moving the directory, changing the Windows identity, or losing the TPM locks it.
No fallback or automatic key replacement occurs.

**On plain Linux** (step 59, D35-C5), `"locker": "linux-tpm"` seals the data key with the machine's
TPM 2.0 through `systemd-creds` (systemd 255 on Ubuntu 24.04): `--with-key=tpm2` always, no PCR
binding (`--tpm2-pcrs=`), named `purser-locker-data-key`. The service's user needs `/dev/tpmrm0`:
`sudo usermod -aG tss USER`, then log in again (a system setting, made by the operator). There is no
host-key fallback: on systemd 255 the host key is root-only, and it would sit on the same disk. A
`linux-tpm` state opens only on the same machine's TPM, at any path. A virtual TPM (Hyper-V Gen 2)
protects against a copied disk, not against the host's administrator, and moving the VM needs
Hyper-V's key protector as well (D35-C1).

**On systemd 256 and later** (Ubuntu 26.04; step 60, D35-C6) an unprivileged system credential needs
polkit, so the key is sealed as a **user credential**: `systemd-creds encrypt --user
--with-key=host+tpm2`, scoped to the service's user and the machine, with the host key and the TPM
together. systemd picks the key type in user mode and quietly drops the TPM when it can't use it, so
Purser checks every credential's key type and opens only one that includes the TPM. systemd must be
able to use the TPM (`systemd-analyze has-tpm2` says `yes`; on 26.04 install `libtss2-rc0t64`). A
Locker sealed on 255 and carried to 256+ by a distribution upgrade stays locked until rewrapped (W04).

Services default to `"locker": "tpm"` in `service.json`. Disposable lab services
must explicitly use `"locker": "file"`; their `locker.kek` is mode 0600 and must
be backed up securely with their database. Broker/harness lab APIs select this
backend themselves. File wrapping protects database copies, not an attacker who
can also read the key file. Neither backend protects a running compromised Purser.

Migration 3 saves the normal owner-only pre-migration backup, encrypts legacy
HTTP credentials, overwrites their old value column with equal-length zero
bytes under `secure_delete`, checkpoints WAL and vacuums the active database.
That cannot erase old backups, filesystem snapshots, SSD history or source mail
configuration files. After checking the migrated service, the operator must
securely retain or retire plaintext backups according to their backup policy and
delete imported source credentials themselves. Purser never deletes those copies.

Windows references: [CNG providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers),
[key storage](https://learn.microsoft.com/en-us/windows/desktop/SecCNG/key-storage-and-retrieval).
