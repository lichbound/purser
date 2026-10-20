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
