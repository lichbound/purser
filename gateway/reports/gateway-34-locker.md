# Gateway step 34: the Locker (D30)

2026-10-20. Credentials now use envelope encryption. The service defaults to a
Windows TPM wrapper; disposable services select the file wrapper explicitly.
Matt's live service, state, identities and credentials were never opened.

## What changed

`purser/locker.py` wraps one random AES-256-GCM data key and authenticates each
credential version with its reference and version as associated data. The database
contains only the wrapped data key and ciphertext. The unwrapped key lives in
process memory. Rotation appends a version; retired versions can only redact.
Revocation and locked keys refuse credential effects. Credential version checks
run at admission, commit and after connection setup; HTTP decrypts at transmission.
SMTP decrypts for provider login and checks the version again before sending DATA.
Exception reports retain class names rather than possibly secret-bearing messages.

Migration 3 appends to the released migrations. It encrypts existing HTTP values,
overwrites their old column with equal-length zeros under `secure_delete`, and
checkpoints/vacuums the active database. The normal backup remains untouched and
contains plaintext. **The operator must securely retain or retire those backups**
after validating the upgrade; snapshots and device history are outside SQLite's
control. Mail configuration passwords enter the Locker at startup and are removed
from the receiver's persistent configuration in memory. Source files are not deleted.

Status and the pane expose backend availability and `locker_locked`, never a key.
On an existing encrypted state, a missing/wrong wrapper leaves the service running
without reissuing grants or replacing a missing key. HTTP and mail reconciliation
leave held effects unresolved when credentials are unavailable.

## TPM proof first

The WSL spike succeeded on this machine before implementing storage: Microsoft
Platform Crypto Provider, current-user RSA-2048, export policy `None`, OAEP-SHA256,
32 bytes wrapped to 256 and unwrapped identically. PowerShell script execution was
disabled; no policy was changed. The permitted compiled C# helper works through
Windows `cmd.exe` interop. Payloads use stdin/stdout, never command-line arguments.
The helper sees only data keys. Its source, builder and repeatable synthetic spike
are in `locker/`; the executable is ignored. Tests skip this hardware case with a
reason when the helper/interop are unavailable. Test keys are separate from service
keys and are not deleted by a general key-deletion interface.

## Result

- **774 tests passed** in the final full run (382.89 s).
- **274 process tests passed three consecutive times** (269.82, 276.96, 290.01 s).
- **Bosun: 339 passed** against this gateway (601.87 s), with no Bosun source edits.
- **Nine planted bugs caught**, after a clean 25-test baseline: plaintext ciphertext,
  secret journal entry, open key mode, ignored revocation, missing final version
  check, wrong cached-response redaction, retained legacy plaintext, missing SMTP
  version check and secret-bearing SMTP receipt. Every original file was restored.

The additional SMTP receipt control uses the existing `leak_credentials` switch.
Both the SMTP password sent and HTTP credential sent are used for reply redaction.
Bosun's unchanged service fixture gets an explicit file profile through the test-only
`testsupport/bosun_file_profile.py` pytest plugin, restricted to the given disposable
`--basetemp`. Production has no environment-variable backend bypass. Command:
`PYTHONPATH=../gateway/testsupport python3 -m pytest -q -rf -p no:cacheprovider -p bosun_file_profile --basetemp=/tmp/bosun-locker34`.

Tests independently inspect database bytes, key modes, HTTP service logs, and an
SDK agent's denial after deleting the disposable service's wrapper key. Saved
databases from steps 24, 27, 32 and 33 migrate without losing grants, journal,
clock, spent budget or replay identity. Step 33's fixture is generated with
`git archive 699510a58a4930e59404583da303625ef69a93ab` and that code's own broker.
An uncertain HTTP request replayed after rotation redacts the old provider-cached
answer with the version originally sent as well as the current credential.

Named controls: `locker_plaintext`, `locker_log_credential`, `locker_open_key`,
`locker_ignore_revoked`, `locker_skip_recheck`. The last demonstrates rotation
during setup; a second check inside Locker also defends against revocation.

## Limits

Python cannot promise zeroization of immutable secret values. Credentials exist
briefly in process memory and SMTP/provider libraries. The file backend's key and
database together reveal its contents. TPM protection is against exported state,
not malicious code already executing as the Windows user or inside Purser.
Unwrapping failures are generic; recovering lost TPM material is not implemented.
An upgrade needing to encrypt plaintext refuses if its backend cannot wrap it;
already encrypted state can start locked. Account health and account-scoped
credentials follow in step 35.

## Open choices for Matt

TPM names use the SHA-256 of the resolved absolute WSL state path, under the current
Windows user, with `Purser.Locker.State.` prefix. Moving state therefore requires
restoring its path or a future explicit rewrap procedure. The helper is a locally
compiled console program to work with the existing Windows execution policy.

## Requests

An explicit backup/rewrap and TPM recovery procedure; a future person-present
backend; person-signed account actions in D28 phase 4. No OAuth/provider expansion.
