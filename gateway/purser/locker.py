"""Envelope-encrypted credential versions. Backends wrap only the data key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VULNERABILITIES = frozenset({"locker_plaintext", "locker_open_key", "locker_ignore_revoked",
                             "locker_skip_recheck", "locker_log_credential",
                             "linux_tpm_any_key",  # systemd-creds may pick its key: the host key, or none
                             "linux_tpm_unnamed"})  # the sealed key isn't bound to its credential name


class Locked(RuntimeError):
    def __init__(self, reason="locker_locked"):
        self.reason = reason
        super().__init__(reason)  # Never include backend errors or credential bytes.


class FileBackend:
    kind = "file"

    def __init__(self, directory, vulns=()):
        self.directory, self.vulns = Path(directory), set(vulns)

    def _key(self, create=False):
        path = self.directory / "locker.kek"
        if create:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o644 if "locker_open_key" in self.vulns else 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(secrets.token_bytes(32))
                    stream.flush()
                    os.fsync(stream.fileno())
                parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise Locked()
            if info.st_mode & 0o077 and "locker_open_key" not in self.vulns:
                raise Locked()
            key = stream.read(33)
        if len(key) != 32:
            raise Locked()
        return key

    def wrap(self, data):
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._key(create=True)).encrypt(nonce, data, b"purser-data-key-v1")

    def unwrap(self, data):
        return AESGCM(self._key()).decrypt(data[:12], data[12:], b"purser-data-key-v1")


class TpmBackend:
    kind = "tpm"

    def __init__(self, directory, helper=None):
        self.name = "Purser.Locker.State." + hashlib.sha256(str(Path(directory).resolve()).encode()).hexdigest()
        self.helper = Path(helper) if helper else Path(__file__).resolve().parents[1] / "locker/purser-tpm.exe"

    def _call(self, op, data=None):
        request = {"op": op, "key": self.name}
        if data is not None:
            request["data"] = base64.b64encode(data).decode("ascii")
        try:
            windows = subprocess.check_output(["wslpath", "-w", str(self.helper)], text=True).strip()
            result = subprocess.run(["/mnt/c/Windows/System32/cmd.exe", "/d", "/c", windows], input=json.dumps(request), capture_output=True,
                                    text=True, timeout=30)
            answer = json.loads(result.stdout.lstrip("\ufeff"))
            if result.returncode or not answer.get("ok"):
                raise Locked()
            if (answer["provider"] != "Microsoft Platform Crypto Provider" or answer["machine"]
                    or answer["export_policy"] != "None" or answer["bits"] != 2048):
                raise Locked()
            return base64.b64decode(answer["data"], validate=True) if "data" in answer else None
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            raise Locked() from None

    def wrap(self, data):
        # Explicit create reopens an existing key; never replace or silently fall back.
        self._call("create")
        return self._call("wrap", data)

    def unwrap(self, data):
        return self._call("unwrap", data)


class LinuxTpmBackend:
    """The data key sealed by this machine's TPM 2.0 through `systemd-creds` (D35-C1, D35-C5, step 59).

    Always `--with-key=tpm2`: never the host key (root-only on systemd 255, and on the same disk as
    the data) and never a silent fallback. No PCR binding, so a firmware or Secure Boot change can't
    lock the Locker; the key is still this TPM's. The credential is named, and decrypting checks the
    name. The service's user needs access to /dev/tpmrm0 (the `tss` group), a system setting.
    """

    kind = "linux-tpm"
    NAME = "purser-locker-data-key"

    def __init__(self, tool="systemd-creds", vulns=()):
        self.tool, self.vulns = tool, set(vulns)

    def _run(self, args, data):
        try:
            result = subprocess.run([self.tool, *args], input=data, capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            raise Locked() from None
        if result.returncode or not result.stdout:
            raise Locked()  # never the tool's message: it may echo what it was given
        return result.stdout

    def _name(self):
        return "--name=" if "linux_tpm_unnamed" in self.vulns else f"--name={self.NAME}"

    def wrap(self, data):
        key = "--with-key=auto" if "linux_tpm_any_key" in self.vulns else "--with-key=tpm2"
        return self._run(["encrypt", key, "--tpm2-pcrs=", self._name(), "-", "-"], data)

    def unwrap(self, data):
        return self._run(["decrypt", self._name(), "-", "-"], data)


BACKENDS = ("tpm", "linux-tpm", "file")


def lab_backend(path, vulns=()):
    if path in (None, ":memory:"):
        temporary = tempfile.TemporaryDirectory(prefix="purser-locker-lab-")
        backend = FileBackend(temporary.name, vulns)
        backend.temporary = temporary
        return backend
    return FileBackend(Path(path).parent, vulns)


class Locker:
    def __init__(self, db, backend, vulns=()):
        self.db, self.backend, self.vulns = db, backend, set(vulns)
        self.key = None
        self.reason = None
        row = db.execute("SELECT backend, wrapped FROM locker_key WHERE id=1").fetchone()
        try:
            if row:
                if row[0] != backend.kind:
                    raise Locked()
                self.key = backend.unwrap(row[1])
            else:
                key = secrets.token_bytes(32)
                wrapped = backend.wrap(key)
                db.execute("INSERT INTO locker_key VALUES(1,?,?)", (backend.kind, wrapped))
                self.key = key
            if len(self.key) != 32:
                raise Locked()
        except Exception:
            self.key, self.reason = None, "locker_locked"

    def status(self):
        return {"backend": self.backend.kind, "available": self.key is not None, "reason": self.reason}

    def metadata(self, ref):
        row = self.db.execute("SELECT version, revoked FROM locker_credentials WHERE ref=?", (ref,)).fetchone()
        return None if row is None else {"version": row[0], "revoked": bool(row[1])}

    def check(self, ref, version=None):
        row = self.metadata(ref)
        if row is None:
            raise Locked("credential_missing")
        if row["revoked"] and "locker_ignore_revoked" not in self.vulns:
            raise Locked("credential_revoked")
        if self.key is None:
            raise Locked()
        if version is not None and version != row["version"]:
            raise Locked("credential_changed")
        return row["version"]

    def rotate(self, ref, value):
        if self.key is None:
            raise Locked()
        old = self.metadata(ref)
        version = (old["version"] if old else 0) + 1
        cipher = self.seal(ref, version, value)
        self.install(ref, old, cipher)
        return version

    def seal(self, ref, version, value):
        """Encrypt staged material without publishing a usable credential version."""
        if self.key is None:
            raise Locked()
        raw = json.dumps(value, sort_keys=True).encode()
        nonce = secrets.token_bytes(12)
        return (raw if "locker_plaintext" in self.vulns else
                nonce + AESGCM(self.key).encrypt(nonce, raw, f"{ref}:{version}".encode()))

    def input_commitment(self, value):
        """Keyed retry comparison; no public password/API-key guessing oracle."""
        if self.key is None:
            raise Locked()
        key = hmac.digest(self.key, b"purser-account-input-key-v1", "sha256")
        return hmac.new(key, json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()

    def install(self, ref, expected, cipher):
        """Publish presealed bytes atomically with the owner's account decision."""
        if self.key is None:
            raise Locked()
        if self.metadata(ref) != expected:
            raise Locked("credential_changed")
        version = (expected["version"] if expected else 0) + 1
        self.db.execute("INSERT INTO credential_versions VALUES(?,?,?)", (ref, version, cipher))
        self.db.execute("INSERT OR REPLACE INTO locker_credentials VALUES(?,?,0)", (ref, version))
        return version

    def read(self, ref, version=None, *, redaction=False):
        if not redaction:
            current = self.check(ref)
            if version is not None and version != current:
                raise Locked("credential_changed")  # Retired versions never authenticate.
            version = current
        elif self.key is None:
            raise Locked()
        row = self.db.execute("SELECT cipher FROM credential_versions WHERE ref=? AND version=?", (ref, version)).fetchone()
        if row is None:
            raise Locked("credential_missing")
        cipher = row[0]
        try:
            raw = (cipher if "locker_plaintext" in self.vulns else
                   AESGCM(self.key).decrypt(cipher[:12], cipher[12:], f"{ref}:{version}".encode()))
            return json.loads(raw)
        except Exception:
            raise Locked() from None

    def revoke(self, ref):
        if self.metadata(ref) is None:
            raise Locked("credential_missing")
        self.db.execute("UPDATE locker_credentials SET revoked=1 WHERE ref=?", (ref,))
