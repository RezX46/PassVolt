"""Encrypted local vault lifecycle, CRUD operations, and atomic persistence."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from src.crypto import (
    DEFAULT_ARGON2_PARAMS,
    Argon2Params,
    VaultAuthenticationError,
    VaultEnvelope,
    VaultFormatError,
    create_envelope,
    decrypt_envelope,
    encrypt_with_existing_dek,
    rewrap_dek,
)

from .models import CredentialEntry, utc_now_iso


class VaultLockedError(RuntimeError):
    """Raised when an operation requiring an unlocked vault is called while locked."""


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Atomically write bytes to disk via temp file + fsync + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vault_tmp_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _zero_bytearray(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


class VaultManager:
    """Manages an encrypted local credential vault using envelope encryption."""

    def __init__(self) -> None:
        self._path: Path | None = None
        self._dek: bytearray | None = None
        self._envelope: VaultEnvelope | None = None
        self._entries: list[CredentialEntry] = []

    @property
    def is_unlocked(self) -> bool:
        return self._dek is not None and self._envelope is not None

    @property
    def vault_path(self) -> Path | None:
        return self._path

    @property
    def revision(self) -> int:
        if self._envelope is None:
            return 0
        return int(self._envelope.header["revision"])

    @property
    def header(self) -> dict | None:
        if self._envelope is None:
            return None
        return json.loads(json.dumps(self._envelope.header))

    def _require_unlocked(self) -> None:
        if not self.is_unlocked:
            raise VaultLockedError("Vault is locked. Unlock or create a vault first.")

    def _serialize_entries(self) -> bytes:
        payload = {"entries": [entry.to_dict() for entry in self._entries]}
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _deserialize_entries(raw: bytes) -> list[CredentialEntry]:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultFormatError("Decrypted vault payload is not valid JSON.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise VaultFormatError("Decrypted vault payload is missing 'entries' list.")
        return [CredentialEntry.from_dict(item) for item in data["entries"]]

    def create(
        self,
        path: str | Path,
        master_password: str,
        params: Argon2Params = DEFAULT_ARGON2_PARAMS,
        overwrite: bool = False,
    ) -> Path:
        """Create and save a new empty encrypted vault, leaving it unlocked."""
        target = Path(path)
        if target.exists() and not overwrite:
            raise FileExistsError(f"Vault file already exists: {target}")
        if not master_password:
            raise ValueError("Master password must not be empty.")

        self.lock()
        empty_payload = json.dumps({"entries": []}, separators=(",", ":")).encode("utf-8")
        envelope, dek = create_envelope(master_password, empty_payload, params=params)
        _atomic_write_bytes(target, envelope.to_json_bytes())

        self._path = target
        self._dek = dek
        self._envelope = envelope
        self._entries = []
        return target

    def unlock(self, path: str | Path, master_password: str) -> None:
        """Load, authenticate, and decrypt an existing vault file."""
        target = Path(path)
        if not target.is_file():
            raise FileNotFoundError(f"Vault file not found: {target}")
        if not master_password:
            raise VaultAuthenticationError("Master password must not be empty.")

        raw_bytes = target.read_bytes()
        envelope = VaultEnvelope.from_json_bytes(raw_bytes)
        bundle = decrypt_envelope(master_password, envelope)
        entries = self._deserialize_entries(bundle.plaintext)

        self.lock()
        self._path = target
        self._dek = bundle.dek
        self._envelope = bundle.envelope
        self._entries = entries

    def lock(self) -> None:
        """Zeroize in-memory DEK and clear plaintext entries."""
        _zero_bytearray(self._dek)
        self._dek = None
        self._envelope = None
        self._entries = []
        self._path = None

    def _save(self) -> None:
        self._require_unlocked()
        assert self._dek is not None
        assert self._envelope is not None
        assert self._path is not None

        plaintext = self._serialize_entries()
        new_envelope = encrypt_with_existing_dek(self._dek, self._envelope, plaintext)
        _atomic_write_bytes(self._path, new_envelope.to_json_bytes())
        self._envelope = new_envelope

    def list_entries(self) -> list[CredentialEntry]:
        self._require_unlocked()
        return list(self._entries)

    def search_entries(self, query: str) -> list[CredentialEntry]:
        self._require_unlocked()
        return [entry for entry in self._entries if entry.matches(query)]

    def get_entry(self, entry_id: str) -> CredentialEntry:
        self._require_unlocked()
        for entry in self._entries:
            if entry.entry_id == entry_id:
                return entry
        raise KeyError(f"Credential entry not found: {entry_id}")

    def add_entry(
        self,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
    ) -> CredentialEntry:
        self._require_unlocked()
        if not title.strip():
            raise ValueError("Title is required.")
        entry = CredentialEntry(
            title=title.strip(),
            username=username.strip(),
            password=password,
            url=url.strip(),
            notes=notes.strip(),
        )
        self._entries.append(entry)
        self._save()
        return entry

    def update_entry(
        self,
        entry_id: str,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
    ) -> CredentialEntry:
        self._require_unlocked()
        if not title.strip():
            raise ValueError("Title is required.")
        entry = self.get_entry(entry_id)
        entry.title = title.strip()
        entry.username = username.strip()
        entry.password = password
        entry.url = url.strip()
        entry.notes = notes.strip()
        entry.updated_at = utc_now_iso()
        self._save()
        return entry

    def delete_entry(self, entry_id: str) -> None:
        self._require_unlocked()
        before = len(self._entries)
        self._entries = [e for e in self._entries if e.entry_id != entry_id]
        if len(self._entries) == before:
            raise KeyError(f"Credential entry not found: {entry_id}")
        self._save()

    def change_master_password(
        self,
        current_password: str,
        new_password: str,
        new_params: Argon2Params | None = None,
    ) -> None:
        """Verify current master password and re-wrap DEK under a newly derived KEK."""
        self._require_unlocked()
        assert self._dek is not None
        assert self._envelope is not None
        assert self._path is not None

        if not new_password:
            raise ValueError("New master password must not be empty.")

        # Re-verify current master password against the active envelope
        verify_bundle = decrypt_envelope(current_password, self._envelope)
        _zero_bytearray(verify_bundle.dek)

        plaintext = self._serialize_entries()
        updated_envelope = rewrap_dek(
            dek=self._dek,
            previous_envelope=self._envelope,
            new_master_password=new_password,
            current_plaintext=plaintext,
            new_params=new_params,
        )
        _atomic_write_bytes(self._path, updated_envelope.to_json_bytes())
        self._envelope = updated_envelope
