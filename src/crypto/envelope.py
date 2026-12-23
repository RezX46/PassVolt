"""Envelope encryption format and AAD binding for PassVolt vault files.

Key hierarchy:
    Master Password + Salt
        --[Argon2id]--> Master Key (256-bit, zeroed immediately)
        --[HKDF-SHA256, info="PassVolt-v1-KEK"]--> KEK (256-bit, zeroed after wrap/unwrap)
        --[AES-256-GCM + AAD(kdf_header)]--> wraps random 256-bit DEK

    DEK (256-bit, held in memory only while unlocked)
        --[AES-256-GCM + fresh 96-bit nonce + AAD(full_header)]--> encrypts vault payload

Security properties:
- Every header field (version, KDF parameters, salt, revision, timestamps) is bound to AAD.
- Modifying Argon2id parameters in the header (parameter downgrade attack) causes GCM
  authentication failure during both DEK unwrapping and payload decryption.
- Changing the master password generates a new salt & KEK and re-wraps the existing DEK
  without regenerating the DEK, while re-authenticating the payload with the updated header.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .aead import AES_KEY_SIZE, GCM_NONCE_SIZE, GCM_TAG_SIZE, aes_gcm_decrypt, aes_gcm_encrypt, generate_key
from .exceptions import VaultAuthenticationError, VaultFormatError, VaultVersionError
from .kdf import DEFAULT_ARGON2_PARAMS, HKDF_INFO_KEK, Argon2Params, derive_kek, generate_salt

VAULT_FORMAT_ID = "PassVolt-v1"
VAULT_FORMAT_VERSION = 1
AAD_PREFIX_DEK = b"DEK-WRAP|"
AAD_PREFIX_PAYLOAD = b"VAULT-PAYLOAD|"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(encoded: str, field_name: str) -> bytes:
    if not isinstance(encoded, str):
        raise VaultFormatError(f"Field '{field_name}' must be a base64 string.")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise VaultFormatError(f"Field '{field_name}' contains invalid base64.") from exc


def canonical_aad(prefix: bytes, header_obj: dict[str, Any]) -> bytes:
    """Serialize header metadata deterministically as domain-separated AAD."""
    canonical_json = json.dumps(header_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return prefix + canonical_json


def _extract_kdf_header(header: dict[str, Any]) -> dict[str, Any]:
    """Return the immutable key-wrapping portion of the header bound to wrapped_dek."""
    return {
        "format": header["format"],
        "version": header["version"],
        "kdf": header["kdf"],
        "hkdf": header["hkdf"],
        "aead": header["aead"],
        "created_at": header["created_at"],
    }


def _zero_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


@dataclass
class VaultEnvelope:
    """Serializable representation of an encrypted PassVolt file."""

    header: dict[str, Any]
    wrapped_dek_nonce: bytes
    wrapped_dek_ciphertext: bytes
    payload_nonce: bytes
    payload_ciphertext: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": self.header,
            "wrapped_dek": {
                "nonce": _b64_encode(self.wrapped_dek_nonce),
                "ciphertext": _b64_encode(self.wrapped_dek_ciphertext),
            },
            "payload": {
                "nonce": _b64_encode(self.payload_nonce),
                "ciphertext": _b64_encode(self.payload_ciphertext),
            },
        }

    def to_json_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, raw_bytes: bytes) -> "VaultEnvelope":
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultFormatError("Vault file is not valid UTF-8 JSON.") from exc

        if not isinstance(data, dict):
            raise VaultFormatError("Vault root must be a JSON object.")

        try:
            header = data["header"]
            wrapped_dek = data["wrapped_dek"]
            payload = data["payload"]
        except KeyError as exc:
            raise VaultFormatError(f"Missing required vault section: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(wrapped_dek, dict) or not isinstance(payload, dict):
            raise VaultFormatError("Vault sections 'header', 'wrapped_dek', and 'payload' must be objects.")

        if header.get("format") != VAULT_FORMAT_ID:
            raise VaultFormatError(f"Unrecognized vault format: {header.get('format')!r}")
        if header.get("version") != VAULT_FORMAT_VERSION:
            raise VaultVersionError(f"Unsupported vault version: {header.get('version')!r}")

        revision = header.get("revision")
        if not isinstance(revision, int) or revision < 1:
            raise VaultVersionError(f"Invalid vault revision: {revision!r}")

        required_header_keys = {"format", "version", "revision", "kdf", "hkdf", "aead", "created_at", "updated_at"}
        missing = required_header_keys - set(header.keys())
        if missing:
            raise VaultFormatError(f"Missing header fields: {sorted(missing)}")

        kdf_block = header["kdf"]
        if not isinstance(kdf_block, dict) or kdf_block.get("algorithm") != "Argon2id":
            raise VaultFormatError("Unsupported or malformed KDF block in header.")
        Argon2Params.from_dict(kdf_block)  # validates safe ranges
        salt = _b64_decode(kdf_block.get("salt", ""), "header.kdf.salt")
        if len(salt) < 16:
            raise VaultFormatError("Header salt must be at least 16 bytes.")

        hkdf_block = header["hkdf"]
        if not isinstance(hkdf_block, dict) or hkdf_block.get("algorithm") != "HKDF-SHA256":
            raise VaultFormatError("Unsupported or malformed HKDF block in header.")

        aead_block = header["aead"]
        if not isinstance(aead_block, dict) or aead_block.get("algorithm") != "AES-256-GCM":
            raise VaultFormatError("Unsupported or malformed AEAD block in header.")

        wrapped_nonce = _b64_decode(wrapped_dek.get("nonce", ""), "wrapped_dek.nonce")
        wrapped_ct = _b64_decode(wrapped_dek.get("ciphertext", ""), "wrapped_dek.ciphertext")
        payload_nonce = _b64_decode(payload.get("nonce", ""), "payload.nonce")
        payload_ct = _b64_decode(payload.get("ciphertext", ""), "payload.ciphertext")

        if len(wrapped_nonce) != GCM_NONCE_SIZE or len(payload_nonce) != GCM_NONCE_SIZE:
            raise VaultFormatError("Invalid nonce length in vault envelope.")
        if len(wrapped_ct) != AES_KEY_SIZE + GCM_TAG_SIZE:
            raise VaultFormatError("Invalid wrapped DEK length in vault envelope.")
        if len(payload_ct) < GCM_TAG_SIZE:
            raise VaultFormatError("Vault payload ciphertext is truncated.")

        return cls(
            header=header,
            wrapped_dek_nonce=wrapped_nonce,
            wrapped_dek_ciphertext=wrapped_ct,
            payload_nonce=payload_nonce,
            payload_ciphertext=payload_ct,
        )


@dataclass
class EnvelopeBundle:
    """In-memory unlocked vault state holding decrypted payload bytes, DEK, and envelope."""

    plaintext: bytes
    dek: bytearray
    envelope: VaultEnvelope


def _build_header(
    salt: bytes,
    params: Argon2Params,
    revision: int = 1,
    created_at: str | None = None,
    updated_at: str | None = None,
) -> dict[str, Any]:
    now = _utc_now_iso()
    return {
        "format": VAULT_FORMAT_ID,
        "version": VAULT_FORMAT_VERSION,
        "revision": revision,
        "kdf": {
            "algorithm": "Argon2id",
            "memory_cost": params.memory_cost,
            "time_cost": params.time_cost,
            "parallelism": params.parallelism,
            "hash_len": params.hash_len,
            "salt": _b64_encode(salt),
        },
        "hkdf": {
            "algorithm": "HKDF-SHA256",
            "info": HKDF_INFO_KEK.decode("ascii"),
        },
        "aead": {
            "algorithm": "AES-256-GCM",
            "nonce_bytes": GCM_NONCE_SIZE,
            "tag_bytes": GCM_TAG_SIZE,
        },
        "created_at": created_at or now,
        "updated_at": updated_at or now,
    }


def create_envelope(
    master_password: str,
    plaintext: bytes,
    params: Argon2Params = DEFAULT_ARGON2_PARAMS,
) -> tuple[VaultEnvelope, bytearray]:
    """Create a new encrypted vault envelope and return (envelope, unlocked_dek)."""
    salt = generate_salt()
    dek = bytearray(generate_key())
    header = _build_header(salt=salt, params=params, revision=1)

    kek = bytearray(derive_kek(master_password, salt, params))
    try:
        dek_aad = canonical_aad(AAD_PREFIX_DEK, _extract_kdf_header(header))
        wrapped_nonce, wrapped_ct = aes_gcm_encrypt(bytes(kek), bytes(dek), dek_aad)
    finally:
        _zero_bytearray(kek)

    payload_aad = canonical_aad(AAD_PREFIX_PAYLOAD, header)
    payload_nonce, payload_ct = aes_gcm_encrypt(bytes(dek), plaintext, payload_aad)

    envelope = VaultEnvelope(
        header=header,
        wrapped_dek_nonce=wrapped_nonce,
        wrapped_dek_ciphertext=wrapped_ct,
        payload_nonce=payload_nonce,
        payload_ciphertext=payload_ct,
    )
    return envelope, dek


def decrypt_envelope(master_password: str, envelope: VaultEnvelope) -> EnvelopeBundle:
    """Authenticate header, unwrap DEK via KEK, and decrypt vault payload."""
    kdf_block = envelope.header["kdf"]
    params = Argon2Params.from_dict(kdf_block)
    salt = _b64_decode(kdf_block["salt"], "header.kdf.salt")
    hkdf_info = envelope.header["hkdf"]["info"].encode("ascii")

    kek = bytearray(derive_kek(master_password, salt, params, info=hkdf_info))
    try:
        dek_aad = canonical_aad(AAD_PREFIX_DEK, _extract_kdf_header(envelope.header))
        raw_dek = aes_gcm_decrypt(
            bytes(kek),
            envelope.wrapped_dek_nonce,
            envelope.wrapped_dek_ciphertext,
            dek_aad,
        )
    finally:
        _zero_bytearray(kek)

    if len(raw_dek) != AES_KEY_SIZE:
        raise VaultAuthenticationError("Unwrapped DEK has unexpected length.")

    dek = bytearray(raw_dek)
    try:
        payload_aad = canonical_aad(AAD_PREFIX_PAYLOAD, envelope.header)
        plaintext = aes_gcm_decrypt(
            bytes(dek),
            envelope.payload_nonce,
            envelope.payload_ciphertext,
            payload_aad,
        )
    except Exception:
        _zero_bytearray(dek)
        raise

    return EnvelopeBundle(plaintext=plaintext, dek=dek, envelope=envelope)


def encrypt_with_existing_dek(
    dek: bytearray | bytes,
    previous_envelope: VaultEnvelope,
    new_plaintext: bytes,
) -> VaultEnvelope:
    """Re-encrypt updated payload with a fresh 96-bit nonce and incremented revision."""
    new_header = json.loads(json.dumps(previous_envelope.header))
    new_header["revision"] = int(previous_envelope.header["revision"]) + 1
    new_header["updated_at"] = _utc_now_iso()

    payload_aad = canonical_aad(AAD_PREFIX_PAYLOAD, new_header)
    payload_nonce, payload_ct = aes_gcm_encrypt(bytes(dek), new_plaintext, payload_aad)

    return VaultEnvelope(
        header=new_header,
        wrapped_dek_nonce=previous_envelope.wrapped_dek_nonce,
        wrapped_dek_ciphertext=previous_envelope.wrapped_dek_ciphertext,
        payload_nonce=payload_nonce,
        payload_ciphertext=payload_ct,
    )


def rewrap_dek(
    dek: bytearray | bytes,
    previous_envelope: VaultEnvelope,
    new_master_password: str,
    current_plaintext: bytes,
    new_params: Argon2Params | None = None,
) -> VaultEnvelope:
    """Change master password by generating a new salt & KEK and re-wrapping the existing DEK.

    Because header.kdf (salt and KDF params) is bound into payload AAD as well, the payload
    is also re-authenticated under the same DEK with a fresh 96-bit nonce.
    """
    params = new_params or Argon2Params.from_dict(previous_envelope.header["kdf"])
    new_salt = generate_salt()
    new_header = _build_header(
        salt=new_salt,
        params=params,
        revision=int(previous_envelope.header["revision"]) + 1,
        created_at=previous_envelope.header["created_at"],
        updated_at=_utc_now_iso(),
    )

    new_kek = bytearray(derive_kek(new_master_password, new_salt, params))
    try:
        dek_aad = canonical_aad(AAD_PREFIX_DEK, _extract_kdf_header(new_header))
        wrapped_nonce, wrapped_ct = aes_gcm_encrypt(bytes(new_kek), bytes(dek), dek_aad)
    finally:
        _zero_bytearray(new_kek)

    payload_aad = canonical_aad(AAD_PREFIX_PAYLOAD, new_header)
    payload_nonce, payload_ct = aes_gcm_encrypt(bytes(dek), current_plaintext, payload_aad)

    return VaultEnvelope(
        header=new_header,
        wrapped_dek_nonce=wrapped_nonce,
        wrapped_dek_ciphertext=wrapped_ct,
        payload_nonce=payload_nonce,
        payload_ciphertext=payload_ct,
    )
