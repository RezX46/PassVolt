"""Key derivation primitives: Argon2id, HKDF-SHA256, and PBKDF2-HMAC-SHA256 (benchmark baseline)."""

from __future__ import annotations

import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .exceptions import VaultFormatError

SALT_SIZE = 16  # 128-bit salt per RFC 9106 recommendation
KEY_SIZE = 32   # 256-bit symmetric key
HKDF_INFO_KEK = b"PassVolt-v1-KEK"

# Safe parameter bounds to reject malformed or DoS-inducing vault headers
MIN_MEMORY_KIB = 8 * 1024        # 8 MiB floor (allow fast test profiles while rejecting trivial values)
MAX_MEMORY_KIB = 1024 * 1024     # 1 GiB ceiling
MIN_TIME_COST = 1
MAX_TIME_COST = 20
MIN_PARALLELISM = 1
MAX_PARALLELISM = 16


@dataclass(frozen=True)
class Argon2Params:
    """Configuration for Argon2id password-based key derivation."""

    memory_cost: int = 65536  # 64 MiB (OWASP recommended baseline)
    time_cost: int = 3        # 3 iterations
    parallelism: int = 4      # 4 threads/lanes
    hash_len: int = KEY_SIZE

    def validate(self) -> None:
        """Validate parameter ranges to prevent malformed or DoS configurations."""
        if not (MIN_MEMORY_KIB <= self.memory_cost <= MAX_MEMORY_KIB):
            raise VaultFormatError(
                f"Argon2id memory_cost out of safe range [{MIN_MEMORY_KIB}, {MAX_MEMORY_KIB}]: {self.memory_cost}"
            )
        if not (MIN_TIME_COST <= self.time_cost <= MAX_TIME_COST):
            raise VaultFormatError(
                f"Argon2id time_cost out of safe range [{MIN_TIME_COST}, {MAX_TIME_COST}]: {self.time_cost}"
            )
        if not (MIN_PARALLELISM <= self.parallelism <= MAX_PARALLELISM):
            raise VaultFormatError(
                f"Argon2id parallelism out of safe range [{MIN_PARALLELISM}, {MAX_PARALLELISM}]: {self.parallelism}"
            )
        if self.hash_len != KEY_SIZE:
            raise VaultFormatError(f"Argon2id hash_len must be {KEY_SIZE}, got {self.hash_len}")

    def to_dict(self) -> dict[str, int]:
        return {
            "memory_cost": self.memory_cost,
            "time_cost": self.time_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Argon2Params":
        try:
            params = cls(
                memory_cost=int(data["memory_cost"]),
                time_cost=int(data["time_cost"]),
                parallelism=int(data["parallelism"]),
                hash_len=int(data.get("hash_len", KEY_SIZE)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultFormatError("Invalid Argon2id parameter block in vault header.") from exc
        params.validate()
        return params


DEFAULT_ARGON2_PARAMS = Argon2Params()


def generate_salt(length: int = SALT_SIZE) -> bytes:
    """Generate a cryptographically secure random salt."""
    if length < 16:
        raise ValueError("Salt length must be at least 16 bytes.")
    return os.urandom(length)


def derive_master_key_argon2id(
    password: str,
    salt: bytes,
    params: Argon2Params = DEFAULT_ARGON2_PARAMS,
) -> bytes:
    """Derive a 256-bit Master Key from a master password using Argon2id (RFC 9106)."""
    if not password:
        raise ValueError("Master password must not be empty.")
    if len(salt) < SALT_SIZE:
        raise VaultFormatError(f"Salt must be at least {SALT_SIZE} bytes.")
    params.validate()
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=params.hash_len,
        type=Type.ID,
    )


def derive_subkey_hkdf(
    master_key: bytes,
    salt: bytes,
    info: bytes,
    length: int = KEY_SIZE,
) -> bytes:
    """Derive a domain-separated subkey using HKDF-SHA256 (RFC 5869)."""
    if len(master_key) != KEY_SIZE:
        raise ValueError(f"Master key must be {KEY_SIZE} bytes.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    )
    return hkdf.derive(master_key)


def derive_kek(
    password: str,
    salt: bytes,
    params: Argon2Params = DEFAULT_ARGON2_PARAMS,
    info: bytes = HKDF_INFO_KEK,
) -> bytes:
    """Derive the 256-bit Key-Encryption Key (KEK): Argon2id -> HKDF-SHA256."""
    master_key = bytearray(derive_master_key_argon2id(password, salt, params))
    try:
        return derive_subkey_hkdf(bytes(master_key), salt=salt, info=info, length=KEY_SIZE)
    finally:
        # Best-effort erasure of intermediate Master Key buffer
        for i in range(len(master_key)):
            master_key[i] = 0


def derive_key_pbkdf2_sha256(
    password: str,
    salt: bytes,
    iterations: int = 600_000,
    length: int = KEY_SIZE,
) -> bytes:
    """Derive a key with PBKDF2-HMAC-SHA256 (used strictly as a comparative benchmark baseline)."""
    if not password:
        raise ValueError("Password must not be empty.")
    if len(salt) < SALT_SIZE:
        raise ValueError(f"Salt must be at least {SALT_SIZE} bytes.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))
