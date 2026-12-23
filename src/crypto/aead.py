"""Authenticated encryption using AES-256-GCM (NIST SP 800-38D)."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .exceptions import VaultAuthenticationError

AES_KEY_SIZE = 32    # 256-bit AES key
GCM_NONCE_SIZE = 12  # 96-bit nonce (NIST SP 800-38D recommended)
GCM_TAG_SIZE = 16    # 128-bit GMAC authentication tag


def generate_key() -> bytes:
    """Generate a 256-bit random AES key using OS CSPRNG."""
    return os.urandom(AES_KEY_SIZE)


def generate_nonce() -> bytes:
    """Generate a fresh 96-bit random nonce using OS CSPRNG."""
    return os.urandom(GCM_NONCE_SIZE)


def aes_gcm_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and authenticate AAD.

    Returns (nonce, ciphertext_with_16byte_tag).
    """
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"AES-256-GCM key must be {AES_KEY_SIZE} bytes.")
    active_nonce = generate_nonce() if nonce is None else nonce
    if len(active_nonce) != GCM_NONCE_SIZE:
        raise ValueError(f"GCM nonce must be {GCM_NONCE_SIZE} bytes.")
    cipher = AESGCM(key)
    ciphertext_with_tag = cipher.encrypt(active_nonce, plaintext, aad)
    return active_nonce, ciphertext_with_tag


def aes_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext_with_tag: bytes,
    aad: bytes,
) -> bytes:
    """Verify AAD + authentication tag and decrypt AES-256-GCM ciphertext."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"AES-256-GCM key must be {AES_KEY_SIZE} bytes.")
    if len(nonce) != GCM_NONCE_SIZE:
        raise VaultAuthenticationError("Invalid GCM nonce length.")
    if len(ciphertext_with_tag) < GCM_TAG_SIZE:
        raise VaultAuthenticationError("Ciphertext is truncated (shorter than 16-byte GCM tag).")
    cipher = AESGCM(key)
    try:
        return cipher.decrypt(nonce, ciphertext_with_tag, aad)
    except InvalidTag as exc:
        raise VaultAuthenticationError(
            "Authentication failed: wrong master password or vault data/header was tampered."
        ) from exc
