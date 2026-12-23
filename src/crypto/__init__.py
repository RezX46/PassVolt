"""Cryptographic primitives and envelope encryption for PassVolt."""

from .aead import AES_KEY_SIZE, GCM_NONCE_SIZE, GCM_TAG_SIZE, aes_gcm_decrypt, aes_gcm_encrypt, generate_key, generate_nonce
from .envelope import (
    VAULT_FORMAT_ID,
    VAULT_FORMAT_VERSION,
    EnvelopeBundle,
    VaultEnvelope,
    canonical_aad,
    create_envelope,
    decrypt_envelope,
    encrypt_with_existing_dek,
    rewrap_dek,
)
from .exceptions import CryptoError, VaultAuthenticationError, VaultFormatError, VaultVersionError
from .kdf import (
    DEFAULT_ARGON2_PARAMS,
    HKDF_INFO_KEK,
    Argon2Params,
    derive_kek,
    derive_key_pbkdf2_sha256,
    derive_master_key_argon2id,
    derive_subkey_hkdf,
    generate_salt,
)

__all__ = [
    "AES_KEY_SIZE",
    "GCM_NONCE_SIZE",
    "GCM_TAG_SIZE",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt",
    "generate_key",
    "generate_nonce",
    "VAULT_FORMAT_ID",
    "VAULT_FORMAT_VERSION",
    "EnvelopeBundle",
    "VaultEnvelope",
    "canonical_aad",
    "create_envelope",
    "decrypt_envelope",
    "encrypt_with_existing_dek",
    "rewrap_dek",
    "CryptoError",
    "VaultAuthenticationError",
    "VaultFormatError",
    "VaultVersionError",
    "DEFAULT_ARGON2_PARAMS",
    "HKDF_INFO_KEK",
    "Argon2Params",
    "derive_kek",
    "derive_key_pbkdf2_sha256",
    "derive_master_key_argon2id",
    "derive_subkey_hkdf",
    "generate_salt",
]
