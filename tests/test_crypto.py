"""Unit tests for cryptographic primitives (Argon2id, HKDF-SHA256, AES-256-GCM, Envelope)."""

from __future__ import annotations

import pytest

from src.crypto import (
    AES_KEY_SIZE,
    GCM_NONCE_SIZE,
    Argon2Params,
    VaultAuthenticationError,
    VaultEnvelope,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    create_envelope,
    decrypt_envelope,
    derive_kek,
    derive_master_key_argon2id,
    derive_subkey_hkdf,
    encrypt_with_existing_dek,
    generate_key,
    generate_salt,
    rewrap_dek,
)

# Fast but valid Argon2id profile for unit tests (keeps CI fast while exercising real Argon2id)
TEST_PARAMS = Argon2Params(memory_cost=8192, time_cost=1, parallelism=1)


def test_argon2id_deterministic_and_salt_sensitive() -> None:
    salt1 = generate_salt()
    salt2 = generate_salt()
    mk1 = derive_master_key_argon2id("CorrectHorseBatteryStaple!", salt1, TEST_PARAMS)
    mk1_again = derive_master_key_argon2id("CorrectHorseBatteryStaple!", salt1, TEST_PARAMS)
    mk2 = derive_master_key_argon2id("CorrectHorseBatteryStaple!", salt2, TEST_PARAMS)

    assert len(mk1) == AES_KEY_SIZE
    assert mk1 == mk1_again
    assert mk1 != mk2


def test_hkdf_domain_separation() -> None:
    mk = generate_key()
    salt = generate_salt()
    k1 = derive_subkey_hkdf(mk, salt=salt, info=b"PassVolt-v1-KEK")
    k2 = derive_subkey_hkdf(mk, salt=salt, info=b"PassVolt-v1-Audit")

    assert len(k1) == AES_KEY_SIZE
    assert len(k2) == AES_KEY_SIZE
    assert k1 != k2


def test_derive_kek_differs_from_raw_master_key() -> None:
    salt = generate_salt()
    mk = derive_master_key_argon2id("MasterPass123!", salt, TEST_PARAMS)
    kek = derive_kek("MasterPass123!", salt, TEST_PARAMS)
    assert len(kek) == AES_KEY_SIZE
    assert kek != mk


def test_aes_gcm_roundtrip_and_aad_binding() -> None:
    key = generate_key()
    plaintext = b'{"entries":[{"title":"Email"}]}'
    aad = b"header-metadata-v1"

    nonce, ct = aes_gcm_encrypt(key, plaintext, aad)
    assert len(nonce) == GCM_NONCE_SIZE
    assert aes_gcm_decrypt(key, nonce, ct, aad) == plaintext

    with pytest.raises(VaultAuthenticationError):
        aes_gcm_decrypt(key, nonce, ct, b"tampered-aad")


def test_envelope_create_serialize_and_decrypt() -> None:
    plaintext = b'{"entries":[{"title":"Bank","password":"secret"}]}'
    envelope, dek = create_envelope("StrongMaster!99", plaintext, params=TEST_PARAMS)
    raw = envelope.to_json_bytes()

    parsed = VaultEnvelope.from_json_bytes(raw)
    bundle = decrypt_envelope("StrongMaster!99", parsed)

    assert bundle.plaintext == plaintext
    assert bytes(bundle.dek) == bytes(dek)
    assert parsed.header["revision"] == 1


def test_envelope_rewrap_preserves_dek_and_invalidates_old_password() -> None:
    plaintext = b'{"entries":[{"title":"GitHub"}]}'
    envelope, dek = create_envelope("OldMasterPass1!", plaintext, params=TEST_PARAMS)
    updated_env = encrypt_with_existing_dek(dek, envelope, b'{"entries":[{"title":"GitHub"},{"title":"Mail"}]}')
    assert updated_env.header["revision"] == 2

    rewrapped = rewrap_dek(
        dek=dek,
        previous_envelope=updated_env,
        new_master_password="NewMasterPass2@",
        current_plaintext=b'{"entries":[{"title":"GitHub"},{"title":"Mail"}]}',
        new_params=TEST_PARAMS,
    )
    assert rewrapped.header["revision"] == 3
    assert rewrapped.header["kdf"]["salt"] != updated_env.header["kdf"]["salt"]

    with pytest.raises(VaultAuthenticationError):
        decrypt_envelope("OldMasterPass1!", rewrapped)

    bundle = decrypt_envelope("NewMasterPass2@", rewrapped)
    assert bytes(bundle.dek) == bytes(dek)
    assert b"Mail" in bundle.plaintext
