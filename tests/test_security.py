"""Negative and threat-model security tests for PassVolt.

Covers RTM Section 8 scenarios:
- Wrong credentials / master password rejection
- Ciphertext tampering (single-bit flip)
- GCM authentication tag tampering (single-bit flip)
- Wrapped DEK tampering
- Header / AAD tampering (Argon2id parameter downgrade, salt, revision, timestamp)
- Cross-section ciphertext swap (domain separation check)
- Nonce uniqueness across repeated vault saves
- Corrupted / truncated / DoS-parameter vault files
- Plaintext non-leakage on disk
- In-memory DEK zeroization on lock
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from src.crypto import (
    Argon2Params,
    VaultAuthenticationError,
    VaultFormatError,
    VaultVersionError,
)
from src.vault import VaultManager

TEST_PARAMS = Argon2Params(memory_cost=8192, time_cost=1, parallelism=1)


def _create_sample_vault(tmp_path: Path) -> Path:
    vault_file = tmp_path / "sec_test.vlt"
    mgr = VaultManager()
    mgr.create(vault_file, "CorrectMaster#99", params=TEST_PARAMS)
    mgr.add_entry(
        title="Production Database",
        username="db_admin",
        password="UltraSecretDBPassword!42",
        url="https://db.internal.local",
        notes="Confidential credential",
    )
    mgr.lock()
    return vault_file


def _flip_bit_in_b64(encoded: str, byte_index: int) -> str:
    raw = bytearray(base64.b64decode(encoded))
    raw[byte_index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_wrong_master_password_rejected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "WrongMaster#99")
    assert not mgr.is_unlocked


def test_empty_master_password_rejected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "")


def test_payload_ciphertext_single_bit_tampering_detected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["payload"]["ciphertext"] = _flip_bit_in_b64(data["payload"]["ciphertext"], byte_index=0)
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_payload_gcm_tag_single_bit_tampering_detected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    # Last 16 bytes of AESGCM output are the authentication tag
    data["payload"]["ciphertext"] = _flip_bit_in_b64(data["payload"]["ciphertext"], byte_index=-1)
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_wrapped_dek_tampering_detected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["wrapped_dek"]["ciphertext"] = _flip_bit_in_b64(data["wrapped_dek"]["ciphertext"], byte_index=4)
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_header_aad_kdf_parameter_downgrade_detected(tmp_path: Path) -> None:
    """Modifying Argon2id memory_cost or time_cost in header must fail AAD authentication."""
    vault_file = tmp_path / "downgrade.vlt"
    mgr = VaultManager()
    mgr.create(vault_file, "CorrectMaster#99", params=Argon2Params(memory_cost=16384, time_cost=2, parallelism=1))
    mgr.add_entry("Service", "user", "pass123")
    mgr.lock()

    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["header"]["kdf"]["memory_cost"] = 8192  # attacker downgrades KDF cost
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_header_aad_revision_tampering_detected(tmp_path: Path) -> None:
    """Modifying header revision number must fail payload AAD authentication."""
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["header"]["revision"] = 999
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_header_unsupported_version_rejected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["header"]["version"] = 99
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultVersionError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_cross_section_swap_attack_rejected(tmp_path: Path) -> None:
    """Swapping wrapped_dek and payload fails due to key and AAD domain separation."""
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["payload"] = dict(data["wrapped_dek"])
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_nonce_uniqueness_across_repeated_saves(tmp_path: Path) -> None:
    """Every save must generate a distinct 96-bit payload nonce."""
    vault_file = tmp_path / "nonces.vlt"
    mgr = VaultManager()
    mgr.create(vault_file, "NonceTest#1", params=TEST_PARAMS)

    seen_nonces: set[str] = set()
    for i in range(25):
        mgr.add_entry(f"Entry-{i}", f"user{i}", f"pass{i}")
        disk = json.loads(vault_file.read_text(encoding="utf-8"))
        seen_nonces.add(disk["payload"]["nonce"])

    assert len(seen_nonces) == 25


def test_dos_kdf_parameters_rejected_before_derivation(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    data = json.loads(vault_file.read_text(encoding="utf-8"))
    data["header"]["kdf"]["memory_cost"] = 10_000_000  # 10 GiB DoS attempt
    vault_file.write_text(json.dumps(data), encoding="utf-8")

    mgr = VaultManager()
    with pytest.raises(VaultFormatError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_truncated_and_corrupted_vault_rejected(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    raw = vault_file.read_bytes()
    vault_file.write_bytes(raw[: len(raw) // 2])

    mgr = VaultManager()
    with pytest.raises(VaultFormatError):
        mgr.unlock(vault_file, "CorrectMaster#99")


def test_no_plaintext_leakage_on_disk(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    on_disk = vault_file.read_text(encoding="utf-8")

    for secret in [
        "Production Database",
        "db_admin",
        "UltraSecretDBPassword!42",
        "db.internal.local",
        "Confidential credential",
        "CorrectMaster#99",
    ]:
        assert secret not in on_disk


def test_dek_zeroized_on_lock(tmp_path: Path) -> None:
    vault_file = _create_sample_vault(tmp_path)
    mgr = VaultManager()
    mgr.unlock(vault_file, "CorrectMaster#99")

    dek_ref = mgr._dek  # reference to internal bytearray for zeroization test
    assert dek_ref is not None
    assert any(b != 0 for b in dek_ref)

    mgr.lock()
    assert mgr._dek is None
    assert all(b == 0 for b in dek_ref)
