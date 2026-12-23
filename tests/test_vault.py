"""Functional tests for VaultManager CRUD, search, lock/unlock, and password generator."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.crypto import Argon2Params, VaultAuthenticationError
from src.vault import PasswordOptions, VaultLockedError, VaultManager, generate_password

TEST_PARAMS = Argon2Params(memory_cost=8192, time_cost=1, parallelism=1)


def test_vault_full_crud_and_persistence(tmp_path: Path) -> None:
    vault_file = tmp_path / "personal.vlt"
    mgr = VaultManager()

    mgr.create(vault_file, "MasterPass#2026", params=TEST_PARAMS)
    assert mgr.is_unlocked
    assert mgr.revision == 1
    assert mgr.list_entries() == []

    e1 = mgr.add_entry("GitHub", "alice", "ghp_secret123", "https://github.com", "Work account")
    e2 = mgr.add_entry("University Portal", "F1D024001", "CampusPass!9", "https://spada.unram.ac.id")
    assert mgr.revision == 3
    assert len(mgr.list_entries()) == 2

    # Search
    assert len(mgr.search_entries("github")) == 1
    assert len(mgr.search_entries("spada")) == 1
    assert len(mgr.search_entries("nonexistent")) == 0

    # Update
    mgr.update_entry(e1.entry_id, "GitHub Work", "alice-dev", "new_secret_456", "https://github.com", "Updated")
    assert mgr.get_entry(e1.entry_id).username == "alice-dev"
    assert mgr.get_entry(e1.entry_id).password == "new_secret_456"

    # Lock and verify locked guard
    mgr.lock()
    assert not mgr.is_unlocked
    with pytest.raises(VaultLockedError):
        mgr.list_entries()

    # Re-open from disk
    mgr2 = VaultManager()
    mgr2.unlock(vault_file, "MasterPass#2026")
    entries = mgr2.list_entries()
    assert len(entries) == 2
    assert any(e.title == "GitHub Work" and e.password == "new_secret_456" for e in entries)

    # Delete and verify persistence
    mgr2.delete_entry(e2.entry_id)
    mgr2.lock()

    mgr3 = VaultManager()
    mgr3.unlock(vault_file, "MasterPass#2026")
    assert len(mgr3.list_entries()) == 1
    assert mgr3.list_entries()[0].title == "GitHub Work"


def test_change_master_password_workflow(tmp_path: Path) -> None:
    vault_file = tmp_path / "rotate.vlt"
    mgr = VaultManager()
    mgr.create(vault_file, "InitialMaster!1", params=TEST_PARAMS)
    mgr.add_entry("Email", "user@example.com", "EmailSecret!2")

    # Wrong current password must be rejected
    with pytest.raises(VaultAuthenticationError):
        mgr.change_master_password("WrongCurrent!1", "NewMaster!2", new_params=TEST_PARAMS)

    # Correct current password succeeds
    mgr.change_master_password("InitialMaster!1", "NewMaster!2", new_params=TEST_PARAMS)
    mgr.lock()

    with pytest.raises(VaultAuthenticationError):
        mgr.unlock(vault_file, "InitialMaster!1")

    mgr.unlock(vault_file, "NewMaster!2")
    assert len(mgr.list_entries()) == 1
    assert mgr.list_entries()[0].password == "EmailSecret!2"


def test_password_generator_constraints() -> None:
    opts = PasswordOptions(
        length=24,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=True,
    )
    generated = {generate_password(opts) for _ in range(50)}
    assert len(generated) == 50  # No collisions in 50 samples

    for pw in generated:
        assert len(pw) == 24
        assert any(c.isupper() for c in pw)
        assert any(c.islower() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert not any(c in "Il1O0|`'\"" for c in pw)


def test_password_generator_rejects_invalid_options() -> None:
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=4))
    with pytest.raises(ValueError):
        generate_password(
            PasswordOptions(length=16, use_upper=False, use_lower=False, use_digits=False, use_symbols=False)
        )
