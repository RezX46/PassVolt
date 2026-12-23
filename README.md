# PassVolt — Local Encrypted Password Manager

**Individual Final Project — Cryptography and Information Security (`MKL1304132`)**  
Informatics Engineering, Faculty of Engineering, University of Mataram

- **Student Name:** Reza Muthahhari Purnomo
- **Student ID (NIM):** F1D02410088
- **Version / Tag:** `v1.0.0`

---

## 1. Objectives

PassVolt is a local, offline desktop password manager designed to protect user credentials at rest without relying on external cloud servers or network services. The project demonstrates how modern cryptographic primitives—**Argon2id**, **HKDF-SHA256**, and **AES-256-GCM**—combine into a two-level envelope encryption scheme with authenticated metadata binding, accompanied by automated security tests and empirical performance benchmarks.

## 2. Core Features

- **Vault Lifecycle:** Create a new encrypted vault (`.vlt`), open and unlock an existing vault, and lock the vault (zeroing the in-memory encryption key buffer and clearing plaintext entries).
- **Credential Management:** Add, view (masked password with show/hide toggle), edit, delete, and search/filter credentials (`title`, `username`, `password`, `url`, `notes`).
- **CSPRNG Password Generator:** Generates cryptographically random passwords (8–128 characters) using Python's `secrets` module with configurable character sets and ambiguous-character exclusion.
- **Master Password Rotation:** Changes the master password via **DEK re-wrapping** (generates a fresh salt and KEK without regenerating the Data Encryption Key, while re-authenticating the vault header).
- **Atomic File Persistence:** Writes updated vaults to a temporary file followed by `fsync()` and atomic `os.replace()` to prevent vault corruption on crash.

## 3. Cryptographic Design and Architecture

![PassVolt Architecture](docs/architecture.png)

### Primitives and Parameters

| Layer | Mechanism | Standard / Library | Parameters |
| :--- | :--- | :--- | :--- |
| Password KDF | **Argon2id** | RFC 9106 (`argon2-cffi`) | `memory_cost=65536` KiB (64 MiB), `time_cost=3`, `parallelism=4`, 128-bit random salt, 256-bit Master Key |
| Key Separation | **HKDF-SHA256** | RFC 5869 (`cryptography`) | `salt = kdf_salt`, `info = "PassVolt-v1-KEK"`, 256-bit KEK |
| Key Wrapping & Vault AEAD | **AES-256-GCM** | NIST SP 800-38D (`cryptography`) | 256-bit key, fresh 96-bit CSPRNG nonce (`os.urandom(12)`) per encryption, 128-bit authentication tag |
| Password Generation | **OS CSPRNG** | Python `secrets` | Guaranteed character-class inclusion + `SystemRandom` Fisher-Yates shuffle |

### Key Hierarchy and AAD Binding

1. **Derivation:** `Master Password + 128-bit Salt -> Argon2id -> 256-bit Master Key (MK)` (immediately zeroed in a `bytearray` after derivation).
2. **Subkey Separation:** `MK -> HKDF-SHA256(info="PassVolt-v1-KEK") -> 256-bit KEK` (immediately zeroed after wrapping/unwrapping).
3. **Key Wrapping:** `KEK` encrypts a randomly generated 256-bit **Data Encryption Key (DEK)** using `AES-256-GCM` with `DEK-WRAP|<canonical_kdf_header>` as Associated Authenticated Data (AAD).
4. **Payload Encryption:** `DEK` encrypts the UTF-8 JSON credential list using `AES-256-GCM` with a fresh 96-bit nonce on every save and `VAULT-PAYLOAD|<canonical_full_header>` as AAD.
5. **Header Integrity:** Because the canonical JSON header (format ID, version, revision counter, Argon2id parameters, salt, HKDF info, timestamps) is bound as AAD, any modification—such as an **Argon2id parameter downgrade attack**—causes GCM authentication to fail.

### Threat Model

- **In-Scope Threats:** Offline vault theft (device loss or file exfiltration), offline brute-force/dictionary attacks (mitigated by memory-hard Argon2id), ciphertext/tag/header/wrapped-DEK tampering (detected by AES-256-GCM + canonical AAD), KDF parameter downgrade attacks, nonce reuse across saves, and crash-induced file corruption.
- **Out-of-Scope Threats (Known Limitations):** Active endpoint compromise (malware, keyloggers, screen capture), physical memory forensics while unlocked (Python `str` objects are immutable and garbage-collected, so only the `bytearray` DEK/MK/KEK buffers can be explicitly overwritten), OS clipboard snooping after copying a password, and offline file-rollback attacks where an adversary replaces an entire `.vlt` file with an older authentic copy without external/TPM-backed monotonic storage.

## 4. Repository Structure

```text
PassVolt/
├── src/
│   ├── crypto/              # Argon2id, HKDF-SHA256, AES-256-GCM, envelope & AAD
│   ├── vault/               # Models, CSPRNG password generator, VaultManager (atomic I/O)
│   ├── gui/                 # Plain native Tkinter/ttk desktop application & dialogs
│   └── main.py              # Application entry point
├── tests/
│   ├── test_crypto.py       # Unit tests for cryptographic primitives & envelope
│   ├── test_vault.py        # Functional tests (CRUD, search, generator, password change)
│   ├── test_security.py     # Negative & threat-model tests (tampering, downgrade, nonces)
│   └── benchmark.py         # Controlled KDF, AES-256-GCM scaling, and DEK re-wrap benchmarks
├── results/                 # Test logs, benchmark CSVs, JSON summary, and PNG charts
├── docs/                    # Architecture diagram and generator script
├── examples/                # Non-sensitive sample vault (sample_vault.vlt) & demo notes
├── FinalProject_F1D02410088.pdf # Four-page IEEE conference paper
├── requirements.txt         # Python dependency manifest
├── pytest.ini               # Pytest configuration
├── .env.example             # Sample non-secret environment configuration
└── .gitignore               # Prevents committing secrets, vaults, and virtual environments
```

## 5. Prerequisites and Installation

- **Python:** 3.10 or newer (tested on Python 3.14.7 on Windows 11 with built-in `tkinter`).
- **Setup:**

```bash
# 1. Clone and enter the repository directory
git clone https://github.com/RezX46/PassVolt.git
cd PassVolt

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
```

> **Windows PowerShell Note:** If `Activate.ps1` is blocked by the system execution policy, you can either run `.\.venv\Scripts\activate.bat` in Command Prompt or invoke the virtual environment's interpreter directly without activating it (e.g., `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`).

### Configuration (Optional)

Copy `.env.example` to `.env` if you wish to document local runtime defaults. **Never place real master passwords or private keys in `.env` or commit `.vlt` files containing real credentials.**

## 6. User Manual

### Launching the Application

Make sure the virtual environment (`.venv`) is active in your current terminal session before launching (running with the global Python interpreter will raise `ModuleNotFoundError: No module named 'argon2'`):

```bash
# Option 1: Activate .venv first (required in each new terminal session)
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

python -m src.main
```

Or run directly using the virtual environment's Python executable without activating it:

```bash
# Windows PowerShell / CMD:
.\.venv\Scripts\python.exe -m src.main

# Linux / macOS:
./.venv/bin/python -m src.main
```

### Basic Operations

1. **Create a Vault:** Click **Create New Vault...**, choose a destination `.vlt` path, and enter a strong master password (minimum 8 characters).
2. **Open an Existing Vault:** Click **Browse...** to select a `.vlt` file (for evaluation, you may open `examples/sample_vault.vlt` with demo master password `DemoMaster#2026!`), enter the master password, and click **Unlock**.
3. **Manage Credentials:** Use **Add**, **Edit**, **Delete**, and the **Search** bar. Double-clicking a row opens the editor. Select any row to inspect details or toggle **Show** on the password field, and use **Copy Password** / **Copy Username** to copy to the clipboard.
4. **Generate Passwords:** Open **Generator** (or click **Generate** inside the Add/Edit dialog) to create CSPRNG passwords.
5. **Change Master Password:** Select **File -> Change Master Password...**, enter the current master password, and confirm the new password.
6. **Lock Vault:** Click **Lock** (or **File -> Lock Vault**) to clear the decrypted entries and zeroize the in-memory DEK.

## 7. Testing and Benchmark Reproduction

Ensure the `.venv` virtual environment is active before running tests or benchmarks (or replace `pytest` / `python` with `.\.venv\Scripts\python.exe -m pytest` / `.\.venv\Scripts\python.exe` on Windows).

### Run Functional and Security Tests

```bash
pytest
```

All **24 automated tests** verify positive functionality, wrong-password rejection, single-bit ciphertext/tag/wrapped-DEK tampering, Argon2id parameter downgrade detection, cross-section swap rejection, nonce uniqueness across 25 consecutive saves, malformed/DoS header rejection, plaintext non-leakage on disk, and DEK zeroization on lock. Recorded output is stored in `results/test_results.txt`.

### Run Performance Benchmarks

```bash
python tests/benchmark.py
```

This script measures:
1. **KDF Latency:** Argon2id (19 MiB / 64 MiB / 128 MiB profiles) vs. PBKDF2-HMAC-SHA256 (600,000 iterations), 10 repetitions each.
2. **AES-256-GCM Scaling:** Vault encryption/decryption for 10, 100, 500, 1,000, and 5,000 entries (30 repetitions each).
3. **Master Password Change (DEK Re-wrap):** Overhead across 10, 1,000, and 5,000 entries (5 repetitions each).

Results are written to `results/kdf_benchmark.csv`, `results/aead_benchmark.csv`, `results/rewrap_benchmark.csv`, `results/benchmark_summary.json`, `results/fig_kdf_comparison.png`, and `results/fig_aead_scaling.png`.

### Summary of Measured Results (Windows 11, Intel x64 8 Logical Cores, Python 3.14.7)

- **Argon2id (Default: 64 MiB, t=3, p=4):** `67.03 ms` mean (`~14.92 guesses/s` single-host) vs. **PBKDF2-HMAC-SHA256 (600k iter):** `244.90 ms` mean (3.65× slower on CPU while offering no memory-hardness against GPU/ASIC attacks).
- **AES-256-GCM Vault Operations:** `0.0085 ms` (10 entries, 3.38 KB) up to `0.9169 ms` (5,000 entries, 1.68 MB), reaching `1,794–3,053 MB/s` throughput via hardware-accelerated AES-NI.
- **DEK Re-wrap:** `64.32–67.98 ms` across 10–5,000 entries, confirming that key derivation dominates latency regardless of vault size.

## 8. Academic Integrity and AI Assistance Disclosure

In accordance with the assignment guidelines, an AI coding assistant (Google Antigravity) was used as a development and drafting aid during architecture design, boilerplate implementation, test scaffolding, diagram generation, and paper drafting/formatting. All cryptographic design choices, test executions, empirical benchmark measurements on the local machine, and references were reviewed and verified by the student. No test results or references were fabricated.
