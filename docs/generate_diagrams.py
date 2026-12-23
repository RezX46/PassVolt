"""Generate publication-quality architecture diagram and example sanitized vault."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.crypto import DEFAULT_ARGON2_PARAMS
from src.vault import VaultManager


def draw_architecture_diagram(out_path: Path) -> None:
    """Draw the PassVolt two-level envelope encryption architecture diagram (zero crossing lines)."""
    fig, ax = plt.subplots(figsize=(9.0, 4.7), dpi=300)
    ax.set_xlim(0, 102)
    ax.set_ylim(0, 58)
    ax.axis("off")

    def box(
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        subtitle: str = "",
        fill: str = "#F5F7FA",
        edge: str = "#2B4C7E",
    ) -> None:
        rect = patches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.35,rounding_size=1.0",
            facecolor=fill,
            edgecolor=edge,
            linewidth=1.1,
        )
        ax.add_patch(rect)
        if subtitle:
            ax.text(x + w / 2, y + h * 0.67, title, ha="center", va="center", fontsize=8.2, fontweight="bold", color="#111111")
            ax.text(x + w / 2, y + h * 0.28, subtitle, ha="center", va="center", fontsize=6.7, color="#333333")
        else:
            ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=8.2, fontweight="bold", color="#111111")

    def arrow(
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        label: str = "",
        lx: float = 0,
        ly: float = 0,
        color: str = "#222222",
        style: str = "-",
    ) -> None:
        ax.annotate(
            "",
            xy=(x2, y2),
            xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", color=color, lw=1.05, linestyle=style),
        )
        if label:
            ax.text(lx, ly, label, ha="center", va="center", fontsize=6.5, color=color)

    # Diagram title
    ax.text(
        50,
        55.2,
        "PassVolt Envelope Encryption & Key Hierarchy Architecture",
        ha="center",
        va="center",
        fontsize=10.5,
        fontweight="bold",
        color="#111111",
    )

    # Row 1: Key derivation & DEK wrapping
    box(2, 41, 16, 9.5, "Master Password", "+ 128-bit CSPRNG Salt", fill="#EEF3FA")
    box(22, 41, 17, 9.5, "Argon2id (RFC 9106)", "64 MiB, t=3, p=4", fill="#DCE8F8")
    box(43, 41, 17, 9.5, "HKDF-SHA256", 'info="PassVolt-v1-KEK"', fill="#DCE8F8")
    box(
        65,
        41,
        29,
        9.5,
        "AES-256-GCM Key Wrap",
        "KEK wraps random 256-bit DEK\n(96-bit Nonce + KDF Header AAD)",
        fill="#E8F4EA",
        edge="#2E6B3E",
    )

    arrow(18.4, 45.75, 21.6, 45.75)
    arrow(39.4, 45.75, 42.6, 45.75, label="256-bit MK\n(zeroed)", lx=41.0, ly=52.1)
    arrow(60.4, 45.75, 64.6, 45.75, label="256-bit KEK\n(zeroed)", lx=62.5, ly=52.1)

    # Row 2: Plaintext -> Payload AEAD -> Vault file
    box(2, 18.5, 21, 10.5, "Plaintext Vault JSON", "Credential Entries\n(CRUD, Search, Generator)", fill="#FFF9E6", edge="#8A6D1B")
    box(
        29,
        18.5,
        29,
        10.5,
        "AES-256-GCM Payload AEAD",
        "Random 256-bit DEK + Fresh 96-bit Nonce\nAAD = Full Canonical Header",
        fill="#E8F4EA",
        edge="#2E6B3E",
    )
    box(
        66,
        16.5,
        28,
        14.5,
        "Encrypted Vault File (.vlt)",
        "1. Header (Version, KDF, Salt, Rev)\n2. Wrapped DEK (Nonce + CT + Tag)\n3. Payload (Nonce + CT + 128-bit Tag)\n[Atomic Temp Write + fsync + Replace]",
        fill="#F3F0F8",
        edge="#5A3E85",
    )

    arrow(23.4, 23.75, 28.6, 23.75)
    arrow(58.4, 23.75, 65.6, 23.75, label="Ciphertext\n+ Tag", lx=62.0, ly=26.6)

    # Green DEK path: down from Key Wrap left-bottom (73, 40.6) -> horizontal at y=35.5 -> down into Payload AEAD (43.5, 29.4)
    ax.plot([73, 73, 43.5], [40.6, 35.5, 35.5], color="#2E6B3E", lw=1.1)
    arrow(43.5, 35.5, 43.5, 29.4, color="#2E6B3E")
    ax.text(
        57.5,
        37.2,
        "256-bit DEK (in RAM while unlocked; zeroed on lock)",
        ha="center",
        va="center",
        fontsize=6.4,
        color="#2E6B3E",
        fontweight="bold",
    )

    # Purple Wrapped DEK path: straight down from Key Wrap (82, 40.6) to Vault File (82, 31.4)
    arrow(82, 40.6, 82, 31.4, label="Wrapped\nDEK", lx=86.8, ly=36.0, color="#5A3E85")

    # Row 3: Authenticated Header Metadata (AAD)
    box(
        29,
        2.5,
        65,
        9.0,
        "Authenticated Header Metadata (Canonical JSON AAD)",
        "Format ID, Version, Revision, Argon2id Params, Salt, HKDF Info, Timestamps\nAny modification or KDF parameter downgrade invalidates GCM authentication tags",
        fill="#FDECEC",
        edge="#9E2A2B",
    )

    # Full Header AAD straight up into Payload AEAD
    arrow(43.5, 11.9, 43.5, 18.1, label="Full Header AAD", lx=36.0, ly=15.0, color="#9E2A2B", style="--")

    # KDF Header AAD routed cleanly around the right margin (x=98.2) into Key Wrap
    ax.plot([94.4, 98.2, 98.2], [7.0, 7.0, 45.75], color="#9E2A2B", lw=1.0, linestyle="--")
    arrow(98.2, 45.75, 94.4, 45.75, color="#9E2A2B", style="--")
    ax.text(99.6, 26.5, "KDF Header AAD", ha="center", va="center", rotation=90, fontsize=6.6, color="#9E2A2B")

    fig.tight_layout(pad=0.25)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def generate_example_vault() -> None:
    examples_dir = PROJECT_ROOT / "examples"
    examples_dir.mkdir(parents=True, exist_ok=True)

    vault_path = examples_dir / "sample_vault.vlt"
    mgr = VaultManager()
    mgr.create(vault_path, "DemoMaster#2026!", params=DEFAULT_ARGON2_PARAMS, overwrite=True)
    mgr.add_entry(
        title="Campus Portal (Demo)",
        username="student_demo",
        password="SamplePassword!2026",
        url="https://portal.example.edu",
        notes="Non-sensitive demo entry for evaluation.",
    )
    mgr.add_entry(
        title="Git Hosting (Demo)",
        username="demo_dev",
        password="AnotherDemoSecret#99",
        url="https://git.example.org",
        notes="Sample entry illustrating encrypted storage.",
    )
    mgr.lock()

    raw_obj = json.loads(vault_path.read_text(encoding="utf-8"))
    (examples_dir / "sample_vault_info.txt").write_text(
        "PassVolt Sample Vault (Non-Sensitive Demo)\n"
        "===========================================\n"
        "File: examples/sample_vault.vlt\n"
        "Demo Master Password: DemoMaster#2026!\n"
        f"Format: {raw_obj['header']['format']} (version {raw_obj['header']['version']}, revision {raw_obj['header']['revision']})\n"
        f"KDF: {raw_obj['header']['kdf']['algorithm']} "
        f"(memory={raw_obj['header']['kdf']['memory_cost']} KiB, "
        f"time={raw_obj['header']['kdf']['time_cost']}, "
        f"parallelism={raw_obj['header']['kdf']['parallelism']})\n"
        "Entries: 2 dummy credentials (Campus Portal, Git Hosting)\n"
        "\nDo NOT store real passwords in this demo vault.\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    draw_architecture_diagram(PROJECT_ROOT / "docs" / "architecture.png")
    generate_example_vault()
    print("Generated docs/architecture.png and examples/sample_vault.vlt")
