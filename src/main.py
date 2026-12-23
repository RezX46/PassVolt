"""Application entry point for PassVolt."""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running both `python -m src.main` and `python src/main.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.gui import run_app


if __name__ == "__main__":
    run_app()
