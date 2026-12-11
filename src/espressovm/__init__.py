"""EspressoVM: Post-Quantum BitVM Settlement Architecture Under Stock Bitcoin Consensus."""

from __future__ import annotations

import json
from pathlib import Path

__version__ = "0.9.0"

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFESTS_DIR = REPO_ROOT / "manifests"
FIXTURES_DIR = REPO_ROOT / "fixtures"
RECEIPTS_DIR = REPO_ROOT / "receipts"
HISTORY_DIR = REPO_ROOT / "history"
LEAN_DIR = REPO_ROOT / "lean"


def load_dependencies_manifest() -> dict:
    return json.loads((MANIFESTS_DIR / "dependencies.json").read_text(encoding="utf-8"))


def load_imported_inventory() -> dict:
    return json.loads((MANIFESTS_DIR / "imported_inventory.json").read_text(encoding="utf-8"))
