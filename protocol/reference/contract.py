"""Read-only access to the canonical JSON registry."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "protocol/contract.json"


@lru_cache(maxsize=1)
def registry() -> dict[str, Any]:
    value = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("source_of_truth") is not True:
        raise RuntimeError("protocol/contract.json is not an authoritative registry")
    return value


def v2() -> dict[str, Any]:
    return registry()["v2"]


def ble() -> dict[str, Any]:
    return v2()["ble"]


def lan() -> dict[str, Any]:
    return v2()["lan"]
