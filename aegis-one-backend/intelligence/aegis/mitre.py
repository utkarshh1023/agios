import json
from functools import lru_cache
from pathlib import Path
from typing import Any


@lru_cache
def catalog() -> dict[str, Any]:
    return json.loads(Path(__file__).with_name("mitre_catalog.json").read_text(encoding="utf-8"))


def technique(tid: str) -> dict[str, Any]:
    return catalog()["techniques"][tid]


def tactics_for(technique_ids: list[str]) -> list[str]:
    """Tactic short names in kill-chain order."""
    wanted = {t for tid in technique_ids for t in technique(tid)["tactics"]}
    return [t["shortname"] for t in catalog()["tactics"] if t["shortname"] in wanted]
