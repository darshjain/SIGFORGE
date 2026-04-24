"""Fetch MITRE ATT&CK Enterprise STIX data and distill to a compact catalog.

Source: https://github.com/mitre-attack/attack-stix-data
Distilled output is committed so the repo runs without network access.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx

from sigforge.attack.models import AttackCatalog, Tactic, Technique
from sigforge.config import settings
from sigforge.logging import get_logger

STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)

log = get_logger(__name__)


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            value = ref.get("external_id")
            return str(value) if value is not None else None
    return None


def _summarize(description: str, max_chars: int = 400) -> str:
    text = description.strip().split("\n", 1)[0].strip()
    return text if len(text) <= max_chars else text[: max_chars - 1].rstrip() + "…"


def distill(stix: dict[str, Any]) -> AttackCatalog:
    objects = stix.get("objects", [])
    version = next(
        (o.get("x_mitre_version", "unknown") for o in objects if o.get("type") == "x-mitre-matrix"),
        "unknown",
    )

    tactics: dict[str, Tactic] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic":
            continue
        tid = _external_id(obj)
        short = obj.get("x_mitre_shortname", "")
        if not tid or not short:
            continue
        tactics[short] = Tactic(id=tid, name=obj["name"], short_name=short)

    parent_by_stix: dict[str, str] = {}
    techniques: dict[str, Technique] = {}
    sub_links: list[tuple[str, str]] = []

    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "subtechnique-of":
            sub_links.append((obj["source_ref"], obj["target_ref"]))
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = _external_id(obj)
        if not tid:
            continue
        tactic_shorts = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
        tech = Technique(
            id=tid,
            name=obj["name"],
            description=_summarize(obj.get("description", "")),
            tactics=tactic_shorts,
            platforms=obj.get("x_mitre_platforms", []),
            data_sources=obj.get("x_mitre_data_sources", []),
            is_subtechnique=bool(obj.get("x_mitre_is_subtechnique", False)),
        )
        techniques[tid] = tech
        parent_by_stix[obj["id"]] = tid

    for sub_stix, parent_stix in sub_links:
        sub_id = parent_by_stix.get(sub_stix)
        parent_id = parent_by_stix.get(parent_stix)
        if sub_id and parent_id and sub_id in techniques:
            techniques[sub_id].parent = parent_id

    return AttackCatalog(version=version, techniques=techniques, tactics=tactics)


def fetch(url: str = STIX_URL) -> dict[str, Any]:
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        response = client.get(url)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return data


def main() -> int:
    log.info("attack.fetch.start", url=STIX_URL)
    stix = fetch()
    catalog = distill(stix)
    out_path: Path = settings.attack_data_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(catalog.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    log.info(
        "attack.fetch.done",
        version=catalog.version,
        techniques=len(catalog.techniques),
        tactics=len(catalog.tactics),
        path=str(out_path),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
