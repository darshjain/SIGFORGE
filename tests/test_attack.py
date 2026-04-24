import json
from pathlib import Path

import pytest

from sigforge.attack import load_attack
from sigforge.attack.fetch import distill
from sigforge.attack.models import AttackCatalog


def test_load_attack_returns_catalog() -> None:
    catalog = load_attack()
    assert isinstance(catalog, AttackCatalog)
    assert len(catalog.techniques) > 500
    assert len(catalog.tactics) >= 12


def test_known_techniques_present() -> None:
    catalog = load_attack()
    for known in ("T1059", "T1003", "T1055", "T1078", "T1021"):
        assert catalog.get(known) is not None, f"missing {known}"


def test_subtechnique_links_to_parent() -> None:
    catalog = load_attack()
    sub = catalog.get("T1059.001")
    assert sub is not None
    assert sub.is_subtechnique
    assert sub.parent == "T1059"


def test_by_tactic_filter() -> None:
    catalog = load_attack()
    executions = catalog.by_tactic("execution")
    assert len(executions) > 10
    assert all("execution" in t.tactics for t in executions)


def test_distill_rejects_revoked() -> None:
    stix = {
        "objects": [
            {"type": "x-mitre-matrix", "x_mitre_version": "test"},
            {
                "type": "attack-pattern",
                "id": "attack-pattern--revoked",
                "name": "Revoked",
                "description": "gone",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--kept",
                "name": "Kept",
                "description": "here",
                "kill_chain_phases": [{"phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T0001"}],
            },
        ]
    }
    catalog = distill(stix)
    assert "T9999" not in catalog.techniques
    assert "T0001" in catalog.techniques


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_attack(tmp_path / "nope.json")


def test_catalog_roundtrip(tmp_path: Path) -> None:
    catalog = load_attack()
    out = tmp_path / "roundtrip.json"
    out.write_text(json.dumps(catalog.model_dump(mode="json")), encoding="utf-8")
    loaded = AttackCatalog.model_validate(json.loads(out.read_text()))
    assert loaded.version == catalog.version
    assert len(loaded.techniques) == len(catalog.techniques)
