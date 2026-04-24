from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sigforge.api import create_app
from sigforge.generator.client import ChatMessage, OllamaClient
from sigforge.storage import RunRepository


class _FakeClient(OllamaClient):
    def __init__(self, response: dict[str, Any], reachable: bool = True) -> None:
        self._response = response
        self._reachable = reachable
        self.model = "fake"
        self.host = "http://fake"

    def health(self) -> bool:  # type: ignore[override]
        return self._reachable

    def chat_json(  # type: ignore[override]
        self,
        messages: list[ChatMessage],
        schema: dict[str, Any] | None = None,
        temperature: float | None = None,
    ) -> dict[str, Any]:
        return self._response


_VALID_RULE = {
    "title": "LSASS Access",
    "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    "description": "LSASS access indicator",
    "status": "experimental",
    "level": "critical",
    "logsource": {"product": "windows", "service": "sysmon", "category": "process_access"},
    "detection": {
        "selection": {
            "TargetImage|endswith": "\\lsass.exe",
            "GrantedAccess|contains": ["0x1fffff", "0x1410"],
        },
        "filter_defender": {"SourceImage|contains": "MsMpEng.exe"},
        "condition": "selection and not filter_defender",
    },
    "tags": ["attack.credential_access", "attack.t1003.001"],
    "falsepositives": ["AV scanners"],
}


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    repo = RunRepository(path=tmp_path / "runs.duckdb")
    fake = _FakeClient(_VALID_RULE)
    app = create_app(client_factory=lambda: fake, repo=repo)
    return TestClient(app)


def test_health_reports_status(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["ollama_reachable"] is True
    assert body["corpus_events"] > 0


def test_coverage_returns_techniques(client: TestClient) -> None:
    response = client.get("/api/coverage")
    assert response.status_code == 200
    body = response.json()
    assert body["total_covered"] > 0
    assert body["total_attack_techniques"] > 100
    assert "T1003.001" in body["covered_techniques"]


def test_generate_persists_run(client: TestClient) -> None:
    response = client.post(
        "/api/generate",
        json={"description": "detect lsass access", "technique_hint": "T1003.001"},
    )
    assert response.status_code == 200
    body = response.json()
    assert "run_id" in body
    assert body["best"]["rule"]["title"] == "LSASS Access"

    listed = client.get("/api/runs").json()
    assert len(listed["runs"]) == 1
    assert listed["runs"][0]["run_id"] == body["run_id"]

    fetched = client.get(f"/api/runs/{body['run_id']}").json()
    assert fetched["run_id"] == body["run_id"]


def test_generate_503_when_ollama_unreachable(tmp_path: Path) -> None:
    unreachable = _FakeClient(_VALID_RULE, reachable=False)
    app = create_app(
        client_factory=lambda: unreachable,
        repo=RunRepository(path=tmp_path / "runs.duckdb"),
    )
    response = TestClient(app).post("/api/generate", json={"description": "detect lsass access"})
    assert response.status_code == 503


def test_get_missing_run_returns_404(client: TestClient) -> None:
    response = client.get("/api/runs/does-not-exist")
    assert response.status_code == 404


def test_corpus_endpoint_lists_events(client: TestClient) -> None:
    response = client.get("/api/corpus?limit=5")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] > 5
    assert len(body["events"]) == 5
