from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import pytest

from sigforge.generator import (
    GenerationError,
    GenerationRequest,
    generate,
    generate_with_reflection,
)
from sigforge.generator.client import ChatMessage, OllamaClient
from sigforge.generator.prompts import available_logsources, build_system_prompt


@dataclass
class _FakeClient:
    """Minimal OllamaClient stand-in that returns queued responses in order."""

    queue: list[dict[str, Any]]
    calls: list[list[ChatMessage]]

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.queue = list(responses)
        self.calls = []

    def health(self) -> bool:
        return True

    def chat_json(
        self,
        messages: list[ChatMessage],
        schema: dict[str, Any] | None = None,
        temperature: float | None = None,
    ) -> dict[str, Any]:
        self.calls.append(messages)
        if not self.queue:
            raise RuntimeError("fake client exhausted")
        return self.queue.pop(0)


_VALID_RULE = {
    "title": "PS Encoded",
    "id": "11111111-1111-1111-1111-111111111111",
    "description": "d",
    "status": "experimental",
    "level": "high",
    "logsource": {"product": "windows", "service": "sysmon", "category": "process_creation"},
    "detection": {
        "selection": {
            "Image|endswith": "\\powershell.exe",
            "CommandLine|contains": [" -enc ", " -EncodedCommand "],
        },
        "condition": "selection",
    },
    "tags": ["attack.execution", "attack.t1059.001"],
    "falsepositives": [],
}


_INVALID_RULE_MISSING_TITLE = {
    "id": "22222222-2222-2222-2222-222222222222",
    "description": "d",
    "logsource": {"product": "windows"},
    "detection": {"selection": {"EventID": 1}, "condition": "selection"},
    "tags": ["attack.t1059.001"],
    "level": "medium",
}


def test_build_system_prompt_includes_field_shapes() -> None:
    prompt = build_system_prompt()
    assert "FIELD_SHAPES" in prompt
    assert "process_creation" in prompt
    assert "CommandLine" in prompt


def test_available_logsources_has_expected_combinations() -> None:
    sources = available_logsources()
    triples = {(s.product, s.service, s.category) for s in sources}
    assert ("windows", "sysmon", "process_creation") in triples
    assert ("aws", "cloudtrail", None) in triples
    assert ("linux", "auditd", "process_creation") in triples


def test_generate_happy_path_with_fake_client() -> None:
    client = _FakeClient([_VALID_RULE])
    result = generate(GenerationRequest(description="ps encoded"), client=client)  # type: ignore[arg-type]
    assert result.rule.title == "PS Encoded"
    assert result.compiled.splunk
    assert result.evaluation.metrics.overall.true_positive >= 1


def test_generate_rejects_invalid_rule() -> None:
    client = _FakeClient([_INVALID_RULE_MISSING_TITLE])
    with pytest.raises(GenerationError, match="validation"):
        generate(GenerationRequest(description="x"), client=client)  # type: ignore[arg-type]


def test_reflection_stops_on_target_hit() -> None:
    client = _FakeClient([_VALID_RULE])
    run = generate_with_reflection(
        GenerationRequest(description="ps encoded"),
        client=client,  # type: ignore[arg-type]
        target_f1=0.0,
    )
    assert len(run.steps) == 1
    assert run.best.rule.title == "PS Encoded"


def test_reflection_recovers_from_invalid_first_attempt() -> None:
    client = _FakeClient([_INVALID_RULE_MISSING_TITLE, _VALID_RULE])
    run = generate_with_reflection(
        GenerationRequest(description="ps encoded"),
        client=client,  # type: ignore[arg-type]
        target_f1=0.0,
    )
    assert len(run.steps) == 2
    assert run.steps[0].error is not None
    assert run.best.rule.title == "PS Encoded"


def test_empty_description_rejected() -> None:
    with pytest.raises(ValueError, match="description is required"):
        GenerationRequest(description="   ")


@pytest.mark.llm
@pytest.mark.skipif(
    os.environ.get("SIGFORGE_RUN_LLM_TESTS") != "1",
    reason="set SIGFORGE_RUN_LLM_TESTS=1 to run live Ollama tests",
)
def test_live_ollama_generates_valid_rule() -> None:
    client = OllamaClient()
    if not client.health():
        pytest.skip("ollama not reachable")
    result = generate(
        GenerationRequest(
            description="Detect procdump-style high-rights access to lsass.exe",
            technique_hint="T1003.001",
        ),
        client=client,
    )
    assert result.rule.attack_techniques
    assert result.compiled.splunk
