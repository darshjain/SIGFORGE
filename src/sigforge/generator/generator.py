from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from sigforge.corpus import Corpus, load_corpus
from sigforge.evaluator import EvaluationResult, evaluate
from sigforge.generator.client import ChatMessage, LLMError, OllamaClient
from sigforge.generator.prompts import build_system_prompt, build_user_prompt
from sigforge.logging import get_logger
from sigforge.sigma import CompiledRule, CompileError, compile_rule, parse_rule
from sigforge.sigma.models import SigmaRule
from sigforge.sigma.validator import ValidationError

log = get_logger(__name__)


class GenerationError(Exception):
    """Raised when generation ultimately fails after retries."""


@dataclass(frozen=True)
class GenerationRequest:
    description: str
    technique_hint: str | None = None

    def __post_init__(self) -> None:
        if not self.description.strip():
            raise ValueError("description is required")


@dataclass(frozen=True)
class GenerationResult:
    rule: SigmaRule
    compiled: CompiledRule
    evaluation: EvaluationResult
    raw_response: dict[str, Any]
    latency_seconds: float
    feedback: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule.model_dump(mode="json", exclude_none=True),
            "rule_yaml": self.rule.to_yaml(),
            "compiled": self.compiled.as_dict(),
            "evaluation": self.evaluation.as_dict(),
            "latency_seconds": round(self.latency_seconds, 3),
            "feedback": self.feedback,
        }


@dataclass
class _Attempt:
    error: str
    raw: dict[str, Any] = field(default_factory=dict)


def generate(
    request: GenerationRequest,
    client: OllamaClient | None = None,
    corpus: Corpus | None = None,
    feedback: str | None = None,
) -> GenerationResult:
    """Single-shot generation: prompt → JSON → Sigma rule → compile → evaluate.

    Raises GenerationError if any stage fails. For automatic retries, use
    `generate_with_reflection`.
    """
    client = client or OllamaClient()
    corpus = corpus or load_corpus()

    messages = [
        ChatMessage(role="system", content=build_system_prompt(corpus)),
        ChatMessage(
            role="user",
            content=build_user_prompt(
                request.description,
                technique_hint=request.technique_hint,
                feedback=feedback,
            ),
        ),
    ]

    started = time.perf_counter()
    try:
        raw = client.chat_json(messages)
    except LLMError as exc:
        raise GenerationError(f"LLM call failed: {exc}") from exc

    try:
        rule = parse_rule(raw)
    except ValidationError as exc:
        raise GenerationError(f"generated rule failed validation: {exc}") from exc

    try:
        compiled = compile_rule(rule)
    except CompileError as exc:
        raise GenerationError(f"rule compiled but pySigma rejected it: {exc}") from exc

    evaluation = evaluate(rule, corpus)
    latency = time.perf_counter() - started

    log.info(
        "generator.generate.done",
        rule_id=rule.id,
        precision=evaluation.metrics.overall.precision,
        recall=evaluation.metrics.overall.recall,
        f1=evaluation.metrics.overall.f1,
        latency=round(latency, 2),
    )
    return GenerationResult(
        rule=rule,
        compiled=compiled,
        evaluation=evaluation,
        raw_response=raw,
        latency_seconds=latency,
        feedback=feedback,
    )
