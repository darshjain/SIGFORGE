from __future__ import annotations

from dataclasses import dataclass, field

from sigforge.config import settings
from sigforge.corpus import Corpus, load_corpus
from sigforge.corpus.models import CorpusEvent
from sigforge.evaluator import EvaluationResult
from sigforge.generator.client import OllamaClient
from sigforge.generator.generator import (
    GenerationError,
    GenerationRequest,
    GenerationResult,
    generate,
)
from sigforge.logging import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class ReflectionStep:
    iteration: int
    precision: float
    recall: float
    f1: float
    feedback: str
    error: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "iteration": self.iteration,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "feedback": self.feedback,
            "error": self.error,
        }


@dataclass
class ReflectiveRun:
    best: GenerationResult
    steps: list[ReflectionStep] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "best": self.best.as_dict(),
            "steps": [s.as_dict() for s in self.steps],
        }


def generate_with_reflection(
    request: GenerationRequest,
    client: OllamaClient | None = None,
    corpus: Corpus | None = None,
    max_iterations: int | None = None,
    target_f1: float = 0.85,
) -> ReflectiveRun:
    """Iterative generation: generate → evaluate → feed failures back → retry.

    Stops when F1 meets `target_f1` or no improvement larger than the configured
    plateau threshold is observed. Always returns the best attempt by F1 even
    if the target was not reached.
    """
    max_iterations = max_iterations or settings.max_reflection_iterations
    client = client or OllamaClient()
    corpus = corpus or load_corpus()

    steps: list[ReflectionStep] = []
    best: GenerationResult | None = None
    feedback: str | None = None

    for iteration in range(1, max_iterations + 1):
        try:
            result = generate(request, client=client, corpus=corpus, feedback=feedback)
        except GenerationError as exc:
            steps.append(
                ReflectionStep(
                    iteration=iteration,
                    precision=0.0,
                    recall=0.0,
                    f1=0.0,
                    feedback=feedback or "",
                    error=str(exc),
                )
            )
            feedback = _repair_feedback(str(exc))
            continue

        metrics = result.evaluation.metrics.overall
        steps.append(
            ReflectionStep(
                iteration=iteration,
                precision=metrics.precision,
                recall=metrics.recall,
                f1=metrics.f1,
                feedback=feedback or "",
            )
        )

        if best is None or metrics.f1 > best.evaluation.metrics.overall.f1:
            best = result

        if metrics.f1 >= target_f1:
            log.info("reflection.target_hit", iteration=iteration, f1=metrics.f1)
            break

        prev_f1 = steps[-2].f1 if len(steps) >= 2 else 0.0
        if iteration > 1 and metrics.f1 - prev_f1 < settings.reflection_improvement_threshold:
            log.info("reflection.plateau", iteration=iteration, f1=metrics.f1)
            break

        feedback = _evaluation_feedback(result.evaluation, result.rule.to_yaml(), corpus)

    if best is None:
        raise GenerationError(f"all {max_iterations} iterations failed; see steps: {steps}")
    return ReflectiveRun(best=best, steps=steps)


def _evaluation_feedback(
    evaluation: EvaluationResult, previous_rule_yaml: str, corpus: Corpus
) -> str:
    m = evaluation.metrics.overall
    events_by_id = {e.id: e for e in corpus.events}
    scoreline = f"precision={m.precision:.2f} recall={m.recall:.2f} f1={m.f1:.2f}"
    lines = [
        f"Your previous rule scored {scoreline}.",
        "",
        "YOUR PREVIOUS RULE:",
        previous_rule_yaml.strip(),
    ]
    fps = [v for v in evaluation.verdicts if v.outcome == "fp"][:4]
    fns = [v for v in evaluation.verdicts if v.outcome == "fn"][:6]
    if fps:
        lines += ["", "FALSE POSITIVES (rule fired on events it should NOT match):"]
        for v in fps:
            lines.append(_event_excerpt(events_by_id.get(v.event_id)))
        lines.append("→ Add a `filter_*` block (combined as `and not filter_*`) to exclude these.")
    if fns:
        lines += ["", "FALSE NEGATIVES (rule MISSED events it SHOULD have fired on):"]
        for v in fns:
            lines.append(_event_excerpt(events_by_id.get(v.event_id)))
        lines.append(
            "→ Broaden the selection: use lists of values, different field modifiers, "
            "or additional selection blocks combined with OR."
        )
    lines += [
        "",
        "Now produce an IMPROVED rule that fixes both the false positives and false negatives.",
    ]
    return "\n".join(lines)


def _event_excerpt(event: CorpusEvent | None) -> str:
    if event is None:
        return "  - <unknown event>"
    ls = event.logsource
    header = f"  - id={event.id} logsource=(product={ls.product}, service={ls.service}, "
    header += f"category={ls.category}) techniques={event.techniques or 'benign'}"
    parts = [header]
    for key, value in event.fields.items():
        rendered = value if isinstance(value, str | int | float | bool) else str(value)
        parts.append(f"    {key}: {rendered}")
    return "\n".join(parts)


def _repair_feedback(error_message: str) -> str:
    return (
        "Your previous output failed validation with the following error. "
        "Produce a new rule that fixes this exact issue:\n"
        f"{error_message}"
    )
