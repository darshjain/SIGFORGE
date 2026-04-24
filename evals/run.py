"""Run the gold evaluation set end-to-end against the reflection generator.

Writes:

- evals/results.json    — machine-readable results for all questions
- docs/EVAL_RESULTS.md  — human-readable report committed to the repo

Usage:
    make eval
    # or
    uv run python -m evals.run [--limit N]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

from sigforge.config import ROOT, settings
from sigforge.corpus import load_corpus
from sigforge.generator import (
    GenerationError,
    GenerationRequest,
    generate_with_reflection,
)
from sigforge.generator.client import OllamaClient
from sigforge.logging import get_logger

log = get_logger(__name__)

QUESTIONS_PATH = ROOT / "evals" / "questions.yaml"
RESULTS_JSON = ROOT / "evals" / "results.json"
RESULTS_MD = ROOT / "docs" / "EVAL_RESULTS.md"


@dataclass
class _QuestionResult:
    id: str
    description: str
    technique: str
    status: str
    iterations: int
    precision: float
    recall: float
    f1: float
    latency_seconds: float
    error: str | None = None
    rule_title: str | None = None

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "description": self.description.strip(),
            "technique": self.technique,
            "status": self.status,
            "iterations": self.iterations,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "latency_seconds": round(self.latency_seconds, 2),
            "error": self.error,
            "rule_title": self.rule_title,
        }


def load_questions(path: Path | None = None) -> list[dict]:
    target = path or QUESTIONS_PATH
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    return list(raw.get("questions", []))


def run_all(limit: int | None = None) -> list[_QuestionResult]:
    client = OllamaClient()
    if not client.health():
        raise SystemExit(
            f"ollama not reachable at {client.host}; start it with `make ollama-start`"
        )
    corpus = load_corpus()
    questions = load_questions()
    if limit:
        questions = questions[:limit]

    results: list[_QuestionResult] = []
    for q in questions:
        log.info("eval.question.start", id=q["id"], technique=q.get("technique_hint"))
        started = time.perf_counter()
        try:
            run = generate_with_reflection(
                GenerationRequest(
                    description=q["description"],
                    technique_hint=q.get("technique_hint"),
                ),
                client=client,
                corpus=corpus,
            )
            latency = time.perf_counter() - started
            metrics = run.best.evaluation.metrics.overall
            results.append(
                _QuestionResult(
                    id=q["id"],
                    description=q["description"],
                    technique=q.get("technique_hint", "-"),
                    status="ok",
                    iterations=len(run.steps),
                    precision=metrics.precision,
                    recall=metrics.recall,
                    f1=metrics.f1,
                    latency_seconds=latency,
                    rule_title=run.best.rule.title,
                )
            )
        except GenerationError as exc:
            latency = time.perf_counter() - started
            results.append(
                _QuestionResult(
                    id=q["id"],
                    description=q["description"],
                    technique=q.get("technique_hint", "-"),
                    status="failed",
                    iterations=0,
                    precision=0.0,
                    recall=0.0,
                    f1=0.0,
                    latency_seconds=latency,
                    error=str(exc),
                )
            )
            log.warning("eval.question.failed", id=q["id"], error=str(exc))
    return results


def summarize(results: list[_QuestionResult]) -> dict:
    ok = [r for r in results if r.status == "ok"]
    return {
        "total": len(results),
        "ok": len(ok),
        "failed": len(results) - len(ok),
        "precision_mean": round(_mean(r.precision for r in ok), 4),
        "recall_mean": round(_mean(r.recall for r in ok), 4),
        "f1_mean": round(_mean(r.f1 for r in ok), 4),
        "latency_median_s": round(statistics.median([r.latency_seconds for r in ok] or [0.0]), 2),
        "iterations_mean": round(_mean(r.iterations for r in ok), 2),
        "valid_pct": round(100.0 * len(ok) / max(len(results), 1), 1),
    }


def _mean(values: object) -> float:
    items = list(values)  # type: ignore[call-overload]
    return statistics.mean(items) if items else 0.0


def write_reports(results: list[_QuestionResult], summary: dict) -> None:
    RESULTS_JSON.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_JSON.write_text(
        json.dumps(
            {"summary": summary, "results": [r.as_dict() for r in results]},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    RESULTS_MD.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Sigforge Evaluation Results",
        "",
        f"Generated from `{len(results)}` gold questions against"
        f" Ollama model `{settings.ollama_model}`.",
        "",
        "## Summary",
        "",
        "| Metric                     | Value |",
        "| -------------------------- | ----- |",
        f"| Questions                  | {summary['total']} |",
        f"| Valid rules produced       | {summary['ok']} ({summary['valid_pct']}%) |",
        f"| Mean precision             | {summary['precision_mean']:.3f} |",
        f"| Mean recall                | {summary['recall_mean']:.3f} |",
        f"| Mean F1                    | {summary['f1_mean']:.3f} |",
        f"| Median latency (s)         | {summary['latency_median_s']:.2f} |",
        f"| Mean reflection iterations | {summary['iterations_mean']:.2f} |",
        "",
        "## Per-question results",
        "",
        "| ID | Technique | Iterations | Precision | Recall | F1 | Latency (s) | Status |",
        "| -- | --------- | ---------- | --------- | ------ | -- | ----------- | ------ |",
    ]
    for r in results:
        lines.append(
            f"| `{r.id}` | `{r.technique}` | {r.iterations} | "
            f"{r.precision:.2f} | {r.recall:.2f} | {r.f1:.2f} | "
            f"{r.latency_seconds:.1f} | {r.status} |"
        )
    lines.append("")
    RESULTS_MD.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None, help="Run only the first N questions")
    args = parser.parse_args()

    results = run_all(limit=args.limit)
    summary = summarize(results)
    write_reports(results, summary)
    log.info("eval.summary", **summary)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
