from __future__ import annotations

from dataclasses import dataclass

from sigforge.corpus import Corpus, load_corpus
from sigforge.corpus.models import CorpusEvent
from sigforge.evaluator.metrics import AggregatedMetrics, aggregate
from sigforge.sigma.matcher import matches
from sigforge.sigma.models import SigmaRule


@dataclass(frozen=True)
class EventVerdict:
    event_id: str
    techniques: tuple[str, ...]
    benign: bool
    predicted: bool
    actual_positive: bool

    @property
    def primary_technique(self) -> str | None:
        return self.techniques[0] if self.techniques else None

    @property
    def outcome(self) -> str:
        if self.predicted and self.actual_positive:
            return "tp"
        if self.predicted and not self.actual_positive:
            return "fp"
        if not self.predicted and self.actual_positive:
            return "fn"
        return "tn"


@dataclass(frozen=True)
class EvaluationResult:
    rule_id: str
    target_techniques: list[str]
    metrics: AggregatedMetrics
    verdicts: list[EventVerdict]

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "target_techniques": self.target_techniques,
            "metrics": self.metrics.as_dict(),
            "verdicts": [v.__dict__ | {"outcome": v.outcome} for v in self.verdicts],
        }


def evaluate(rule: SigmaRule, corpus: Corpus | None = None) -> EvaluationResult:
    corpus = corpus or load_corpus()
    targets = rule.attack_techniques or []
    verdicts = [_verdict(rule, event, targets) for event in corpus.events]
    metrics = aggregate([(v.predicted, v.actual_positive, v.primary_technique) for v in verdicts])
    return EvaluationResult(
        rule_id=rule.id,
        target_techniques=targets,
        metrics=metrics,
        verdicts=verdicts,
    )


def _verdict(rule: SigmaRule, event: CorpusEvent, targets: list[str]) -> EventVerdict:
    predicted = matches(rule, event)
    actual_positive = _is_target(event, targets)
    return EventVerdict(
        event_id=event.id,
        techniques=tuple(event.techniques),
        benign=event.benign,
        predicted=predicted,
        actual_positive=actual_positive,
    )


def _is_target(event: CorpusEvent, targets: list[str]) -> bool:
    """An event is a TP case if ANY of its labels is covered by the rule's
    declared ATT&CK targets. A rule targeting T1059 covers T1059.001; a rule
    targeting T1059.001 only covers exactly that sub-technique.
    """
    if event.benign or not event.techniques:
        return False
    for target in targets:
        for tech in event.techniques:
            if tech == target:
                return True
            if "." not in target and tech.startswith(target + "."):
                return True
    return False
