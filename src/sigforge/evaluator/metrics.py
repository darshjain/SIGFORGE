from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Metrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int

    @property
    def precision(self) -> float:
        denom = self.true_positive + self.false_positive
        return self.true_positive / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positive + self.false_negative
        return self.true_positive / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def support(self) -> int:
        return self.true_positive + self.false_negative

    def as_dict(self) -> dict[str, float | int]:
        return {
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "support": self.support,
            "tp": self.true_positive,
            "fp": self.false_positive,
            "fn": self.false_negative,
            "tn": self.true_negative,
        }


@dataclass
class _Counter:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def to_metrics(self) -> Metrics:
        return Metrics(
            true_positive=self.tp,
            false_positive=self.fp,
            false_negative=self.fn,
            true_negative=self.tn,
        )


@dataclass(frozen=True)
class AggregatedMetrics:
    overall: Metrics
    by_technique: dict[str, Metrics] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "overall": self.overall.as_dict(),
            "by_technique": {t: m.as_dict() for t, m in self.by_technique.items()},
        }


def aggregate(
    verdicts: list[tuple[bool, bool, str | None]],
) -> AggregatedMetrics:
    """Aggregate (predicted, actual_positive, technique) tuples into metrics.

    `predicted` is True if the rule fired on the event. `actual_positive` is
    True if the event represents the threat the rule is trying to catch (i.e.
    the event's technique label is a descendant of the rule's target technique).
    `technique` is the event's ground-truth label (or None for benign events).
    """
    overall = _Counter()
    per_tech: dict[str, _Counter] = defaultdict(_Counter)

    for predicted, actual_positive, technique in verdicts:
        bucket = per_tech[technique] if technique else None
        if actual_positive and predicted:
            overall.tp += 1
            if bucket is not None:
                bucket.tp += 1
        elif actual_positive and not predicted:
            overall.fn += 1
            if bucket is not None:
                bucket.fn += 1
        elif not actual_positive and predicted:
            overall.fp += 1
            if bucket is not None:
                bucket.fp += 1
        else:
            overall.tn += 1
            if bucket is not None:
                bucket.tn += 1

    return AggregatedMetrics(
        overall=overall.to_metrics(),
        by_technique={k: v.to_metrics() for k, v in per_tech.items()},
    )
