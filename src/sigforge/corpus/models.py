from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


class LogSource(BaseModel):
    """Sigma-compatible logsource selector. At least one field must be set."""

    product: str | None = None
    category: str | None = None
    service: str | None = None

    def matches(self, other: LogSource) -> bool:
        """True if this logsource (from a rule) narrows to `other` (from an event).

        A rule without a constraint on a dimension matches any event on that dimension.
        """
        if self.product and self.product != other.product:
            return False
        if self.category and self.category != other.category:
            return False
        return not (self.service and self.service != other.service)


class CorpusEvent(BaseModel):
    id: str
    description: str
    logsource: LogSource
    fields: dict[str, Any] = Field(default_factory=dict)
    techniques: list[str] = Field(default_factory=list)
    benign: bool = False

    @field_validator("techniques", mode="before")
    @classmethod
    def _techniques_shape(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError("techniques must be a list of strings")
        for item in value:
            if not isinstance(item, str):
                raise ValueError(f"technique must be a string: {item!r}")
            if not item.startswith("T") or not any(c.isdigit() for c in item):
                raise ValueError(f"technique id looks malformed: {item!r}")
        return value

    @property
    def technique(self) -> str | None:
        """Primary technique (first label), or None for benign events."""
        return self.techniques[0] if self.techniques else None


class Corpus(BaseModel):
    events: list[CorpusEvent]

    def technique_ids(self) -> set[str]:
        return {tech for e in self.events for tech in e.techniques}

    def by_technique(self, technique: str) -> list[CorpusEvent]:
        target = technique.split(".", 1)[0]
        return [
            e
            for e in self.events
            if technique in e.techniques or any(t.startswith(target + ".") for t in e.techniques)
        ]

    def for_logsource(self, logsource: LogSource) -> list[CorpusEvent]:
        return [e for e in self.events if logsource.matches(e.logsource)]
