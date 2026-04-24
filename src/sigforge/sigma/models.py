from __future__ import annotations

from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

SigmaLevel = Literal["informational", "low", "medium", "high", "critical"]
SigmaStatus = Literal["stable", "test", "experimental", "deprecated", "unsupported"]


class SigmaLogSource(BaseModel):
    model_config = ConfigDict(extra="allow")

    product: str | None = None
    category: str | None = None
    service: str | None = None


class SigmaRule(BaseModel):
    """A Sigma rule in normalized form.

    The `detection` block is kept as a raw dict to preserve the exact
    selection/condition shape for both the matcher and pySigma backends.
    """

    model_config = ConfigDict(extra="allow")

    title: str
    id: str
    description: str
    author: str | None = None
    date: str | None = None
    status: SigmaStatus = "experimental"
    level: SigmaLevel = "medium"
    logsource: SigmaLogSource
    detection: dict[str, Any]
    tags: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    @field_validator("detection")
    @classmethod
    def _must_have_condition(cls, value: dict[str, Any]) -> dict[str, Any]:
        if "condition" not in value:
            raise ValueError("detection.condition is required")
        selection_keys = [k for k in value if k != "condition"]
        if not selection_keys:
            raise ValueError("detection must declare at least one selection block")
        return value

    @property
    def attack_techniques(self) -> list[str]:
        """Extract MITRE ATT&CK technique IDs from tags (e.g. attack.t1059.001)."""
        techniques: list[str] = []
        for tag in self.tags:
            low = tag.lower()
            if not low.startswith("attack.t"):
                continue
            ident = low.removeprefix("attack.").upper()
            if any(c.isdigit() for c in ident):
                techniques.append(ident)
        return techniques

    @property
    def selections(self) -> dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k != "condition"}

    @property
    def condition(self) -> str:
        return str(self.detection["condition"])

    def to_yaml(self) -> str:
        data = self.model_dump(mode="json", exclude_none=True)
        return yaml.safe_dump(data, sort_keys=False, width=120)
