from __future__ import annotations

from pydantic import BaseModel, Field


class Tactic(BaseModel):
    id: str
    name: str
    short_name: str


class Technique(BaseModel):
    id: str
    name: str
    description: str
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    parent: str | None = None
    is_subtechnique: bool = False

    @property
    def is_parent(self) -> bool:
        return not self.is_subtechnique


class AttackCatalog(BaseModel):
    version: str
    techniques: dict[str, Technique]
    tactics: dict[str, Tactic]

    def get(self, technique_id: str) -> Technique | None:
        return self.techniques.get(technique_id)

    def by_tactic(self, tactic_short_name: str) -> list[Technique]:
        return [t for t in self.techniques.values() if tactic_short_name in t.tactics]
