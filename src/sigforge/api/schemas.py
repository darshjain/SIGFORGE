from __future__ import annotations

from pydantic import BaseModel, Field


class GenerateRequest(BaseModel):
    description: str = Field(..., min_length=3)
    technique_hint: str | None = None
    target_f1: float = Field(default=0.85, ge=0.0, le=1.0)
    max_iterations: int = Field(default=3, ge=1, le=5)


class HealthResponse(BaseModel):
    status: str
    ollama_reachable: bool
    model: str
    corpus_events: int
    techniques_in_corpus: int
