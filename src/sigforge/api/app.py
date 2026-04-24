from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from sigforge import __version__
from sigforge.api.schemas import GenerateRequest, HealthResponse
from sigforge.attack import load_attack
from sigforge.config import ROOT, settings
from sigforge.corpus import load_corpus
from sigforge.generator import GenerationError, GenerationRequest, generate_with_reflection
from sigforge.generator.client import OllamaClient
from sigforge.logging import get_logger
from sigforge.storage import RunRepository

log = get_logger(__name__)


def create_app(
    client_factory: Callable[[], OllamaClient] = OllamaClient,
    repo: RunRepository | None = None,
) -> FastAPI:
    app = FastAPI(title="Sigforge", version=__version__)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    repository = repo or RunRepository()

    @app.get("/api/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        client = client_factory()
        corpus = load_corpus()
        return HealthResponse(
            status="ok",
            ollama_reachable=client.health(),
            model=client.model,
            corpus_events=len(corpus.events),
            techniques_in_corpus=len(corpus.technique_ids()),
        )

    @app.post("/api/generate")
    def generate(req: GenerateRequest) -> dict[str, Any]:
        client = client_factory()
        if not client.health():
            raise HTTPException(status_code=503, detail=f"Ollama unreachable at {client.host}")
        try:
            run = generate_with_reflection(
                GenerationRequest(
                    description=req.description,
                    technique_hint=req.technique_hint,
                ),
                client=client,
                max_iterations=req.max_iterations,
                target_f1=req.target_f1,
            )
        except GenerationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        payload = run.as_dict()
        stored = repository.save(
            description=req.description,
            technique=req.technique_hint,
            status="ok",
            payload=payload,
        )
        return {"run_id": stored.run_id, **payload}

    @app.get("/api/runs")
    def list_runs(limit: int = 50) -> dict[str, Any]:
        runs = repository.list(limit=limit)
        return {
            "runs": [
                {
                    "run_id": r.run_id,
                    "description": r.description,
                    "technique": r.technique,
                    "status": r.status,
                    "created_at": r.created_at.isoformat(),
                    "f1": _best_f1(r.payload),
                    "iterations": len(r.payload.get("steps", [])),
                    "title": _rule_title(r.payload),
                }
                for r in runs
            ]
        }

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        stored = repository.get(run_id)
        if not stored:
            raise HTTPException(status_code=404, detail="run not found")
        return stored.as_dict()

    @app.get("/api/coverage")
    def coverage() -> dict[str, Any]:
        corpus = load_corpus()
        attack = load_attack()
        covered = corpus.technique_ids()
        covered_tactics: Counter[str] = Counter()
        for tid in covered:
            tech = attack.get(tid) or attack.get(tid.split(".", 1)[0])
            if tech:
                for tactic in tech.tactics:
                    covered_tactics[tactic] += 1
        return {
            "covered_techniques": sorted(covered),
            "total_covered": len(covered),
            "total_attack_techniques": len(attack.techniques),
            "by_tactic": dict(covered_tactics),
            "coverage_pct": round(100 * len(covered) / max(len(attack.techniques), 1), 2),
        }

    @app.get("/api/corpus")
    def corpus_events(limit: int = 100) -> dict[str, Any]:
        corpus = load_corpus()
        return {
            "total": len(corpus.events),
            "events": [
                {
                    "id": e.id,
                    "description": e.description,
                    "logsource": e.logsource.model_dump(exclude_none=True),
                    "techniques": list(e.techniques),
                    "benign": e.benign,
                    "fields": e.fields,
                }
                for e in corpus.events[:limit]
            ],
        }

    _mount_static(app)
    log.info("api.ready", model=settings.ollama_model, ollama=settings.ollama_host)
    return app


def _best_f1(payload: dict[str, Any]) -> float:
    best = payload.get("best") or {}
    metrics = best.get("evaluation", {}).get("metrics", {}).get("overall", {})
    return float(metrics.get("f1", 0.0))


def _rule_title(payload: dict[str, Any]) -> str | None:
    best = payload.get("best") or {}
    rule = best.get("rule") or {}
    return rule.get("title")


def _mount_static(app: FastAPI) -> None:
    web_dist = Path(ROOT) / "web" / "dist"
    if web_dist.is_dir():
        app.mount("/", StaticFiles(directory=str(web_dist), html=True), name="web")


app = create_app()
