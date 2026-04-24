from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sigforge.storage.db import connect, initialize


@dataclass(frozen=True)
class StoredRun:
    run_id: str
    description: str
    technique: str | None
    status: str
    created_at: datetime
    payload: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "description": self.description,
            "technique": self.technique,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "payload": self.payload,
        }


class RunRepository:
    """Thin DuckDB-backed persistence for generation runs and their payloads."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        initialize(path)

    def save(
        self,
        *,
        description: str,
        technique: str | None,
        status: str,
        payload: dict[str, Any],
    ) -> StoredRun:
        run_id = uuid.uuid4().hex
        created_at = datetime.now(UTC)
        with connect(self._path) as conn:
            conn.execute(
                "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)",
                [run_id, description, technique, status, created_at, json.dumps(payload)],
            )
        return StoredRun(
            run_id=run_id,
            description=description,
            technique=technique,
            status=status,
            created_at=created_at,
            payload=payload,
        )

    def get(self, run_id: str) -> StoredRun | None:
        with connect(self._path) as conn:
            row = conn.execute(
                "SELECT run_id, description, technique, status, created_at, payload "
                "FROM runs WHERE run_id = ?",
                [run_id],
            ).fetchone()
        return _from_row(row) if row else None

    def list(self, limit: int = 50) -> list[StoredRun]:
        with connect(self._path) as conn:
            rows = conn.execute(
                "SELECT run_id, description, technique, status, created_at, payload "
                "FROM runs ORDER BY created_at DESC LIMIT ?",
                [limit],
            ).fetchall()
        return [_from_row(row) for row in rows]


def _from_row(row: tuple[Any, ...]) -> StoredRun:
    return StoredRun(
        run_id=row[0],
        description=row[1],
        technique=row[2],
        status=row[3],
        created_at=row[4],
        payload=json.loads(row[5]),
    )
