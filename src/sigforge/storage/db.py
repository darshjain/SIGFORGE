from __future__ import annotations

from pathlib import Path

import duckdb

from sigforge.config import settings

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id       TEXT PRIMARY KEY,
    description  TEXT NOT NULL,
    technique    TEXT,
    status       TEXT NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    payload      JSON NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at);
CREATE INDEX IF NOT EXISTS idx_runs_technique  ON runs(technique);
"""


def connect(path: Path | None = None) -> duckdb.DuckDBPyConnection:
    target = path or settings.db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(str(target))


def initialize(path: Path | None = None) -> None:
    conn = connect(path)
    try:
        conn.execute(_SCHEMA)
    finally:
        conn.close()
