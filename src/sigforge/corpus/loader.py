from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from sigforge.config import settings
from sigforge.corpus.models import Corpus


@lru_cache(maxsize=4)
def load_corpus(path: Path | None = None) -> Corpus:
    target = path or settings.corpus_path
    if not target.exists():
        raise FileNotFoundError(f"Corpus not found at {target}")
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    return Corpus.model_validate(raw)
