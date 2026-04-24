from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from sigforge.attack.models import AttackCatalog
from sigforge.config import settings


@lru_cache(maxsize=4)
def load_attack(path: Path | None = None) -> AttackCatalog:
    target = path or settings.attack_data_path
    if not target.exists():
        raise FileNotFoundError(
            f"ATT&CK catalog not found at {target}. Run `make fetch-attack` to generate it."
        )
    return AttackCatalog.model_validate(json.loads(target.read_text(encoding="utf-8")))
