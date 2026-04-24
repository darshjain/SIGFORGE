from __future__ import annotations

from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from sigforge.sigma.matcher import referenced_selection_names
from sigforge.sigma.models import SigmaRule


class ValidationError(Exception):
    """Raised when a Sigma rule fails shape, schema, or semantic validation."""


def parse_rule(source: str | dict[str, Any]) -> SigmaRule:
    if isinstance(source, str):
        try:
            data = yaml.safe_load(source)
        except yaml.YAMLError as exc:
            raise ValidationError(f"invalid YAML: {exc}") from exc
    else:
        data = source

    if not isinstance(data, dict):
        raise ValidationError("Sigma rule must be a YAML mapping")

    try:
        rule = SigmaRule.model_validate(data)
    except PydanticValidationError as exc:
        raise ValidationError(_pretty(exc)) from exc

    _validate_condition_names(rule)
    return rule


def _pretty(exc: PydanticValidationError) -> str:
    parts = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"])
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def _validate_condition_names(rule: SigmaRule) -> None:
    """Ensure every identifier in the condition refers to a real selection."""
    declared = set(rule.selections.keys())
    missing: set[str] = set()
    for name in referenced_selection_names(rule.condition):
        if name == "them":
            continue
        if name.endswith("*"):
            prefix = name[:-1]
            if not any(d.startswith(prefix) for d in declared):
                missing.add(name)
        elif name not in declared:
            missing.add(name)
    if missing:
        raise ValidationError(f"condition references unknown selections: {sorted(missing)}")
