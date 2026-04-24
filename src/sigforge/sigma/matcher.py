"""In-memory Sigma rule matcher.

Implements enough of the Sigma spec to evaluate rules over labeled corpus
events during authoring: logsource narrowing, selection blocks with the
common field modifiers, and the condition expression (and/or/not,
`1 of X*`, `all of X*`, `them`, parentheses).
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sigforge.corpus.models import CorpusEvent, LogSource
from sigforge.sigma.models import SigmaRule

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\*?")
_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_]*\*?|\S)")

_SUPPORTED_MODIFIERS = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "re",
        "all",
        "cased",
        "gt",
        "gte",
        "lt",
        "lte",
        "windash",
        "exists",
    }
)


class MatchError(Exception):
    """Raised when a Sigma rule cannot be evaluated due to unsupported syntax."""


@dataclass(frozen=True)
class FieldSpec:
    field: str
    modifiers: tuple[str, ...]

    @property
    def case_sensitive(self) -> bool:
        return "cased" in self.modifiers

    @property
    def require_all(self) -> bool:
        return "all" in self.modifiers


def matches(rule: SigmaRule, event: CorpusEvent) -> bool:
    rule_logsource = LogSource(
        product=rule.logsource.product,
        category=rule.logsource.category,
        service=rule.logsource.service,
    )
    if not rule_logsource.matches(event.logsource):
        return False

    results = {name: _eval_selection(block, event) for name, block in rule.selections.items()}
    return _eval_condition(rule.condition, results)


def referenced_selection_names(condition: str) -> set[str]:
    names: set[str] = set()
    for token in _tokenize(condition):
        if token in {"and", "or", "not", "of", "1", "all"}:
            continue
        if token in {"(", ")"}:
            continue
        if token.endswith("*") or _IDENT_RE.fullmatch(token):
            names.add(token)
    return names


# ---------------------------------------------------------------------------
# Selection evaluation
# ---------------------------------------------------------------------------


def _eval_selection(block: Any, event: CorpusEvent) -> bool:
    if isinstance(block, list):
        return any(_eval_selection(item, event) for item in block)
    if not isinstance(block, dict):
        raise MatchError(f"selection must be mapping or list, got {type(block).__name__}")
    return all(_eval_field(k, v, event) for k, v in block.items())


def _eval_field(key: str, expected: Any, event: CorpusEvent) -> bool:
    spec = _parse_field_spec(key)
    actual = _resolve_field(event.fields, spec.field)
    if "exists" in spec.modifiers:
        return bool(expected) == (actual is not None)
    if actual is None:
        return False
    return _field_matches(actual, expected, spec)


def _parse_field_spec(key: str) -> FieldSpec:
    parts = key.split("|")
    field = parts[0]
    modifiers: list[str] = []
    for mod in parts[1:]:
        if mod not in _SUPPORTED_MODIFIERS:
            raise MatchError(f"unsupported field modifier: |{mod}")
        modifiers.append(mod)
    return FieldSpec(field=field, modifiers=tuple(modifiers))


def _resolve_field(fields: dict[str, Any], path: str) -> Any:
    if path in fields:
        return fields[path]
    current: Any = fields
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _field_matches(actual: Any, expected: Any, spec: FieldSpec) -> bool:
    candidates = expected if isinstance(expected, list) else [expected]
    actuals = actual if isinstance(actual, list) else [actual]
    reducer = all if spec.require_all else any

    def one_match(candidate: Any) -> bool:
        return any(_scalar_matches(a, candidate, spec) for a in actuals)

    return reducer(one_match(c) for c in candidates)


def _scalar_matches(actual: Any, candidate: Any, spec: FieldSpec) -> bool:
    mods = set(spec.modifiers)
    if mods & {"gt", "gte", "lt", "lte"}:
        return _numeric_compare(actual, candidate, mods)
    a_str, c_str = _stringify(actual), _stringify(candidate)
    if not spec.case_sensitive:
        a_str, c_str = a_str.lower(), c_str.lower()
    return _string_matches(a_str, c_str, mods, spec.case_sensitive)


def _string_matches(a_str: str, c_str: str, mods: set[str], case_sensitive: bool) -> bool:  # noqa: PLR0911
    if "re" in mods:
        flags = 0 if case_sensitive else re.IGNORECASE
        return re.search(c_str, a_str, flags=flags) is not None
    if "contains" in mods:
        return c_str in a_str
    if "startswith" in mods:
        return a_str.startswith(c_str)
    if "endswith" in mods:
        return a_str.endswith(c_str)
    if "windash" in mods:
        slash = c_str.replace("-", "/", 1) if c_str.startswith("-") else c_str
        dash = c_str.replace("/", "-", 1) if c_str.startswith("/") else c_str
        return a_str in {c_str, slash, dash}
    if any(ch in c_str for ch in "*?"):
        return fnmatch.fnmatchcase(a_str, c_str)
    return a_str == c_str


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _numeric_compare(actual: Any, candidate: Any, modifiers: set[str]) -> bool:
    try:
        a = float(actual)
        c = float(candidate)
    except (TypeError, ValueError):
        return False
    if "gt" in modifiers:
        return a > c
    if "gte" in modifiers:
        return a >= c
    if "lt" in modifiers:
        return a < c
    if "lte" in modifiers:
        return a <= c
    return False


# ---------------------------------------------------------------------------
# Condition expression
# ---------------------------------------------------------------------------


def _tokenize(expression: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = expression.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise MatchError(f"cannot tokenize near: {text[pos : pos + 20]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def _eval_condition(expression: str, selections: dict[str, bool]) -> bool:
    tokens = _tokenize(expression)
    parser = _Parser(tokens, selections)
    result = parser.parse_or()
    if parser.pos != len(tokens):
        raise MatchError(f"unexpected trailing tokens: {tokens[parser.pos :]}")
    return result


class _Parser:
    def __init__(self, tokens: list[str], selections: dict[str, bool]) -> None:
        self.tokens = tokens
        self.selections = selections
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> str:
        if self.pos >= len(self.tokens):
            raise MatchError("unexpected end of condition")
        tok = self.tokens[self.pos]
        if expected is not None and tok != expected:
            raise MatchError(f"expected {expected!r}, got {tok!r}")
        self.pos += 1
        return tok

    def parse_or(self) -> bool:
        left = self.parse_and()
        while self._peek() == "or":
            self._consume("or")
            right = self.parse_and()
            left = left or right
        return left

    def parse_and(self) -> bool:
        left = self.parse_not()
        while self._peek() == "and":
            self._consume("and")
            right = self.parse_not()
            left = left and right
        return left

    def parse_not(self) -> bool:
        if self._peek() == "not":
            self._consume("not")
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise MatchError("unexpected end of condition")
        if tok == "(":
            self._consume("(")
            value = self.parse_or()
            self._consume(")")
            return value
        if tok in {"1", "all"}:
            return self.parse_quantifier()
        name = self._consume()
        return self._resolve_name(name)

    def parse_quantifier(self) -> bool:
        head = self._consume()
        self._consume("of")
        pattern_tok = self._consume()
        matching = self._selections_matching(pattern_tok)
        if not matching:
            raise MatchError(f"quantifier matched no selections: {pattern_tok!r}")
        values = [self.selections[name] for name in matching]
        return all(values) if head == "all" else any(values)

    def _resolve_name(self, token: str) -> bool:
        if token == "them":
            return any(self.selections.values())
        if token.endswith("*"):
            matching = self._selections_matching(token)
            if not matching:
                raise MatchError(f"no selections match pattern {token!r}")
            return any(self.selections[n] for n in matching)
        if token not in self.selections:
            raise MatchError(f"unknown selection: {token!r}")
        return self.selections[token]

    def _selections_matching(self, pattern: str) -> Iterable[str]:
        if pattern == "them":
            return list(self.selections.keys())
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return [n for n in self.selections if n.startswith(prefix)]
        return [pattern] if pattern in self.selections else []
