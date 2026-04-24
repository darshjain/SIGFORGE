"""Wrap pySigma to compile validated rules to Splunk SPL and Elastic Lucene."""

from __future__ import annotations

from dataclasses import dataclass

import yaml
from sigma.backends.elasticsearch import LuceneBackend  # type: ignore[attr-defined]
from sigma.backends.splunk import SplunkBackend  # type: ignore[attr-defined]
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from sigforge.sigma.models import SigmaRule


class CompileError(Exception):
    """Raised when a rule cannot be compiled to a given backend."""


@dataclass(frozen=True)
class CompiledRule:
    splunk: str
    elastic_lucene: str

    def as_dict(self) -> dict[str, str]:
        return {"splunk": self.splunk, "elastic_lucene": self.elastic_lucene}


_SPLUNK = SplunkBackend()
_LUCENE = LuceneBackend()


def compile_rule(rule: SigmaRule) -> CompiledRule:
    collection = _collection(rule)
    try:
        splunk_queries = _SPLUNK.convert(collection)
        lucene_queries = _LUCENE.convert(collection)
    except SigmaError as exc:
        raise CompileError(str(exc)) from exc
    if not splunk_queries or not lucene_queries:
        raise CompileError("pySigma produced no queries")
    return CompiledRule(
        splunk=_first_query(splunk_queries),
        elastic_lucene=_first_query(lucene_queries),
    )


def _collection(rule: SigmaRule) -> SigmaCollection:
    yaml_text = yaml.safe_dump(rule.model_dump(mode="json", exclude_none=True), sort_keys=False)
    try:
        return SigmaCollection.from_yaml(yaml_text)
    except SigmaError as exc:
        raise CompileError(f"pySigma failed to parse rule: {exc}") from exc


def _first_query(queries: list[str] | list[dict[str, str]]) -> str:
    value = queries[0]
    if isinstance(value, dict):
        return str(next(iter(value.values())))
    return str(value)
