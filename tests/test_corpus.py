from pathlib import Path

import pytest

from sigforge.corpus import load_corpus
from sigforge.corpus.models import Corpus, CorpusEvent, LogSource


def test_load_corpus_returns_events() -> None:
    corpus = load_corpus()
    assert isinstance(corpus, Corpus)
    assert len(corpus.events) >= 50


def test_corpus_covers_multiple_techniques() -> None:
    corpus = load_corpus()
    techniques = corpus.technique_ids()
    assert len(techniques) >= 15
    for expected in ("T1059.001", "T1003.001", "T1110", "T1098", "T1530"):
        assert any(t.startswith(expected) or t == expected for t in techniques), expected


def test_corpus_includes_benign_negatives() -> None:
    corpus = load_corpus()
    benign = [e for e in corpus.events if e.benign]
    assert len(benign) >= 8
    assert all(not e.techniques for e in benign)


def test_event_logsource_matching() -> None:
    ev = CorpusEvent(
        id="x",
        description="d",
        logsource=LogSource(product="windows", category="process_creation", service="sysmon"),
        fields={"EventID": 1},
    )
    assert LogSource(product="windows").matches(ev.logsource)
    assert LogSource(product="windows", category="process_creation").matches(ev.logsource)
    assert not LogSource(product="linux").matches(ev.logsource)
    assert not LogSource(category="network_connection").matches(ev.logsource)


def test_by_technique_returns_parent_and_subtechniques() -> None:
    corpus = load_corpus()
    shells = corpus.by_technique("T1059")
    ids = {e.technique for e in shells}
    assert "T1059.001" in ids or "T1059.003" in ids


def test_technique_format_rejects_bad_values() -> None:
    with pytest.raises(ValueError, match="malformed"):
        CorpusEvent(
            id="x",
            description="d",
            logsource=LogSource(product="windows"),
            techniques=["malformed"],
        )


def test_for_logsource_filters() -> None:
    corpus = load_corpus()
    cloudtrail = corpus.for_logsource(LogSource(product="aws", service="cloudtrail"))
    assert cloudtrail
    assert all(e.logsource.product == "aws" for e in cloudtrail)


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_corpus(tmp_path / "missing.yaml")
