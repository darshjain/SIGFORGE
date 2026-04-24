from __future__ import annotations

import pytest

from sigforge.corpus.models import CorpusEvent, LogSource
from sigforge.sigma import ValidationError, compile_rule, matches, parse_rule
from sigforge.sigma.matcher import MatchError, referenced_selection_names

RULE_PS_ENCODED = """
title: Suspicious Encoded PowerShell
id: 11111111-1111-1111-1111-111111111111
description: powershell with -enc flag
logsource:
  product: windows
  category: process_creation
  service: sysmon
detection:
  selection_image:
    Image|endswith: '\\powershell.exe'
  selection_args:
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection_image and selection_args
level: high
tags:
  - attack.execution
  - attack.t1059.001
"""

RULE_LSASS_ACCESS = """
title: Suspicious lsass access
id: 22222222-2222-2222-2222-222222222222
description: high-rights access to lsass from non-defender binary
logsource:
  product: windows
  service: sysmon
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains:
      - '0x1fffff'
      - '0x1410'
  filter_defender:
    SourceImage|contains: 'MsMpEng.exe'
  condition: selection and not filter_defender
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001
"""


def _event_sysmon(fields: dict, category: str = "process_creation") -> CorpusEvent:
    return CorpusEvent(
        id="t",
        description="t",
        logsource=LogSource(product="windows", category=category, service="sysmon"),
        fields=fields,
    )


def test_parse_rule_basic() -> None:
    rule = parse_rule(RULE_PS_ENCODED)
    assert rule.title == "Suspicious Encoded PowerShell"
    assert rule.logsource.product == "windows"
    assert rule.attack_techniques == ["T1059.001"]


def test_parse_rule_missing_condition() -> None:
    bad = """
title: bad
id: 00000000-0000-0000-0000-000000000000
description: d
logsource: {product: windows}
detection:
  selection:
    EventID: 1
"""
    with pytest.raises(ValidationError, match="condition"):
        parse_rule(bad)


def test_parse_rule_unknown_selection_in_condition() -> None:
    bad = """
title: bad
id: 00000000-0000-0000-0000-000000000000
description: d
logsource: {product: windows}
detection:
  selection:
    EventID: 1
  condition: selection and missing_one
"""
    with pytest.raises(ValidationError, match="missing_one"):
        parse_rule(bad)


def test_referenced_selection_names_extracts_wildcards() -> None:
    names = referenced_selection_names("1 of selection_* and not filter")
    assert "selection_*" in names
    assert "filter" in names


def test_matches_logsource_narrowing() -> None:
    rule = parse_rule(RULE_PS_ENCODED)
    linux_event = CorpusEvent(
        id="t",
        description="t",
        logsource=LogSource(product="linux"),
        fields={"Image": "powershell.exe", "CommandLine": " -enc x"},
    )
    assert not matches(rule, linux_event)


def test_matches_positive_and_negative() -> None:
    rule = parse_rule(RULE_PS_ENCODED)
    positive = _event_sysmon(
        {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -nop -w hidden -enc JABz",
        }
    )
    negative = _event_sysmon(
        {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe Get-ADUser -Filter *",
        }
    )
    assert matches(rule, positive) is True
    assert matches(rule, negative) is False


def test_matches_with_filter_block() -> None:
    rule = parse_rule(RULE_LSASS_ACCESS)
    malicious = _event_sysmon(
        {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": "0x1fffff",
            "SourceImage": "C:\\Users\\Public\\procdump.exe",
        },
        category="process_access",
    )
    benign = _event_sysmon(
        {
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": "0x1fffff",
            "SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
        },
        category="process_access",
    )
    assert matches(rule, malicious) is True
    assert matches(rule, benign) is False


def test_modifier_all_requires_every_value() -> None:
    rule = parse_rule(
        """
title: all-values
id: 33333333-3333-3333-3333-333333333333
description: d
logsource: {product: windows, service: sysmon, category: process_creation}
detection:
  selection:
    CommandLine|contains|all:
      - 'whoami'
      - 'net user'
  condition: selection
"""
    )
    both = _event_sysmon({"CommandLine": "cmd /c whoami & net user"})
    only_one = _event_sysmon({"CommandLine": "cmd /c whoami"})
    assert matches(rule, both) is True
    assert matches(rule, only_one) is False


def test_modifier_re_regex() -> None:
    rule = parse_rule(
        """
title: regex
id: 44444444-4444-4444-4444-444444444444
description: d
logsource: {product: windows, service: sysmon, category: process_creation}
detection:
  selection:
    CommandLine|re: '(?:-enc|-encodedcommand)\\s+[A-Za-z0-9+/=]{20,}'
  condition: selection
"""
    )
    positive = _event_sysmon({"CommandLine": "powershell -enc JABzAD0ATgBlAHcALQBPAGIA"})
    negative = _event_sysmon({"CommandLine": "powershell -Command Get-Process"})
    assert matches(rule, positive) is True
    assert matches(rule, negative) is False


def test_condition_one_of_wildcard() -> None:
    rule = parse_rule(
        """
title: quant
id: 55555555-5555-5555-5555-555555555555
description: d
logsource: {product: windows, service: sysmon, category: process_creation}
detection:
  selection_a:
    CommandLine|contains: ' -enc '
  selection_b:
    CommandLine|contains: 'IEX'
  condition: 1 of selection_*
"""
    )
    only_a = _event_sysmon({"CommandLine": "powershell -enc JAB"})
    only_b = _event_sysmon({"CommandLine": "powershell -c IEX 1"})
    neither = _event_sysmon({"CommandLine": "powershell Get-Process"})
    assert matches(rule, only_a) is True
    assert matches(rule, only_b) is True
    assert matches(rule, neither) is False


def test_condition_all_of_them() -> None:
    rule = parse_rule(
        """
title: all-them
id: 66666666-6666-6666-6666-666666666666
description: d
logsource: {product: windows, service: sysmon, category: process_creation}
detection:
  s1:
    EventID: 1
  s2:
    Image|endswith: '\\powershell.exe'
  condition: all of them
"""
    )
    event = _event_sysmon({"EventID": 1, "Image": "C:\\x\\powershell.exe"})
    assert matches(rule, event) is True


def test_unsupported_modifier_raises() -> None:
    rule = parse_rule(
        """
title: bad
id: 77777777-7777-7777-7777-777777777777
description: d
logsource: {product: windows, service: sysmon, category: process_creation}
detection:
  selection:
    CommandLine|mysterymod: 'x'
  condition: selection
"""
    )
    with pytest.raises(MatchError, match="mysterymod"):
        matches(rule, _event_sysmon({"CommandLine": "x"}))


def test_compile_to_splunk_and_lucene() -> None:
    rule = parse_rule(RULE_PS_ENCODED)
    compiled = compile_rule(rule)
    assert "CommandLine" in compiled.splunk
    assert "CommandLine" in compiled.elastic_lucene
    assert compiled.as_dict()["splunk"] == compiled.splunk
