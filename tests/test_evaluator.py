from sigforge.corpus import load_corpus
from sigforge.evaluator import aggregate, evaluate
from sigforge.sigma import parse_rule

RULE_PS_ENCODED = """
title: PowerShell Encoded Command
id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa
description: d
logsource:
  product: windows
  service: sysmon
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
      - ' -encodedcommand '
      - ' -Enc '
      - '-nop -w hidden -enc'
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
level: high
"""

RULE_LSASS = """
title: LSASS access by non-defender
id: bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb
description: d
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
tags:
  - attack.credential_access
  - attack.t1003.001
level: critical
"""


def test_evaluate_powershell_rule_against_corpus() -> None:
    rule = parse_rule(RULE_PS_ENCODED)
    result = evaluate(rule, load_corpus())
    assert result.rule_id == rule.id
    m = result.metrics.overall
    assert m.true_positive >= 1
    assert m.false_positive == 0, result.metrics.as_dict()


def test_evaluate_lsass_rule_excludes_defender() -> None:
    rule = parse_rule(RULE_LSASS)
    result = evaluate(rule, load_corpus())
    fired_on_benign = [v for v in result.verdicts if v.predicted and v.benign]
    assert fired_on_benign == [], [v.event_id for v in fired_on_benign]


def test_aggregate_sanity() -> None:
    verdicts = [
        (True, True, "T1059.001"),
        (True, True, "T1059.001"),
        (False, True, "T1059.001"),
        (True, False, None),
        (False, False, None),
    ]
    agg = aggregate(verdicts)
    m = agg.overall
    assert m.true_positive == 2
    assert m.false_negative == 1
    assert m.false_positive == 1
    assert m.true_negative == 1
    assert abs(m.precision - 2 / 3) < 1e-6
    assert abs(m.recall - 2 / 3) < 1e-6
    assert abs(m.f1 - 2 / 3) < 1e-6


def test_aggregate_per_technique() -> None:
    verdicts = [
        (True, True, "T1059.001"),
        (False, True, "T1003.001"),
        (True, False, None),
    ]
    agg = aggregate(verdicts)
    assert "T1059.001" in agg.by_technique
    assert "T1003.001" in agg.by_technique
    assert agg.by_technique["T1059.001"].recall == 1.0
    assert agg.by_technique["T1003.001"].recall == 0.0


def test_target_scoping_subtechnique_parent() -> None:
    # Rule tagged T1059 (parent) should count T1059.001 events as positives.
    rule = parse_rule(RULE_PS_ENCODED.replace("attack.t1059.001", "attack.t1059"))
    assert "T1059" in rule.attack_techniques
    result = evaluate(rule, load_corpus())
    # We still expect at least one TP since the parent tag scopes up.
    assert result.metrics.overall.true_positive >= 1
