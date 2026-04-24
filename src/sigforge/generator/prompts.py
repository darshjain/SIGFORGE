"""Prompt construction for the Sigma rule generator.

The system prompt teaches the model the minimal Sigma subset Sigforge
supports and lists the logsource/field shapes that exist in the
evaluation corpus. Grounding the model on real corpus shapes keeps it
from hallucinating field names that the evaluator cannot match.
"""

from __future__ import annotations

from collections import defaultdict

from sigforge.corpus import Corpus, load_corpus
from sigforge.corpus.models import LogSource

SYSTEM_PROMPT = """You are an expert SIEM detection engineer specializing in authoring Sigma rules.

Given a natural-language threat description, produce exactly ONE Sigma rule as JSON.

OUTPUT CONTRACT — the JSON object MUST have EXACTLY these top-level keys and shapes:

{
  "title": "<short name, 3-120 chars>",
  "id":    "<UUID v4>",
  "description": "<one-sentence rationale>",
  "status": "experimental",
  "level": "<informational|low|medium|high|critical>",
  "logsource": { "product": "<...>", "service": "<optional>", "category": "<optional>" },
  "detection": {
    "<selection_name>": { "<field>|<modifier?>": "<value or list>" },
    "<optional_filter_name>": { "<field>|<modifier?>": "<value>" },
    "condition": "<expression referencing selections>"
  },
  "tags": ["attack.<tactic>", "attack.t<NNNN>" or "attack.t<NNNN>.<SSS>", ...],
  "falsepositives": ["<string>", ...]
}

EXAMPLE OUTPUT for the threat "procdump-style full-rights access to lsass.exe":

{
  "title": "Suspicious LSASS Memory Access",
  "id": "7c2a9a14-4fb4-4f17-9c51-8e2e8e3b9aa9",
  "description": "High-rights access to lsass by a non-defender binary = credential dumping.",
  "status": "experimental",
  "level": "critical",
  "logsource": { "product": "windows", "service": "sysmon", "category": "process_access" },
  "detection": {
    "selection": {
      "TargetImage|endswith": "\\\\lsass.exe",
      "GrantedAccess|contains": ["0x1fffff", "0x1410", "0x1438"]
    },
    "filter_defender": {
      "SourceImage|contains": "MsMpEng.exe"
    },
    "condition": "selection and not filter_defender"
  },
  "tags": ["attack.credential_access", "attack.t1003.001"],
  "falsepositives": ["Antivirus or EDR scanning lsass memory as part of normal operations"]
}

HARD RULES:

1. Output ONLY JSON. No prose, no markdown, no code fences, no trailing commentary.
2. Include EVERY top-level key shown above; keys missing = rejected rule.
3. `detection` is FLAT: selection blocks sit directly under detection, alongside `condition`.
   Do NOT nest another object between detection and the selection.
4. Use ONLY field names listed in the FIELD_SHAPES block below for your chosen logsource.
5. `tags` MUST contain at least one `attack.t<NNNN>` or `attack.t<NNNN>.<SSS>` technique tag.
6. Use Sigma field modifiers where useful: |contains, |endswith, |startswith, |re, |all.
7. `condition` MUST reference every declared selection (with and/or/not); wildcards like
   `1 of selection_*` and `all of them` are allowed.
8. Emit a `filter_*` block combined as `and not filter_*` when you need to suppress a
   known-benign variant of the threat.
"""


def build_system_prompt(corpus: Corpus | None = None) -> str:
    corpus = corpus or load_corpus()
    return SYSTEM_PROMPT + "\n\n" + _field_shapes_block(corpus)


def build_user_prompt(
    description: str,
    technique_hint: str | None = None,
    feedback: str | None = None,
) -> str:
    lines = ["THREAT DESCRIPTION:", description.strip()]
    if technique_hint:
        lines += ["", f"SUGGESTED ATT&CK TECHNIQUE: {technique_hint}"]
    if feedback:
        lines += [
            "",
            "PRIOR ATTEMPT FEEDBACK (fix these issues in the next rule):",
            feedback.strip(),
        ]
    lines += ["", "Produce ONE Sigma rule as JSON."]
    return "\n".join(lines)


def _field_shapes_block(corpus: Corpus) -> str:
    by_key: dict[tuple[str | None, str | None, str | None], set[str]] = defaultdict(set)
    examples: dict[tuple[str | None, str | None, str | None], str] = {}
    for event in corpus.events:
        key = (event.logsource.product, event.logsource.service, event.logsource.category)
        by_key[key].update(_flatten(event.fields).keys())
        examples.setdefault(key, event.description)

    lines = ["FIELD_SHAPES (use only these field names per logsource):"]
    for (product, service, category), fields in sorted(by_key.items(), key=lambda kv: str(kv[0])):
        header = f"- logsource: product={product or '-'}"
        if service:
            header += f", service={service}"
        if category:
            header += f", category={category}"
        lines.append(header)
        lines.append(f"  example: {examples[(product, service, category)]}")
        lines.append("  fields: " + ", ".join(sorted(fields)))
    return "\n".join(lines)


def _flatten(fields: dict[str, object], prefix: str = "") -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in fields.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, path + "."))
        else:
            out[path] = value
    return out


def available_logsources(corpus: Corpus | None = None) -> list[LogSource]:
    corpus = corpus or load_corpus()
    seen: set[tuple[str | None, str | None, str | None]] = set()
    result: list[LogSource] = []
    for event in corpus.events:
        key = (event.logsource.product, event.logsource.service, event.logsource.category)
        if key in seen:
            continue
        seen.add(key)
        result.append(event.logsource)
    return result
