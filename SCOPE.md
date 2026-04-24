# Scope

This document is the single source of truth for what Sigforge **is**, what
it **is not**, and where the boundaries sit. It exists so that a reviewer
can decide in one read whether the submission answers the problem they
asked about, and so future contributors know where to push back on
feature requests that do not belong here.

## One-sentence scope

> Sigforge generates, compiles, and empirically evaluates Sigma detection
> rules from natural-language threat descriptions, using a local LLM and
> a labeled event corpus.

Everything in this document flows from that sentence.

---

## Problem it solves

Detection engineering suffers from a feedback gap. A human writes a rule,
the rule goes to a SIEM, weeks later someone notices it fires on benign
traffic (or never fires at all). There is rarely a pre-deployment gate
that answers *"will this rule actually catch the thing it is named after,
and nothing else?"*.

Sigforge closes the gap by making evaluation mandatory. Every generated
rule is scored against a labeled corpus before it can be returned, and
every score is reproducible with a single command.

---

## Target users

- **Detection engineers** who want a scaffold for new rules without
  starting from an empty file.
- **Security reviewers** who want a reproducible way to interrogate
  whether a detection actually matches the threat it claims to.
- **LLM engineers** evaluating local models on structured-output tasks
  with a real, measurable correctness signal.

Not an end-user product for SOC analysts, and not a real-time
alerting pipeline — see *Out of scope* below.

---

## In scope

### Generation

- Natural-language threat descriptions as input.
- Optional MITRE ATT&CK technique hint (e.g. `T1059.001`).
- LLM-driven Sigma rule authoring grounded in the corpus's real field
  shapes.
- Reflection loop that feeds top false positives and false negatives
  (with their raw field values) back to the model for up to three
  iterations.
- Deterministic generation (temperature 0 by default) for reproducible
  runs.

### Compilation

- Sigma YAML → Splunk SPL and Elastic Lucene via `pySigma` and its
  official backend plugins.
- Adding backends is a pyproject dependency change plus a one-line
  registration — no Sigforge code change required.

### Evaluation

- In-process Sigma matcher supporting the common subset of the Sigma
  specification (see `src/sigforge/sigma/matcher.py` for the complete
  list of supported modifiers and condition constructs).
- Logsource narrowing: rules only evaluate against events with a
  matching `product` / `service` / `category`.
- Precision, recall, F1 — overall and per MITRE ATT&CK technique.
- Per-event verdicts (tp / fp / fn / tn) for diagnostic display.
- Gold eval set of 20 natural-language questions across Windows
  Sysmon / Security, Linux auditd, and AWS CloudTrail.

### Platform surface

- FastAPI HTTP API with OpenAPI documentation.
- DuckDB-backed persistence of every generation run (rule YAML, compiled
  backends, per-event verdicts, reflection steps).
- React + Vite web UI for authoring, reviewing, and browsing past runs.
- Docker Compose stack running API + Ollama + auto-pulled model.
- GitHub Actions CI: lint, format, mypy strict, pytest, web typecheck,
  web build.

---

## Out of scope

These are deliberate, not accidental. Adding any of them would dilute
the evaluation story, which is the primary deliverable.

### Not a SIEM

Sigforge produces rules that SIEMs run. It does not ingest live logs,
fire alerts, or manage retention. When a rule is good, it gets copied
into Splunk / Elastic / Panther — those systems already handle the
real-time path better than anything we could build in 72 hours.

### Not a training or fine-tuning pipeline

The corpus is a measurement instrument, not training data. Fine-tuning
on top of it before measuring would make the numbers circular. If the
underlying Ollama model changes, the evaluation numbers change — that
is the intended signal.

### No correlation / stateful rules

The in-process matcher evaluates each rule against each event
independently. Sigma constructs that require state across events —
`timeframe`, `count`, `near` — will raise a `MatchError` rather than
silently produce incorrect metrics. Correlation is a `pySigma` backend
concern, not an evaluator concern.

### No multi-tenant account model

There is one user, one DuckDB file, one model. Authentication, RBAC,
billing, and tenant isolation are explicitly out of scope.

### No hosted LLM fallback

Sigforge runs locally, against Ollama, full stop. The generator module
is abstracted enough to swap providers, but no commercial-API
implementation is shipped — all evaluation numbers in this repo are
reproducible without a credit card.

### No alerting or notification surface

No Slack webhooks, no email, no PagerDuty. If the eval job notices a
regression in CI, that is a GitHub Actions failure, not a Sigforge
feature.

---

## Success criteria

These are how the submission should be judged, in order of importance:

1. **The evaluation gate is real.** Every generated rule that reaches
   the user has passed through the in-process matcher against the
   labeled corpus, and its precision / recall / F1 are visible alongside
   the rule itself. No opaque "looks good" output.
2. **Results are reproducible.** A reviewer cloning the repo can run
   `make bootstrap && make eval` and produce numbers that match the
   committed `docs/EVAL_RESULTS.md` within stochastic-generation noise.
3. **Honest limitations.** The README and this document name what the
   system does not do, so the numbers are read in context instead of
   over-sold.
4. **Code quality signals.** `ruff check` and `mypy --strict` pass on
   every commit; 46 pytest cases gate regressions; CI runs the whole
   lot on every push.
5. **One-command install.** `make bootstrap` takes a fresh checkout to
   a working, self-contained system, including Ollama and the model
   pull — not a paragraph of setup instructions a reviewer has to
   follow.

---

## Assumptions

- The user has a Unix-like host (macOS or Linux) with Homebrew or the
  ability to run the Ollama install script.
- The user can spare ~1 GB of disk for the default `gemma3:1b` model
  (or more for a larger model).
- Python 3.13 and Node 22 are available either system-wide or via
  `uv` / `nvm`.
- The user accepts that evaluation numbers will shift with model
  choice; the system is the deliverable, the model is a dependency.

---

## Changing the scope

If the scope needs to change:

1. Update this document first.
2. Update the success criteria in the README.
3. Only then write code.

Scope changes that expand the system without expanding the evaluation
story should be rejected — the evaluation harness is the point, and
anything that does not make the harness more rigorous is distracting
from it.
