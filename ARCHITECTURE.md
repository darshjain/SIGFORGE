# Architecture

How Sigforge is wired together, and *why* each piece is the way it is.
For the explicit list of what the system does and does not do, see
[SCOPE.md](SCOPE.md).

## Table of contents

- [One-line model](#one-line-model)
- [Why this architecture](#why-this-architecture)
- [Package layout](#package-layout)
- [Data flow for one generation request](#data-flow-for-one-generation-request)
- [The Sigma matcher](#the-sigma-matcher)
- [Evaluation corpus](#evaluation-corpus)
- [Reflection loop](#reflection-loop)
- [Persistence](#persistence)
- [External dependencies](#external-dependencies)
- [Scaling and future design](#scaling-and-future-design)

---

## One-line model

```text
  threat description  ──►  LLM  ──►  Sigma rule  ──►  { Splunk SPL, Elastic Lucene }
                                           │
                                           ▼
                        labeled corpus + in-process Sigma matcher
                                           │
                                           ▼
                 precision / recall / F1  ──►  reflection feedback
                                                      │
                                                      ▼
                                          (iterate up to 3 times)
```

Every output is verifiable. Every iteration is driven by numbers the
system computes itself — not heuristics, not human judgment calls.

---

## Why this architecture

The brief specifically asked about **how the candidate thinks about
success criteria**. Most LLM-authoring tools produce output and ask you
to trust it. Sigforge flips that: the generator is cheap and
replaceable, but the evaluator — the part that decides *"is this rule
any good?"* — is the main deliverable. A rule without metrics is an
opinion. A rule with measured precision and recall against a labeled
corpus is a claim.

Secondary decisions follow from that single premise:

- **Local LLM via Ollama** rather than a hosted API, so the evaluation
  story is reproducible by anyone with a laptop and not gated behind a
  billing relationship.
- **Sigma** as the rule format — it is the de-facto open standard and
  `pySigma` compiles one Sigma rule to Splunk, Elastic, Panther,
  Chronicle, and a dozen other backends. Portability comes for free.
- **DuckDB** as the persistence layer: zero-infra, embedded,
  analytical, ships in the repo as a single file.
- **In-process Sigma matcher** — `pySigma` only *compiles* rules; it
  does not evaluate them against events. A ~300-line interpreter for
  the detection grammar lets us run thousands of rule/event pairs per
  second without standing up a real Splunk or Elastic cluster.

---

## Package layout

```text
src/sigforge/
├── attack/         MITRE ATT&CK catalog (STIX distiller + Pydantic models)
├── corpus/         Labeled event corpus loader (YAML → Pydantic)
├── sigma/
│   ├── models.py       SigmaRule / SigmaLogSource (Pydantic)
│   ├── validator.py    YAML → SigmaRule (schema + condition-name checks)
│   ├── matcher.py      In-memory interpreter (logsource + modifiers + condition)
│   └── compiler.py     pySigma wrapper → Splunk + Elastic Lucene
├── evaluator/
│   ├── runner.py       Execute a rule over the corpus, produce per-event verdicts
│   └── metrics.py      Precision / recall / F1, aggregated overall + per technique
├── generator/
│   ├── client.py       OllamaClient (chat API, JSON-format hint)
│   ├── prompts.py      System + user prompts; grounds the model in corpus fields
│   ├── schema.py       JSON schema advertised to the LLM
│   ├── generator.py    Single-shot: prompt → JSON → SigmaRule → compile → evaluate
│   └── reflection.py   Multi-shot loop driven by evaluator feedback
├── storage/
│   ├── db.py           DuckDB connection + schema
│   └── repository.py   RunRepository — CRUD for stored runs
├── api/
│   ├── app.py          FastAPI app; endpoints + static mount of web/dist
│   └── schemas.py      Request / response Pydantic models
├── config.py       pydantic-settings (env-driven)
└── logging.py      structlog configuration

web/                React 19 + Vite UI (request form, rule view, coverage)
evals/              Gold question set + headless eval runner
data/
├── attack/         MITRE ATT&CK Enterprise v1.0 STIX snapshot (committed)
└── corpus/         Labeled events (committed)
```

---

## Data flow for one generation request

1. **API receives** `POST /api/generate` with `{ description, technique_hint }`.
2. The generator builds a **system prompt** that bundles the supported
   Sigma subset with a `FIELD_SHAPES` block listing the fields each
   logsource uses in the corpus, so the LLM cannot hallucinate field
   names that will never match.
3. Ollama returns JSON; Pydantic validates it into a `SigmaRule` and
   cross-checks that every name in `detection.condition` resolves to a
   declared selection (including wildcard patterns like `selection_*`).
4. `pySigma` compiles the rule to **Splunk SPL** and **Elastic Lucene**.
5. The **in-memory matcher** runs the rule over all events in the
   corpus whose logsource matches the rule's logsource, producing a
   boolean verdict per event.
6. Verdicts are joined with ground-truth labels to compute **precision,
   recall, F1** (overall and per technique), plus per-event
   `tp` / `fp` / `fn` / `tn`.
7. If F1 < target and iterations remain, the reflection loop builds a
   feedback message that embeds the previous rule's YAML and the raw
   field values of the top few FPs and FNs, then calls the generator
   again.
8. The best-by-F1 result of all iterations is persisted as a JSON blob
   in DuckDB and returned.

---

## The Sigma matcher

`pySigma` is a compiler, not an interpreter. To avoid running a real
Splunk or Elastic just to evaluate a rule,
`src/sigforge/sigma/matcher.py` implements the detection-block subset
needed for meaningful evaluation:

- **Logsource narrowing** — the rule's `product` / `service` / `category`
  must be a supertype of the event's logsource.
- **Selection evaluation** — each named selection is a map of
  `field[|modifier...]: value-or-list`. Within a selection, keys AND;
  within a key's value list, values OR. Implemented modifiers:
  `contains`, `startswith`, `endswith`, `re`, `all`, `cased`, `gt`,
  `gte`, `lt`, `lte`, `windash`, `exists`.
- **Wildcards** — `*` and `?` in default values use `fnmatch` semantics.
- **Condition grammar** — a small recursive-descent parser supports
  `and` / `or` / `not`, parentheses, `1 of X*`, `all of X*`, and `them`.

Nothing about the detection block is interpreted via string matching on
raw YAML. The matcher works on structured selections and an
AST-flavored condition expression, which means it fails loud
(`MatchError`) when a rule uses a construct it does not support —
never silently mis-evaluates.

---

## Evaluation corpus

`data/corpus/events.yaml` contains 55 hand-curated events spanning 18
MITRE ATT&CK techniques across four log shapes:

- `windows / sysmon` — process_creation, process_access,
  network_connection, create_remote_thread
- `windows / security` — EventID 4624, 4625, 4720
- `linux / auditd` — process_creation, file_event
- `aws / cloudtrail` — iam, s3, ec2, sts

Each event is labeled with one *or more* ATT&CK techniques when it
legitimately exemplifies several (for example, WMI-spawned encoded
PowerShell is both T1047 and T1059.001). Benign events carry
`benign: true` with no technique labels and function as false-positive
traps.

The corpus is small by design. It is meant to be readable in one
sitting so a reviewer can tell at a glance whether a rule's firing
makes sense. Quality, not quantity, is the goal — each event includes
realistic command lines, CloudTrail parameters, or auth fields that
force the rule to match on meaningful signal rather than keywords.

---

## Reflection loop

Simple but deliberately designed:

1. Call the generator.
2. Evaluate the output rule against the corpus.
3. If F1 ≥ `target_f1` (default 0.85), stop — target hit.
4. If iterations remain and F1 improved by more than
   `plateau_threshold` (default 0.02), build a feedback message that
   embeds the previous rule's YAML plus the top-N false positives and
   false negatives with their raw event fields. Pass to the next
   generation call.
5. Otherwise stop (plateau) and return the best attempt by F1.

Two safety rails prevent wasted compute: a hard cap of three
iterations, and early-exit on a plateau. The reflection loop always
returns the best-F1 attempt seen, even if no attempt hit target — the
caller can read `steps[-1].f1` to learn how good the run actually got.

---

## Persistence

A single DuckDB file (`data/sigforge.duckdb` by default) stores one
`runs` table: `run_id`, `description`, `technique`, `status`,
`created_at`, plus the full reflective run payload as a JSON column.
This keeps the schema trivial and makes the entire generation history
queryable with plain SQL:

```sql
SELECT AVG(json_extract(payload, '$.best.evaluation.metrics.overall.f1'))
FROM runs
GROUP BY technique;
```

---

## External dependencies

Declared upfront per the submission brief.

- **MITRE ATT&CK Enterprise v1.0** — STIX snapshot fetched once by
  `make fetch-attack`, committed at `data/attack/enterprise.json` so
  the repo runs without network.
- **Ollama** — local LLM server. Default model `gemma3:1b` (~815 MB).
  Larger models such as `gemma4:e4b` or `qwen2.5-coder:7b` typically
  produce higher F1 with fewer reflection iterations; swap via
  `SIGFORGE_OLLAMA_MODEL`.
- **pySigma + backends** — rule compilation.
  `pysigma-backend-splunk` produces SPL;
  `pysigma-backend-elasticsearch` produces Lucene.

Nothing else requires network or a paid service.

---

## Scaling and future design

The current architecture is deliberately narrow so the evaluation story
is unambiguous. The same boundaries make it straightforward to grow
along five axes without rewriting core code.

### Scaling the corpus

- **Grow to thousands of events.** Import from Atomic Red Team,
  EVTX-ATTACK-SAMPLES, and public CloudTrail samples; keep each event's
  labeling human-reviewed so the signal stays clean.
- **Stratify coverage.** Index events by technique × platform × data
  source and surface gaps in the ATT&CK matrix UI so corpus growth is
  evidence-driven, not ad hoc.
- **Continuous corpus CI.** When the corpus changes, replay all
  historical runs and show per-technique F1 deltas — the corpus becomes
  an asset with its own changelog.
- **Synthetic augmentation.** Use the LLM itself to propose edge-case
  events (e.g. unusual PowerShell encodings), then require a human to
  accept each before it enters the corpus.

### Scaling the generator

- **Pluggable LLM backends.** `OllamaClient` already implements a small
  protocol; adding `AnthropicClient`, `OpenAIClient`, or `VLLMClient` is
  a file-per-backend with no change to `generate()`.
- **Ensemble generation.** Run N models in parallel, evaluate every
  candidate, return the argmax by F1. The scoring pipeline is the
  natural tiebreaker.
- **Fine-tuning on accumulated runs.** Every `(description, validated
  rule)` pair in DuckDB is a training example; a nightly job can
  distill them into a LoRA for the local model.
- **RAG on SigmaHQ.** Retrieve the k nearest existing rules for the
  requested technique and inject as few-shot examples. Lifts small-model
  quality materially without retraining.

### Scaling evaluation

- **Expand the matcher.** Implement `timeframe` / correlation / count
  aggregations so the evaluator can score more of the Sigma surface
  area. Each feature lands behind a test that provably rejects the
  construct today.
- **SigmaHQ ceiling baseline.** Run the hand-written SigmaHQ rule for
  each technique through the same evaluator; every LLM number then
  carries an implicit "vs. human-authored" delta.
- **Mutation testing.** Automatically perturb good rules and verify F1
  degrades. Rules whose F1 *doesn't* degrade expose gaps in the corpus
  or the matcher — a dual signal for free.
- **Property-based tests** on the condition parser (`hypothesis`) to
  pin down behavior on generated pathological expressions.

### Scaling deployment

- **Trade Ollama for a throughput engine.** `vLLM` or
  `llama.cpp-server` behind a small load balancer serves batched
  inference; the generator is unchanged because the client abstraction
  hides the transport.
- **Swap DuckDB for Postgres** when concurrent writes matter. The
  single-column JSON schema ports directly; the repository layer is
  the only code that changes.
- **Horizontal scale.** The API is stateless (DuckDB/Postgres holds
  all state); put it behind Kubernetes or Fly.io with a pool of
  GPU-backed inference workers sharing a model cache volume.
- **Background queue.** Move generation onto a Celery/Redis queue with
  WebSocket push for live iteration progress; the UI already models the
  reflection steps as discrete events.

### Scaling integration

- **Detection-as-code CI.** A GitHub Action runs the corpus eval
  against PRs to a SigmaHQ-style rule repo; regressions in precision or
  recall fail the check before a merge.
- **Live-push connectors.** One-click export of a validated rule into
  Splunk, Elastic, or Panther via each vendor's API — the compiled
  query string is already in hand.
- **Feedback loop from production.** False-positive reports from the
  deployed SIEM flow back as new benign events in the corpus,
  tightening the evaluator against real-world drift.
- **MITRE ATT&CK Navigator export.** Render corpus + generated rules
  as a Navigator JSON so detection coverage is visualized in a format
  every blue team already uses.

### Observability and operations

- **OpenTelemetry traces** spanning generator → compiler → matcher
  with rule payloads as exemplars, so slow iterations can be attributed
  to a specific model or backend.
- **Prometheus metrics.** Export generation latency histograms, F1
  distribution by technique, iteration counts, and backend-compile
  failure rate; alert on sustained F1 drift.
- **Auth and rate limiting** once the API is multi-user — OIDC at the
  ingress, per-principal quotas on `/api/generate`.
- **Provenance trail.** Record model name, prompt hash, temperature,
  and seed alongside every persisted run so results are bit-for-bit
  reproducible.
