# Sigforge

**LLM-powered Sigma detection authoring with a first-class evaluation harness.**

Describe a threat in plain English. Sigforge produces a Sigma rule,
compiles it to Splunk SPL and Elastic Lucene, and *measures* it against a
labeled event corpus — precision, recall, and F1 per MITRE ATT&CK
technique. When the numbers miss the bar, a reflection loop feeds the
failures back to the model and retries.

It runs entirely on a local Ollama model. No hosted APIs, no keys.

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

> Built as the technical submission for Deeter Analytics.
> Design rationale and trade-offs live in [ARCHITECTURE.md](ARCHITECTURE.md).
> What Sigforge is — and deliberately is not — lives in [SCOPE.md](SCOPE.md).

---

## Table of contents

- [Why](#why)
- [Quickstart](#quickstart)
- [Try it out manually](#try-it-out-manually)
- [Running with Docker](#running-with-docker)
- [Results](#results)
- [Configuration](#configuration)
- [Project layout](#project-layout)
- [How success is measured](#how-success-is-measured)
- [Testing](#testing)
- [External dependencies](#external-dependencies)
- [Scaling and future design](#scaling-and-future-design)
- [Limitations](#limitations)
- [License](#license)

---

## Why

The hard part of detection engineering is not writing rules. It is knowing
which ones actually work. Sigforge treats every generated rule as a claim
and forces it through an evaluation gate before returning it:

1. **Generate.** A local LLM produces a Sigma rule whose logsource and
   field names are grounded in the evaluation corpus — no hallucinated
   fields.
2. **Compile.** pySigma turns one Sigma rule into Splunk SPL, Elastic
   Lucene, and (extensible) a dozen other SIEM backends.
3. **Evaluate.** An in-process Sigma matcher runs the rule over 55
   hand-curated labeled events covering 18 ATT&CK techniques. We compute
   precision, recall, and F1 — overall and per technique.
4. **Reflect.** If F1 misses the target, the top false positives and
   false negatives (with their raw fields) go back to the model for up
   to three iterations.

Every run persists to DuckDB with the full reflection history, so you
can inspect exactly how the model reasoned from a failure to a fix.

---

## Quickstart

Two commands take a fresh clone to a live UI.

```bash
make bootstrap   # one-time: installs uv, Python + web deps, Ollama,
                 # pulls the default model, snapshots MITRE ATT&CK
make run         # every subsequent run: Ollama + model + web build + API
```

Open **<http://localhost:8000>**. That is it — the compiled React UI is
served from the same origin as the API, so nothing else needs to be
running.

Need the hot-reloading Vite dev server while iterating on the frontend?

```bash
make web   # http://localhost:5173 (proxies /api to :8000)
```

Run the test suite or the gold evaluation anytime:

```bash
make test        # 46 tests, no LLM required
make eval-quick  # smoke-test the pipeline on 3 gold questions
make eval        # full 20-question run, rewrites docs/EVAL_RESULTS.md
```

---

## Try it out manually

A complete walk-through of what to click and what to look for, once
`make run` is up at <http://localhost:8000>.

### 1. Confirm the system is healthy

In the top-right of the page, you should see a **green dot** next to a
line like `gemma3:1b · 55 events · 18 techniques`. Green means Ollama
is reachable and the corpus loaded. If the dot is red, Ollama is not
responding — run `make ollama-start` in another terminal.

From the command line:

```bash
curl -s http://localhost:8000/api/health | jq
```

Expect `"ollama_reachable": true` and `corpus_events: 55`.

### 2. Generate your first rule

On the **Generator** view (the default):

1. Click the **"LSASS credential dump"** example chip under the
   textarea. The description and the `T1003.001` technique fill in.
2. Click **Generate rule**. The button shows *"Generating…"*; the
   first call is the slowest because Ollama warms the model.
3. Within 10–30 seconds the right pane fills in:
   - A rule title and description
   - Five metric tiles: **Precision / Recall / F1 / Iterations /
     Latency**
   - Three tabs: **Sigma YAML**, **Splunk SPL**, **Elastic Lucene** —
     the same rule compiled for each SIEM
   - A **Reflection trace** table — one row per iteration, showing how
     P/R/F1 moved
   - **Event verdicts** — a row of coloured pills, one per corpus
     event: green `tp`, yellow `fp`, red `fn`, grey `tn`. Hover any
     pill to see the techniques on that event

With `gemma3:1b`, `q-lsass-access` is the question that reliably
reaches F1 = 1.00. Other examples will surface weaker numbers —
that is the honest signal, and the point of the evaluator.

### 3. Try your own threat description

Clear the form and describe a threat in your own words, for example:

```text
Detect any process running with SeDebugPrivilege that is not a
signed system binary
```

Leave the technique field blank. Submit and watch the reflection
trace — if the first iteration misses, the model is handed the top
false positives and false negatives and retries.

### 4. Inspect past runs

Scroll the left panel below the form. **Recent runs** lists the last
ten generations with F1, iteration count, and technique. Click any
entry — the right pane re-loads with that run's full payload, rule
YAML, compiled queries, and verdicts. Nothing about a generation is
lost once it is saved to DuckDB.

Query the store directly if you prefer SQL:

```bash
duckdb data/sigforge.duckdb "SELECT description,
  json_extract(payload, '$.best.evaluation.metrics.overall.f1') AS f1,
  created_at FROM runs ORDER BY created_at DESC LIMIT 10;"
```

### 5. See the coverage story

Click **Coverage** in the top nav. You get:

- A headline: *N of 691 ATT&CK techniques represented in the corpus*.
- A **heatmap by tactic** — 14 cells, one per MITRE tactic, shaded by
  how many corpus events exemplify techniques in that tactic.
- A list of every represented technique ID so you can see at a glance
  what the evaluator can score meaningfully today.

This is the surface that grows as the corpus does; it is the honest
coverage map that bounds every F1 number the rest of the system
produces.

### 6. Run the gold evaluation end-to-end

In a second terminal:

```bash
make eval
```

The runner hits the reflection-based generator 20 times, one per gold
question. When it finishes (a few minutes with `gemma3:1b`, longer
with a bigger model), `docs/EVAL_RESULTS.md` is rewritten with the
full per-question table and `evals/results.json` holds the
machine-readable version. These two files are what a reviewer should
read to judge the system's capability with whatever model they pointed
it at.

### 7. (Optional) Swap the model

Want higher F1? Pull a larger model and point Sigforge at it — no code
change needed:

```bash
ollama pull gemma4:e4b
SIGFORGE_OLLAMA_MODEL=gemma4:e4b make run
```

Re-run `make eval` and compare the new `docs/EVAL_RESULTS.md` against
the previous one to see exactly how much the model move bought you.

---

## Running with Docker

The compose stack stands up Ollama, pulls the configured model, and
runs the API (with the compiled web UI served as static files) in one
command:

```bash
docker compose up --build
# http://localhost:8000
```

Override the model with an environment variable:

```bash
SIGFORGE_OLLAMA_MODEL=qwen2.5-coder:7b docker compose up --build
```

---

## Results

The full per-question breakdown is published in
[docs/EVAL_RESULTS.md](docs/EVAL_RESULTS.md) and regenerated on every
`make eval` run. The harness is designed to surface exactly which
techniques the underlying model struggles on — **absolute F1 scales with
model size**, and the committed numbers reflect the default `gemma3:1b`
running on a laptop. Larger models (e.g. `gemma4:e4b`,
`qwen2.5-coder:7b`) typically produce higher F1 with fewer reflection
iterations without any code changes.

---

## Configuration

All settings are environment variables prefixed with `SIGFORGE_`.
Defaults are picked up from `.env.example`; copy it to `.env` to
override.

| Variable                | Default                     | Purpose                       |
| ----------------------- | --------------------------- | ----------------------------- |
| `SIGFORGE_OLLAMA_HOST`  | `http://localhost:11434`    | Ollama endpoint               |
| `SIGFORGE_OLLAMA_MODEL` | `gemma3:1b`                 | Model used for generation     |
| `SIGFORGE_DB_PATH`      | `./data/sigforge.duckdb`    | DuckDB persistence path       |
| `SIGFORGE_LOG_LEVEL`    | `INFO`                      | structlog level               |

The default `gemma3:1b` (~815 MB) keeps bootstrap fast on a laptop. Any
Ollama-compatible model works; the system prompt is model-agnostic.

---

## Project layout

```text
src/sigforge/        Python package (attack, corpus, sigma, evaluator,
                     generator, storage, api)
web/                 React 19 + Vite UI
data/
├── attack/          MITRE ATT&CK Enterprise STIX snapshot (committed)
└── corpus/          Labeled events — editable YAML (committed)
evals/               Gold question set + headless eval runner
tests/               Unit + integration tests
docs/
└── EVAL_RESULTS.md  Generated by `make eval`
```

Everything under `src/` follows the Python `src/` layout so the package
is only importable after install — no accidental top-level shadowing.

---

## How success is measured

The gold set lives at [evals/questions.yaml](evals/questions.yaml): 20
natural-language threat descriptions spanning Windows Sysmon/Security,
Linux auditd, and AWS CloudTrail. For each question the runner:

- Invokes the reflection-based generator.
- Records the best rule's precision, recall, F1.
- Records iterations used and total latency.
- Writes machine-readable results to [evals/results.json](evals/results.json).
- Renders [docs/EVAL_RESULTS.md](docs/EVAL_RESULTS.md) for the repo.

Every commit of results is a full run of the current code against the
current corpus. Nothing is cherry-picked.

---

## Testing

- `make test` runs the 46 unit and integration tests; no LLM required.
- `make typecheck` runs `mypy --strict` across the `sigforge` package.
- `make lint` runs `ruff check` plus a `ruff format --check` pass.
- `make test-cov` produces a branch-coverage report.
- The live-Ollama test
  (`tests/test_generator.py::test_live_ollama_generates_valid_rule`) is
  gated behind `SIGFORGE_RUN_LLM_TESTS=1` so CI stays green without a
  running model.

---

## External dependencies

| Source                      | Purpose                                   | Delivery                            |
| --------------------------- | ----------------------------------------- | ----------------------------------- |
| MITRE ATT&CK Enterprise     | Technique / tactic catalog + coverage     | STIX snapshot committed in-repo     |
| Ollama (local LLM)          | Rule generation                           | Installed by `make bootstrap`       |
| pySigma + Splunk + Elastic  | Compile Sigma → backend query strings     | Python dependencies                 |

No hosted APIs, no credit cards, no data leaves the host.

---

## Scaling and future design

The current design is deliberately narrow. The boundaries make it
straightforward to grow along five axes without rewriting core code —
[ARCHITECTURE.md](ARCHITECTURE.md#scaling-and-future-design) walks
through each in depth.

- **Corpus** — grow from 55 to thousands of events via Atomic Red
  Team, EVTX-ATTACK-SAMPLES, and live CloudTrail; index by technique ×
  platform to surface coverage gaps; replay historical runs on every
  corpus change so metric drift is visible.
- **Generator** — pluggable LLM backends (Anthropic, OpenAI, vLLM)
  behind the same client protocol; ensemble N models and pick the
  best by F1; distill accumulated `(description, validated rule)`
  pairs into a LoRA for the local model; RAG against SigmaHQ for
  automatic few-shot priming.
- **Evaluation** — extend the Sigma matcher to cover `timeframe` and
  count aggregations; run SigmaHQ's hand-written rules through the
  same evaluator as a ceiling baseline; mutation-test the matcher to
  verify it is sensitive.
- **Deployment** — swap Ollama for vLLM / llama.cpp-server when
  throughput matters; lift DuckDB to Postgres for concurrent writes;
  push generation onto a background queue with WebSocket progress;
  Kubernetes or Fly for multi-region, stateless API workers sharing a
  model cache.
- **Integration** — GitHub Action that fails PRs on precision/recall
  regression; one-click push of validated rules into Splunk, Elastic,
  or Panther via their APIs; feedback loop where real SIEM false
  positives become new benign events in the corpus; ATT&CK Navigator
  JSON export for coverage dashboards.
- **Operations** — OpenTelemetry traces across generator → compiler →
  matcher; Prometheus histograms for latency, F1 distribution, and
  compile-failure rate; OIDC auth and per-principal rate limits once
  the API is shared; full provenance (model, prompt hash, seed) on
  every persisted run.

---

## Limitations

- The in-process Sigma matcher implements a useful subset of the
  specification — `timeframe`, count-based aggregations, and
  correlation rules are out of scope. Rules that compile to real SIEM
  backends via pySigma may still express behavior the matcher flags as
  unsupported; this is surfaced as a `MatchError`, never silently
  mis-evaluated.
- The corpus is 55 events. That is enough to produce meaningful
  relative numbers and drive a useful reflection signal, but
  precision / recall should be read as *against this corpus*, not as
  generalized detection quality.
- Generation quality varies sharply with the underlying model. The
  committed numbers in `docs/EVAL_RESULTS.md` use `gemma3:1b`; pulling
  a larger model and re-running `make eval` typically improves F1
  significantly.

See [SCOPE.md](SCOPE.md) for the explicit in-scope / out-of-scope
catalogue.

---

## License

MIT — see [LICENSE](LICENSE).
