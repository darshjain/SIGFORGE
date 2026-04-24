import { useEffect, useState } from "react";
import { type Coverage, type Health, type RunPayload, type RunSummary, api } from "./api";
import { RequestForm } from "./components/RequestForm";
import { RuleView } from "./components/RuleView";
import { CoverageHeatmap } from "./components/CoverageHeatmap";
import { RunList } from "./components/RunList";

type View = "generator" | "coverage";

export function App() {
  const [view, setView] = useState<View>("generator");
  const [health, setHealth] = useState<Health | null>(null);
  const [result, setResult] = useState<RunPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [coverage, setCoverage] = useState<Coverage | null>(null);

  useEffect(() => {
    api.health().then(setHealth).catch((e) => setError(String(e)));
    api.listRuns().then((r) => setRuns(r.runs)).catch(() => {});
  }, []);

  async function submit(description: string, technique?: string) {
    setBusy(true);
    setError(null);
    try {
      const payload = await api.generate({
        description,
        technique_hint: technique || undefined,
      });
      setResult(payload);
      const listed = await api.listRuns();
      setRuns(listed.runs);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function openView(next: View) {
    setView(next);
    if (next === "coverage" && !coverage) {
      const c = await api.coverage();
      setCoverage(c);
    }
  }

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <span className="brand-mark">⚒</span>
          <span className="brand-name">Sigforge</span>
          <span className="brand-tag">LLM Sigma authoring + evaluation</span>
        </div>
        <nav className="nav">
          <button onClick={() => openView("generator")} className={view === "generator" ? "active" : ""}>
            Generator
          </button>
          <button onClick={() => openView("coverage")} className={view === "coverage" ? "active" : ""}>
            Coverage
          </button>
        </nav>
        <div className="health">
          {health ? (
            <>
              <span className={`dot ${health.ollama_reachable ? "ok" : "bad"}`} />
              {health.model} · {health.corpus_events} events · {health.techniques_in_corpus} techniques
            </>
          ) : (
            <span className="dot" />
          )}
        </div>
      </header>

      {error && <div className="banner error">{error}</div>}

      {view === "generator" && (
        <main className="layout">
          <section className="panel">
            <h2>Describe the threat</h2>
            <RequestForm onSubmit={submit} busy={busy} />
            <RunList
              runs={runs}
              onPick={async (id) => {
                const r = await api.getRun(id);
                setResult((r as any).payload ?? r);
              }}
            />
          </section>
          <section className="panel wide">
            {result ? <RuleView payload={result} /> : <Empty />}
          </section>
        </main>
      )}

      {view === "coverage" && (
        <main className="layout single">
          <section className="panel">
            {coverage ? <CoverageHeatmap coverage={coverage} /> : <p>Loading coverage…</p>}
          </section>
        </main>
      )}
    </div>
  );
}

function Empty() {
  return (
    <div className="empty">
      <h3>No run yet</h3>
      <p>
        Describe a threat on the left — Sigforge will generate a Sigma rule, compile it to Splunk and
        Elastic, and evaluate it against the labeled corpus.
      </p>
    </div>
  );
}
