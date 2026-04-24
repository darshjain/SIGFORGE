import { useState } from "react";
import type { RunPayload } from "../api";

type Props = { payload: RunPayload };
type Tab = "yaml" | "splunk" | "elastic";

export function RuleView({ payload }: Props) {
  const { best, steps } = payload;
  const [tab, setTab] = useState<Tab>("yaml");
  const m = best.evaluation.metrics.overall;

  const tabContent = {
    yaml: best.rule_yaml,
    splunk: best.compiled.splunk,
    elastic: best.compiled.elastic_lucene,
  }[tab];

  return (
    <div className="rule-view">
      <div className="rule-header">
        <h2>{best.rule.title}</h2>
        <span className={`badge level-${best.rule.level}`}>{best.rule.level}</span>
      </div>
      <p className="rule-desc">{best.rule.description}</p>

      <div className="metrics">
        <Stat label="Precision" value={m.precision} />
        <Stat label="Recall" value={m.recall} />
        <Stat label="F1" value={m.f1} highlight />
        <Stat label="Iterations" value={steps.length} integer />
        <Stat label="Latency (s)" value={best.latency_seconds} integer />
      </div>

      <div className="tabs">
        {(["yaml", "splunk", "elastic"] as const).map((t) => (
          <button key={t} onClick={() => setTab(t)} className={tab === t ? "active" : ""}>
            {t === "yaml" ? "Sigma YAML" : t === "splunk" ? "Splunk SPL" : "Elastic Lucene"}
          </button>
        ))}
      </div>
      <pre className="code">{tabContent}</pre>

      <h3>Reflection trace</h3>
      <table className="trace">
        <thead>
          <tr>
            <th>#</th>
            <th>Precision</th>
            <th>Recall</th>
            <th>F1</th>
            <th>Error</th>
          </tr>
        </thead>
        <tbody>
          {steps.map((s) => (
            <tr key={s.iteration}>
              <td>{s.iteration}</td>
              <td>{s.precision.toFixed(2)}</td>
              <td>{s.recall.toFixed(2)}</td>
              <td>{s.f1.toFixed(2)}</td>
              <td className="err">{s.error ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h3>Event verdicts</h3>
      <div className="verdicts">
        {best.evaluation.verdicts.map((v) => (
          <span key={v.event_id} className={`pill ${v.outcome}`} title={v.techniques.join(", ") || "benign"}>
            {v.event_id}
          </span>
        ))}
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  integer,
  highlight,
}: {
  label: string;
  value: number;
  integer?: boolean;
  highlight?: boolean;
}) {
  return (
    <div className={`stat ${highlight ? "hl" : ""}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{integer ? value.toFixed(0) : value.toFixed(2)}</div>
    </div>
  );
}
