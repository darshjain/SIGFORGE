import type { Coverage } from "../api";

const TACTIC_ORDER = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];

export function CoverageHeatmap({ coverage }: { coverage: Coverage }) {
  const maxCount = Math.max(1, ...Object.values(coverage.by_tactic));

  return (
    <div className="coverage">
      <h2>MITRE ATT&amp;CK Coverage</h2>
      <div className="coverage-summary">
        <strong>{coverage.total_covered}</strong> of {coverage.total_attack_techniques} techniques
        represented in the corpus · {coverage.coverage_pct.toFixed(2)}% of enterprise coverage
      </div>

      <h3>By tactic</h3>
      <div className="heatmap">
        {TACTIC_ORDER.map((tactic) => {
          const count = coverage.by_tactic[tactic] ?? 0;
          const pct = count / maxCount;
          return (
            <div key={tactic} className="heatmap-cell" style={{ backgroundColor: tintFor(pct) }}>
              <div className="cell-label">{tactic.replace(/-/g, " ")}</div>
              <div className="cell-count">{count}</div>
            </div>
          );
        })}
      </div>

      <h3>Represented techniques</h3>
      <div className="tech-list">
        {coverage.covered_techniques.map((t) => (
          <span key={t} className="tech-pill">
            {t}
          </span>
        ))}
      </div>
    </div>
  );
}

function tintFor(pct: number): string {
  if (pct <= 0) return "rgba(120, 120, 140, 0.15)";
  const alpha = 0.2 + pct * 0.6;
  return `rgba(96, 179, 255, ${alpha.toFixed(2)})`;
}
