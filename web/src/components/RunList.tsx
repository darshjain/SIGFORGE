import type { RunSummary } from "../api";

type Props = {
  runs: RunSummary[];
  onPick: (id: string) => void;
};

export function RunList({ runs, onPick }: Props) {
  if (!runs.length) return null;
  return (
    <div className="runs">
      <h3>Recent runs</h3>
      <ul>
        {runs.slice(0, 10).map((r) => (
          <li key={r.run_id}>
            <button onClick={() => onPick(r.run_id)}>
              <span className="run-title">{r.title ?? "(untitled)"}</span>
              <span className="run-meta">
                F1 {r.f1.toFixed(2)} · {r.iterations}× · {r.technique ?? "no tech"}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
