export type GenerateRequest = {
  description: string;
  technique_hint?: string;
  target_f1?: number;
  max_iterations?: number;
};

export type Metrics = {
  precision: number;
  recall: number;
  f1: number;
  support: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
};

export type Verdict = {
  event_id: string;
  techniques: string[];
  benign: boolean;
  predicted: boolean;
  actual_positive: boolean;
  outcome: "tp" | "fp" | "fn" | "tn";
};

export type ReflectionStep = {
  iteration: number;
  precision: number;
  recall: number;
  f1: number;
  feedback: string;
  error: string | null;
};

export type RunPayload = {
  run_id: string;
  best: {
    rule: {
      title: string;
      id: string;
      description: string;
      level: string;
      tags: string[];
    };
    rule_yaml: string;
    compiled: { splunk: string; elastic_lucene: string };
    evaluation: {
      rule_id: string;
      target_techniques: string[];
      metrics: { overall: Metrics; by_technique: Record<string, Metrics> };
      verdicts: Verdict[];
    };
    latency_seconds: number;
  };
  steps: ReflectionStep[];
};

export type RunSummary = {
  run_id: string;
  description: string;
  technique: string | null;
  created_at: string;
  f1: number;
  iterations: number;
  title: string | null;
};

export type Coverage = {
  covered_techniques: string[];
  total_covered: number;
  total_attack_techniques: number;
  by_tactic: Record<string, number>;
  coverage_pct: number;
};

export type Health = {
  status: string;
  ollama_reachable: boolean;
  model: string;
  corpus_events: number;
  techniques_in_corpus: number;
};

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!response.ok) {
    const body = await response.text();
    throw new Error(`${response.status}: ${body}`);
  }
  return (await response.json()) as T;
}

export const api = {
  health: () => request<Health>("/api/health"),
  generate: (req: GenerateRequest) =>
    request<RunPayload>("/api/generate", { method: "POST", body: JSON.stringify(req) }),
  listRuns: () => request<{ runs: RunSummary[] }>("/api/runs"),
  getRun: (id: string) => request<{ payload: RunPayload }>(`/api/runs/${id}`),
  coverage: () => request<Coverage>("/api/coverage"),
};
