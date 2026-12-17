export type Task = {
  id: string;
  goal: string;
  target: string;
  company: string;
  status: string;
  mode: string;
  authorized: boolean;
  max_workers: number;
  budget_tokens: number;
  budget_turns: number;
  tokens_used: number;
  turns_used: number;
  note: string;
  created_at: string;
  updated_at: string;
  auth?: Record<string, unknown> | null;
  findings_count?: number;
  intents_total?: number;
  intents_done?: number;
  pending_intents?: number;
  running_intents?: number;
};

export type Intent = {
  id: string;
  title: string;
  status: string;
  description: string;
  summary: string;
};

export type Evidence = {
  id: string;
  finding_id: string;
  traffic_id: string | null;
  quote: string;
  note: string;
  created_at: string;
};

export type Finding = {
  id: string;
  task_id: string;
  title: string;
  severity: string;
  description: string;
  endpoint: string;
  remediation: string;
  owasp: string;
  cvss: number | null;
  traffic_id: string | null;
  status: string;
  created_at: string;
  evidence: Evidence[];
};

export type UsageSummary = {
  calls: number;
  prompt_tokens: number;
  completion_tokens: number;
};

export type Counts = {
  intents: number;
  intents_done: number;
  intents_pending: number;
  intents_running: number;
  intents_failed: number;
  facts: number;
  findings: number;
  hints: number;
  assets: number;
};

export type GraphNode = {
  id: string;
  task_id: string;
  kind: string;
  title: string;
  body: string;
  status: string;
  data: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type GraphEdge = {
  id: string;
  task_id: string;
  src: string;
  dst: string;
  relation: string;
  created_at: string;
};

export type Anchor = {
  node_id: string;
  asset_id: string;
};

export type GraphResponse = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  anchors: Anchor[];
};

export type TaskDetail = {
  task: Task;
  goal: GraphNode | null;
  engine_running: boolean;
  counts: Counts;
  intents: Intent[];
  findings: Finding[];
  facts: Array<{ id: string; title: string; body: string; created_at: string }>;
  hints: Array<{ id: string; title: string; body: string; created_at: string }>;
  usage: UsageSummary;
};

export type Traffic = {
  id: string;
  task_id: string | null;
  source: string;
  method: string;
  url: string;
  req_headers: Record<string, string>;
  req_body: string;
  status: number | null;
  resp_headers: Record<string, string>;
  resp_body: string;
  note: string;
  created_at: string;
};

export type Asset = {
  id: string;
  company: string;
  kind: string;
  value: string;
  parent_id: string | null;
  data: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  intents_tested?: number;
  findings?: number;
};

export type Activity = {
  id: number;
  task_id: string;
  kind: string;
  actor: string;
  message: string;
  data: Record<string, unknown>;
  created_at: string;
};

export type HealthResponse = {
  status: string;
  version: string;
  llm: { configured: boolean; provider: string; model: string; base_url: string };
};

export type LlmStatusResponse = {
  llm: { configured: boolean; provider: string; model: string; base_url: string };
  usage: UsageSummary;
};

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      cache: "no-store",
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError("Cannot reach the platform server. Is `python -m server` running?", 0);
  }
  if (!res.ok) {
    let detail = res.statusText || `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body?.detail) detail = String(body.detail);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(detail, res.status);
  }
  return (await res.json()) as T;
}

export type CreateTaskPayload = {
  goal: string;
  target: string;
  company: string;
  allowed_hosts: string[];
  denied_hosts: string[];
  authorized: boolean;
  max_workers?: number;
  budget_tokens?: number;
  budget_turns?: number;
  autostart: boolean;
  auth?: Record<string, unknown> | null;
};

export const getHealth = () => apiFetch<HealthResponse>("/api/health");
export const getLlmStatus = () => apiFetch<LlmStatusResponse>("/api/llm/status");
export const listTasks = () => apiFetch<{ tasks: Task[] }>("/api/tasks");
export const getTask = (id: string) => apiFetch<TaskDetail>(`/api/tasks/${id}`);
export const createTask = (payload: CreateTaskPayload) =>
  apiFetch<{ task: Task; started: boolean }>("/api/tasks", {
    method: "POST",
    body: JSON.stringify(payload),
  });
export const taskAction = (id: string, action: "start" | "pause" | "resume" | "cancel") =>
  apiFetch<{ task: Task }>(`/api/tasks/${id}/${action}`, { method: "POST" });
export const getGraph = (id: string) => apiFetch<GraphResponse>(`/api/tasks/${id}/graph`);
export const getFindings = (id: string) => apiFetch<{ findings: Finding[] }>(`/api/tasks/${id}/findings`);
export const getTraffic = (id: string) => apiFetch<{ traffic: Traffic[] }>(`/api/tasks/${id}/traffic`);
export const getTrafficOne = (trafficId: string) =>
  apiFetch<{ traffic: Traffic; evidence: Evidence[] }>(`/api/traffic/${trafficId}`);
export const getActivity = (id: string, after = 0, limit = 200) =>
  apiFetch<{ activities: Activity[]; last_id: number }>(
    `/api/tasks/${id}/activity?after=${after}&limit=${limit}`,
  );
export const getAssets = (company?: string) =>
  apiFetch<{ assets: Asset[] }>(`/api/assets${company ? `?company=${encodeURIComponent(company)}` : ""}`);
export const getUsage = (taskId?: string) =>
  apiFetch<{ summary: UsageSummary; records: Array<Record<string, unknown>> }>(
    `/api/usage${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`,
  );
export const taskEventsUrl = (id: string, after: number) =>
  `${API_BASE}/api/tasks/${id}/events?after=${after}`;
