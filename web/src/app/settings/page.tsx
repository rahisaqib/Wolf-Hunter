"use client";

import { useCallback, useEffect, useState } from "react";
import { ApiError, getHealth, getLlmStatus, getUsage } from "@/lib/api";
import type { HealthResponse, LlmStatusResponse, UsageSummary } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import { Badge } from "@/components/badges";
import { RefreshIcon } from "@/components/icons";

const ENV_REFERENCE: Array<[string, string]> = [
  ["WH_DB_PATH", "SQLite database path. Default: server_data/wolfhunter.db"],
  ["WH_LLM_PROVIDER", "anthropic, openai or ollama. Auto-detected when omitted."],
  ["WH_LLM_MODEL", "Model id for the selected provider."],
  ["WH_LLM_API_KEY", "API key. Falls back to ANTHROPIC_API_KEY / OPENAI_API_KEY."],
  ["WH_LLM_BASE_URL", "Provider base URL (no /v1 suffix for Anthropic)."],
  ["WH_MAX_WORKERS", "Default concurrent workers per task (2)."],
  ["WH_MAX_WORKER_TURNS", "Tool turns per intent (10)."],
  ["WH_BUDGET_TOKENS / WH_BUDGET_TURNS", "Default task budgets; 0 means unlimited."],
  ["WH_RATE_LIMIT_RPS", "Per-task outbound request throttle (5 req/s)."],
  ["WH_HOST / WH_PORT", "Server bind address (127.0.0.1:8787)."],
];

export default function SettingsPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [llm, setLlm] = useState<LlmStatusResponse | null>(null);
  const [usage, setUsage] = useState<{
    summary: UsageSummary;
    records: Array<Record<string, unknown>>;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const [healthData, llmData, usageData] = await Promise.all([
        getHealth(),
        getLlmStatus(),
        getUsage(),
      ]);
      setHealth(healthData);
      setLlm(llmData);
      setUsage(usageData);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load settings.");
    } finally {
      setLoading(false);
      if (manual) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Settings</h1>
          <p className="page-sub">
            Server status, LLM profile and token usage. The server reads its configuration from
            environment variables at startup.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-quiet"
          onClick={() => load(true)}
          disabled={refreshing}
          aria-label="Refresh settings"
        >
          <RefreshIcon />
          <span>{refreshing ? "Refreshing" : "Refresh"}</span>
        </button>
      </header>

      {error && (
        <div className="alert-error" role="alert" style={{ marginBottom: 16 }}>
          <span>{error}</span>
          <button type="button" className="btn btn-secondary" onClick={() => load(true)}>
            Retry
          </button>
        </div>
      )}

      {loading && !error && (
        <div className="panel" aria-busy="true">
          <p className="visually-hidden">Loading settings</p>
          <div className="panel-body">
            {[0, 1, 2].map((row) => (
              <div className="skeleton-row" key={row} style={{ borderBottom: 0, padding: "8px 0" }}>
                <div className="skeleton" style={{ width: 140 }} />
                <div className="skeleton" style={{ flex: 1 }} />
              </div>
            ))}
          </div>
        </div>
      )}

      {!loading && health && llm && usage && (
        <div className="stack">
          <section aria-labelledby="server-heading">
            <h2 id="server-heading" style={{ marginBottom: 12 }}>
              Server
            </h2>
            <div className="panel">
              <div className="panel-body">
                <dl className="kv-list">
                  <dt>Status</dt>
                  <dd>
                    <Badge tone="ok">online</Badge>
                  </dd>
                  <dt>Version</dt>
                  <dd className="mono">{health.version}</dd>
                  <dt>API routing</dt>
                  <dd>
                    Same-origin <span className="mono">/api</span> via the Next.js rewrite to{" "}
                    <span className="mono">WH_API_URL</span> (default{" "}
                    <span className="mono">http://127.0.0.1:8787</span>)
                  </dd>
                </dl>
              </div>
            </div>
          </section>

          <section aria-labelledby="llm-heading">
            <h2 id="llm-heading" style={{ marginBottom: 12 }}>
              LLM profile
            </h2>
            <div className="panel">
              <div className="panel-body">
                <dl className="kv-list">
                  <dt>Configured</dt>
                  <dd>
                    {llm.llm.configured ? (
                      <Badge tone="ok">configured</Badge>
                    ) : (
                      <Badge tone="warn">not configured</Badge>
                    )}
                  </dd>
                  <dt>Provider</dt>
                  <dd className="mono">{llm.llm.provider || "—"}</dd>
                  <dt>Model</dt>
                  <dd className="mono">{llm.llm.model || "—"}</dd>
                  <dt>Base URL</dt>
                  <dd className="mono">{llm.llm.base_url || "—"}</dd>
                </dl>
                {!llm.llm.configured && (
                  <p className="muted" style={{ marginTop: 14, fontSize: 13 }}>
                    No LLM key was detected. The engine falls back to a deterministic planner
                    and worker script. To enable autonomous planning, set{" "}
                    <span className="mono">WH_LLM_API_KEY</span>,{" "}
                    <span className="mono">ANTHROPIC_API_KEY</span> or{" "}
                    <span className="mono">OPENAI_API_KEY</span> before starting the server.
                  </p>
                )}
              </div>
            </div>
          </section>

          <section aria-labelledby="usage-heading">
            <h2 id="usage-heading" style={{ marginBottom: 12 }}>
              LLM usage
            </h2>
            <dl className="metric-strip" aria-label="LLM usage summary">
              <div className="metric">
                <dt>Calls</dt>
                <dd>{formatNumber(usage.summary.calls)}</dd>
              </div>
              <div className="metric">
                <dt>Prompt tokens</dt>
                <dd>{formatNumber(usage.summary.prompt_tokens)}</dd>
              </div>
              <div className="metric">
                <dt>Completion tokens</dt>
                <dd>{formatNumber(usage.summary.completion_tokens)}</dd>
              </div>
              <div className="metric">
                <dt>Total tokens</dt>
                <dd>
                  {formatNumber(
                    usage.summary.prompt_tokens + usage.summary.completion_tokens,
                  )}
                </dd>
              </div>
            </dl>
            {usage.records.length > 0 && (
              <div className="table-wrap">
                <table>
                  <caption className="visually-hidden">Recent LLM usage records</caption>
                  <thead>
                    <tr>
                      <th scope="col">When</th>
                      <th scope="col">Role</th>
                      <th scope="col">Model</th>
                      <th scope="col">Prompt</th>
                      <th scope="col">Completion</th>
                    </tr>
                  </thead>
                  <tbody>
                    {usage.records.slice(0, 20).map((record, index) => (
                      <tr key={String(record.id ?? index)}>
                        <td className="mono faint">
                          {String(record.created_at ?? "").slice(0, 19).replace("T", " ")}
                        </td>
                        <td>{String(record.role ?? "")}</td>
                        <td className="mono">{String(record.model ?? "")}</td>
                        <td className="num">{formatNumber(Number(record.prompt_tokens ?? 0))}</td>
                        <td className="num">
                          {formatNumber(Number(record.completion_tokens ?? 0))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section aria-labelledby="env-heading">
            <h2 id="env-heading" style={{ marginBottom: 12 }}>
              Configuration reference
            </h2>
            <div className="table-wrap">
              <table>
                <caption className="visually-hidden">Environment variables</caption>
                <thead>
                  <tr>
                    <th scope="col">Variable</th>
                    <th scope="col">Purpose</th>
                  </tr>
                </thead>
                <tbody>
                  {ENV_REFERENCE.map(([name, purpose]) => (
                    <tr key={name}>
                      <td className="mono">{name}</td>
                      <td>{purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="note-line" style={{ marginTop: 12 }}>
              Terminal interface: <span className="mono">python -m cli</span>. Architecture and
              API reference: <span className="mono">docs/PLATFORM.md</span>.
            </p>
          </section>
        </div>
      )}
    </>
  );
}
