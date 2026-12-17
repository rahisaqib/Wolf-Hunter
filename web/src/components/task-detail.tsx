"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import type { KeyboardEvent } from "react";
import { ApiError, getGraph, getTask, taskAction } from "@/lib/api";
import type { GraphResponse, TaskDetail } from "@/lib/api";
import { formatDateTime, formatNumber } from "@/lib/format";
import { Badge, StatusBadge } from "@/components/badges";
import { ArrowLeftIcon } from "@/components/icons";
import { FindingsPanel } from "@/components/findings-panel";
import { GraphView } from "@/components/graph-view";
import { ActivityFeed } from "@/components/activity-feed";
import { TrafficPanel } from "@/components/traffic-panel";

const TABS = ["overview", "findings", "graph", "traffic", "activity"] as const;
type Tab = (typeof TABS)[number];

const TAB_LABELS: Record<Tab, string> = {
  overview: "Overview",
  findings: "Findings",
  graph: "Graph",
  traffic: "Traffic",
  activity: "Activity",
};

type Action = "start" | "pause" | "resume" | "cancel";

export function TaskDetailPage() {
  const params = useParams<{ id: string }>();
  const taskId = typeof params?.id === "string" ? params.id : "";

  const [detail, setDetail] = useState<TaskDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [refreshTick, setRefreshTick] = useState(0);
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [graphError, setGraphError] = useState<string | null>(null);
  const [trafficFocus, setTrafficFocus] = useState<string | null>(null);
  const [actionPending, setActionPending] = useState<Action | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!taskId) return;
    try {
      const data = await getTask(taskId);
      setDetail(data);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load the task.");
    }
    setRefreshTick((tick) => tick + 1);
  }, [taskId]);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 3000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (tab !== "graph" || !taskId) return;
    let cancelled = false;
    getGraph(taskId)
      .then((data) => {
        if (!cancelled) {
          setGraph(data);
          setGraphError(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setGraphError(err instanceof ApiError ? err.message : "Could not load the graph.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [taskId, tab, refreshTick]);

  const handleAction = useCallback(
    async (action: Action) => {
      if (!taskId) return;
      setActionPending(action);
      setActionError(null);
      try {
        await taskAction(taskId, action);
        await refresh();
      } catch (err) {
        setActionError(
          err instanceof ApiError ? err.message : `Could not ${action} the task.`,
        );
      } finally {
        setActionPending(null);
      }
    },
    [taskId, refresh],
  );

  function onTabKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const index = TABS.indexOf(tab);
    let next: Tab | null = null;
    if (event.key === "ArrowRight") next = TABS[(index + 1) % TABS.length];
    else if (event.key === "ArrowLeft") next = TABS[(index - 1 + TABS.length) % TABS.length];
    else if (event.key === "Home") next = TABS[0];
    else if (event.key === "End") next = TABS[TABS.length - 1];
    if (next) {
      event.preventDefault();
      setTab(next);
      document.getElementById(`tab-${next}`)?.focus();
    }
  }

  if (!detail && !error) {
    return (
      <>
        <Link href="/" className="back-link">
          <ArrowLeftIcon />
          All tasks
        </Link>
        <div aria-busy="true">
          <p className="visually-hidden">Loading task</p>
          <div className="skeleton" style={{ width: 340, height: 24, marginBottom: 12 }} />
          <div className="skeleton" style={{ width: 220, height: 12, marginBottom: 28 }} />
          <div className="table-wrap">
            {[0, 1, 2].map((row) => (
              <div className="skeleton-row" key={row}>
                <div className="skeleton" style={{ width: 78 }} />
                <div className="skeleton" style={{ flex: 1 }} />
              </div>
            ))}
          </div>
        </div>
      </>
    );
  }

  if (!detail) {
    return (
      <>
        <Link href="/" className="back-link">
          <ArrowLeftIcon />
          All tasks
        </Link>
        <div className="alert-error" role="alert">
          <span>{error}</span>
          <button type="button" className="btn btn-secondary" onClick={refresh}>
            Retry
          </button>
        </div>
      </>
    );
  }

  const task = detail.task;
  const counts = detail.counts;
  const canStart = task.status === "pending";
  const canPause = task.status === "running";
  const canResume = task.status === "paused";
  const canCancel = !["done", "timeout", "failed", "cancelled"].includes(task.status);

  return (
    <>
      <Link href="/" className="back-link">
        <ArrowLeftIcon />
        All tasks
      </Link>

      <div className="page-head">
        <div>
          <h1>{task.goal}</h1>
          <div className="task-meta">
            <span className="mono">{task.target}</span>
            <span>Company: {task.company}</span>
            <span className="mono">{task.id}</span>
            {typeof task.auth?.type === "string" && task.auth.type !== "none" && (
              <span>Grey-box: {task.auth.type}</span>
            )}
            <span>Created {formatDateTime(task.created_at)}</span>
          </div>
        </div>
        <div className="button-row">
          {canStart && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handleAction("start")}
              disabled={actionPending !== null}
            >
              {actionPending === "start" ? "Starting..." : "Start run"}
            </button>
          )}
          {canPause && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => handleAction("pause")}
              disabled={actionPending !== null}
            >
              {actionPending === "pause" ? "Pausing..." : "Pause"}
            </button>
          )}
          {canResume && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handleAction("resume")}
              disabled={actionPending !== null}
            >
              {actionPending === "resume" ? "Resuming..." : "Resume"}
            </button>
          )}
          {canCancel && (
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => handleAction("cancel")}
              disabled={actionPending !== null}
            >
              {actionPending === "cancel" ? "Cancelling..." : "Cancel task"}
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="alert-error" role="alert" style={{ marginBottom: 16 }}>
          <span>{error}</span>
          <button type="button" className="btn btn-secondary" onClick={refresh}>
            Retry
          </button>
        </div>
      )}

      {actionError && (
        <div className="alert-error" role="alert" style={{ marginBottom: 16 }}>
          <span>{actionError}</span>
        </div>
      )}

      <div className="control-strip">
        <div className="button-row">
          <StatusBadge status={task.status} />
          {detail.engine_running && <span className="note-line">engine active</span>}
        </div>
        <span className="note-line num">
          Tokens {formatNumber(task.tokens_used)}
          {task.budget_tokens > 0 ? ` / ${formatNumber(task.budget_tokens)}` : " (unlimited)"} ·
          Turns {formatNumber(task.turns_used)}
          {task.budget_turns > 0 ? ` / ${formatNumber(task.budget_turns)}` : ""}
        </span>
      </div>

      {task.note && (
        <p className="muted" style={{ marginBottom: 16, fontSize: 13 }}>
          Result: {task.note}
        </p>
      )}

      <div className="tabs" role="tablist" aria-label="Task views" onKeyDown={onTabKeyDown}>
        {TABS.map((id) => (
          <button
            key={id}
            id={`tab-${id}`}
            type="button"
            role="tab"
            className="tab"
            aria-selected={tab === id}
            aria-controls={`panel-${id}`}
            tabIndex={tab === id ? 0 : -1}
            onClick={() => setTab(id)}
          >
            {TAB_LABELS[id]}
            {id === "findings" && (
              <span className="tab-count">{detail.findings.length}</span>
            )}
          </button>
        ))}
      </div>

      <div
        id={`panel-${tab}`}
        role="tabpanel"
        aria-labelledby={`tab-${tab}`}
        tabIndex={0}
      >
        {tab === "overview" && (
          <div>
            <dl className="metric-strip small" aria-label="Task metrics">
              <div className="metric">
                <dt>Intents done</dt>
                <dd>
                  {counts.intents_done} / {counts.intents}
                </dd>
              </div>
              <div className="metric">
                <dt>Facts</dt>
                <dd>{counts.facts}</dd>
              </div>
              <div className="metric">
                <dt>Findings</dt>
                <dd>{counts.findings}</dd>
              </div>
              <div className="metric">
                <dt>Assets</dt>
                <dd>{counts.assets}</dd>
              </div>
              <div className="metric">
                <dt>Tokens used</dt>
                <dd>{formatNumber(task.tokens_used)}</dd>
              </div>
              <div className="metric">
                <dt>Turns used</dt>
                <dd>{formatNumber(task.turns_used)}</dd>
              </div>
            </dl>

            <section className="section" aria-labelledby="intents-heading">
              <h2 id="intents-heading">Intents</h2>
              {detail.intents.length === 0 ? (
                <div className="empty">
                  <h3>No intents yet</h3>
                  <p>
                    The main agent has not dispatched an intent. When the planner replies with
                    a dispatch, intents appear here and concurrent workers claim them one at a
                    time.
                  </p>
                </div>
              ) : (
                <ol className="row-list">
                  {detail.intents.map((intent) => (
                    <li className="row-item" key={intent.id}>
                      <div className="row-item-head">
                        <StatusBadge status={intent.status} />
                        <span className="row-title">{intent.title}</span>
                      </div>
                      {intent.description && (
                        <p className="row-desc">{intent.description}</p>
                      )}
                      {intent.summary && (
                        <p className="row-result">
                          <span className="faint">Worker result: </span>
                          {intent.summary}
                        </p>
                      )}
                    </li>
                  ))}
                </ol>
              )}
            </section>

            {(detail.facts.length > 0 || detail.hints.length > 0) && (
              <section className="section" aria-labelledby="facts-heading">
                <h2 id="facts-heading">Facts and hints</h2>
                <ul className="row-list">
                  {detail.facts.map((fact) => (
                    <li className="row-item" key={fact.id}>
                      <div className="row-item-head">
                        <Badge tone="ok" dot={false}>
                          fact
                        </Badge>
                        <span className="row-title">{fact.title}</span>
                      </div>
                      {fact.body && <p className="row-desc">{fact.body}</p>}
                    </li>
                  ))}
                  {detail.hints.map((hint) => (
                    <li className="row-item" key={hint.id}>
                      <div className="row-item-head">
                        <Badge tone="warn" dot={false}>
                          hint
                        </Badge>
                        <span className="row-title">{hint.title}</span>
                      </div>
                      {hint.body && <p className="row-desc">{hint.body}</p>}
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        )}

        {tab === "findings" && (
          <FindingsPanel
            findings={detail.findings}
            onViewTraffic={(id) => {
              setTrafficFocus(id);
              setTab("traffic");
            }}
          />
        )}

        {tab === "graph" && (
          <>
            {graphError && (
              <div className="alert-error" role="alert">
                <span>{graphError}</span>
                <button type="button" className="btn btn-secondary" onClick={refresh}>
                  Retry
                </button>
              </div>
            )}
            {!graphError && !graph && (
              <p className="muted" role="status">
                Loading graph...
              </p>
            )}
            {!graphError && graph && (
              <GraphView nodes={graph.nodes} edges={graph.edges} />
            )}
          </>
        )}

        {tab === "traffic" && (
          <TrafficPanel
            taskId={taskId}
            initialTrafficId={trafficFocus}
            refreshTick={refreshTick}
          />
        )}

        {tab === "activity" && (
          <ActivityFeed taskId={taskId} onActivity={refresh} onStatus={refresh} />
        )}
      </div>
    </>
  );
}
