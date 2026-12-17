"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, listTasks } from "@/lib/api";
import type { Task } from "@/lib/api";
import { formatDateTime, formatNumber, shortId } from "@/lib/format";
import { StatusBadge } from "@/components/badges";
import { CreateTaskForm } from "@/components/create-task-form";
import { PlusIcon, RefreshIcon } from "@/components/icons";

const ACTIVE_STATUSES = new Set(["running", "pending", "paused"]);

export function Dashboard() {
  const router = useRouter();
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const tasksRef = useRef<Task[] | null>(null);

  const load = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const data = await listTasks();
      tasksRef.current = data.tasks;
      setTasks(data.tasks);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load tasks.");
    } finally {
      if (manual) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(() => {
      const current = tasksRef.current;
      const hasActive = current === null || current.some((t) => ACTIVE_STATUSES.has(t.status));
      if (hasActive) load();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [load]);

  const activeCount = tasks?.filter((t) => ACTIVE_STATUSES.has(t.status)).length ?? 0;
  const findingsCount = tasks?.reduce((sum, t) => sum + (t.findings_count ?? 0), 0) ?? 0;
  const tokensUsed = tasks?.reduce((sum, t) => sum + (t.tokens_used ?? 0), 0) ?? 0;

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Tasks</h1>
          <p className="page-sub">
            Each run is a loop: the main agent dispatches intents, workers execute them and
            report results, then the main agent plans again from those results.
          </p>
        </div>
        <div className="button-row">
          <button
            type="button"
            className="btn btn-quiet"
            onClick={() => load(true)}
            disabled={refreshing}
            aria-label="Refresh task list"
          >
            <RefreshIcon />
            <span>{refreshing ? "Refreshing" : "Refresh"}</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setShowCreate((open) => !open)}
            aria-expanded={showCreate}
            aria-controls="create-task-panel"
          >
            <PlusIcon />
            <span>{showCreate ? "Close form" : "New task"}</span>
          </button>
        </div>
      </header>

      {showCreate && (
        <div id="create-task-panel">
          <CreateTaskForm
            onCreated={(id) => router.push(`/tasks/${id}`)}
            onCancel={() => setShowCreate(false)}
          />
        </div>
      )}

      <dl className="metric-strip" aria-label="Overview">
        <div className="metric">
          <dt>Tasks</dt>
          <dd>{tasks ? formatNumber(tasks.length) : "—"}</dd>
        </div>
        <div className="metric">
          <dt>Active runs</dt>
          <dd>{tasks ? formatNumber(activeCount) : "—"}</dd>
          <div className="metric-note">pending, running or paused</div>
        </div>
        <div className="metric">
          <dt>Findings</dt>
          <dd>{tasks ? formatNumber(findingsCount) : "—"}</dd>
        </div>
        <div className="metric">
          <dt>Tokens used</dt>
          <dd>{tasks ? formatNumber(tokensUsed) : "—"}</dd>
        </div>
      </dl>

      <section className="section" aria-labelledby="runs-heading">
        <h2 id="runs-heading">All runs</h2>

        {error && (
          <div className="alert-error" role="alert">
            <span>{error}</span>
            <button type="button" className="btn btn-secondary" onClick={() => load(true)}>
              Retry
            </button>
          </div>
        )}

        {!error && tasks === null && (
          <div className="table-wrap" aria-busy="true">
            <p className="visually-hidden">Loading tasks</p>
            {[0, 1, 2].map((row) => (
              <div className="skeleton-row" key={row}>
                <div className="skeleton" style={{ width: 78 }} />
                <div className="skeleton" style={{ flex: 1 }} />
                <div className="skeleton" style={{ width: 120 }} />
              </div>
            ))}
          </div>
        )}

        {!error && tasks !== null && tasks.length === 0 && (
          <div className="empty">
            <h3>No tasks yet</h3>
            <p>
              Create a task to start a run. Give it a goal, a target you are authorized to
              test, and scope rules. The main agent dispatches the first intents and workers
              report back what they find.
            </p>
            <div className="form-actions">
              <button type="button" className="btn btn-primary" onClick={() => setShowCreate(true)}>
                New task
              </button>
            </div>
          </div>
        )}

        {!error && tasks !== null && tasks.length > 0 && (
          <div className="table-wrap">
            <table>
              <caption className="visually-hidden">
                Tasks with status, goal, target, findings, intent progress and creation time
              </caption>
              <thead>
                <tr>
                  <th scope="col">Status</th>
                  <th scope="col">Goal</th>
                  <th scope="col">Target</th>
                  <th scope="col">Findings</th>
                  <th scope="col">Intents</th>
                  <th scope="col">Created</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => (
                  <tr key={task.id}>
                    <td>
                      <StatusBadge status={task.status} />
                    </td>
                    <td>
                      <Link className="task-link cell-strong" href={`/tasks/${task.id}`}>
                        {task.goal}
                      </Link>
                      <div className="mono faint">{shortId(task.id)}</div>
                    </td>
                    <td>
                      <span className="mono">{task.target}</span>
                      <div className="faint">{task.company}</div>
                    </td>
                    <td className="num">{formatNumber(task.findings_count ?? 0)}</td>
                    <td className="num">
                      {task.intents_done ?? 0} / {task.intents_total ?? 0}
                      {(task.pending_intents ?? 0) + (task.running_intents ?? 0) > 0 && (
                        <div className="faint">
                          {task.running_intents ?? 0} running, {task.pending_intents ?? 0} pending
                        </div>
                      )}
                    </td>
                    <td>{formatDateTime(task.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
