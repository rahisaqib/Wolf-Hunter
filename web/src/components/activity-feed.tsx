"use client";

import { useEffect, useRef, useState } from "react";
import { ApiError, getActivity, taskEventsUrl } from "@/lib/api";
import type { Activity } from "@/lib/api";
import { activityTone, formatClock } from "@/lib/format";

const TONE_COLOR: Record<string, string> = {
  ok: "var(--ok)",
  info: "var(--info)",
  warn: "var(--warn)",
  danger: "var(--danger)",
  neutral: "var(--text-muted)",
};

export function ActivityFeed({
  taskId,
  onActivity,
  onStatus,
}: {
  taskId: string;
  onActivity?: () => void;
  onStatus?: (status: string) => void;
}) {
  const [activities, setActivities] = useState<Activity[]>([]);
  const [mode, setMode] = useState<"connecting" | "live" | "polling">("connecting");
  const [error, setError] = useState<string | null>(null);

  const onActivityRef = useRef(onActivity);
  const onStatusRef = useRef(onStatus);
  onActivityRef.current = onActivity;
  onStatusRef.current = onStatus;

  useEffect(() => {
    let cancelled = false;
    let source: EventSource | null = null;
    let timer: number | null = null;
    let pollingStarted = false;
    let lastId = 0;
    let lastNotify = 0;
    const seen = new Set<number>();

    function append(rows: Activity[]) {
      const fresh = rows.filter((row) => !seen.has(row.id));
      if (fresh.length === 0) return;
      fresh.forEach((row) => {
        seen.add(row.id);
        if (row.id > lastId) lastId = row.id;
      });
      setActivities((prev) => [...prev, ...fresh]);
    }

    function notify() {
      const now = Date.now();
      if (now - lastNotify > 600) {
        lastNotify = now;
        onActivityRef.current?.();
      }
    }

    function startPolling() {
      if (pollingStarted) return;
      pollingStarted = true;
      const poll = async () => {
        if (cancelled) return;
        try {
          const data = await getActivity(taskId, lastId, 200);
          append(data.activities);
          if (data.activities.length > 0) notify();
          setError(null);
        } catch {
          /* keep polling; transient network error */
        }
        if (!cancelled) timer = window.setTimeout(poll, 2000);
      };
      poll();
    }

    function openStream() {
      if (cancelled) return;
      source = new EventSource(taskEventsUrl(taskId, lastId));
      source.onopen = () => {
        if (!cancelled) setMode("live");
      };
      source.addEventListener("activity", (event) => {
        try {
          const data = JSON.parse((event as MessageEvent).data) as Activity;
          append([data]);
          notify();
        } catch {
          /* ignore malformed event */
        }
      });
      source.addEventListener("task_status", (event) => {
        try {
          const data = JSON.parse((event as MessageEvent).data) as { status?: string };
          if (data?.status) onStatusRef.current?.(data.status);
        } catch {
          /* ignore malformed event */
        }
        if (source) {
          source.close();
          source = null;
        }
        if (!cancelled) {
          setMode("polling");
          startPolling();
        }
      });
      source.onerror = () => {
        if (source) {
          source.close();
          source = null;
        }
        if (cancelled) return;
        setMode("polling");
        startPolling();
      };
    }

    (async () => {
      try {
        const data = await getActivity(taskId, 0, 200);
        if (cancelled) return;
        append(data.activities);
        lastId = Math.max(lastId, data.last_id ?? 0);
        setError(null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof ApiError ? err.message : "Could not load activity.");
        }
      }
      if (!cancelled) openStream();
    })();

    return () => {
      cancelled = true;
      if (source) source.close();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [taskId]);

  return (
    <section className="panel" aria-labelledby="activity-heading">
      <div className="panel-head">
        <h2 id="activity-heading">Activity</h2>
        <div className="live-line" role="status">
          <span
            className={`dot ${mode === "live" ? "tone-ok" : mode === "polling" ? "tone-warn" : ""}`}
            aria-hidden="true"
          />
          <span>
            {mode === "live"
              ? "Live stream"
              : mode === "polling"
                ? "Polling every 2s"
                : "Connecting"}
          </span>
          <span className="faint">· {activities.length} events</span>
        </div>
      </div>

      {error && (
        <div className="panel-body">
          <div className="alert-error" role="alert">
            <span>{error}</span>
          </div>
        </div>
      )}

      {mode === "connecting" && activities.length === 0 && !error && (
        <div className="panel-body" aria-busy="true">
          <p className="visually-hidden">Loading activity</p>
          {[0, 1, 2].map((row) => (
            <div className="skeleton-row" key={row} style={{ borderBottom: 0, padding: "8px 0" }}>
              <div className="skeleton" style={{ width: 56 }} />
              <div className="skeleton" style={{ width: 120 }} />
              <div className="skeleton" style={{ flex: 1 }} />
            </div>
          ))}
        </div>
      )}

      {mode !== "connecting" && activities.length === 0 && !error && (
        <div className="panel-body">
          <p className="muted">
            No activity recorded yet. Planner dispatches, worker tool calls and results appear
            here as the run progresses.
          </p>
        </div>
      )}

      {activities.length > 0 && (
        <ul className="activity-list">
          {activities.map((activity) => (
            <li className="activity-item" key={activity.id}>
              <span className="activity-time">{formatClock(activity.created_at)}</span>
              <span
                className="activity-actor"
                style={{ color: TONE_COLOR[activityTone(activity.kind)] }}
              >
                {activity.actor}/{activity.kind}
              </span>
              <span className="activity-message">{activity.message}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
