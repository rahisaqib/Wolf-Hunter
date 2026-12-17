"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, getTraffic, getTrafficOne } from "@/lib/api";
import type { Evidence, Traffic } from "@/lib/api";
import type { Tone } from "@/lib/format";
import { formatClock } from "@/lib/format";
import { Badge } from "@/components/badges";

function statusToneCode(status: number | null): Tone {
  if (status == null) return "neutral";
  if (status < 300) return "ok";
  if (status < 400) return "info";
  if (status < 500) return "warn";
  return "danger";
}

type TrafficDetail = { traffic: Traffic; evidence: Evidence[] };

export function TrafficPanel({
  taskId,
  initialTrafficId,
  refreshTick = 0,
}: {
  taskId: string;
  initialTrafficId?: string | null;
  refreshTick?: number;
}) {
  const [list, setList] = useState<Traffic[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const requestSeq = useRef(0);

  const select = useCallback(async (trafficId: string) => {
    setSelectedId(trafficId);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    const seq = ++requestSeq.current;
    try {
      const data = await getTrafficOne(trafficId);
      if (seq === requestSeq.current) setDetail(data);
    } catch (err) {
      if (seq === requestSeq.current) {
        setDetailError(err instanceof ApiError ? err.message : "Could not load this exchange.");
      }
    } finally {
      if (seq === requestSeq.current) setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    getTraffic(taskId)
      .then((data) => {
        if (cancelled) return;
        setList(data.traffic);
        setListError(null);
      })
      .catch((err) => {
        if (!cancelled) {
          setListError(err instanceof ApiError ? err.message : "Could not load traffic.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [taskId, refreshTick, reload]);

  useEffect(() => {
    if (!initialTrafficId) return;
    select(initialTrafficId);
  }, [initialTrafficId, select]);

  if (listError) {
    return (
      <div className="alert-error" role="alert">
        <span>{listError}</span>
        <button type="button" className="btn btn-secondary" onClick={() => setReload((n) => n + 1)}>
          Retry
        </button>
      </div>
    );
  }

  if (list === null) {
    return (
      <div className="panel" aria-busy="true">
        <p className="visually-hidden">Loading captured traffic</p>
        <div className="panel-body">
          {[0, 1, 2].map((row) => (
            <div className="skeleton-row" key={row} style={{ borderBottom: 0, padding: "8px 0" }}>
              <div className="skeleton" style={{ width: 72 }} />
              <div className="skeleton" style={{ flex: 1 }} />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (list.length === 0) {
    return (
      <div className="empty">
        <h3>No traffic captured</h3>
        <p>
          Every HTTP request a worker sends through the http_fetch tool is stored here with its
          request and response headers and bodies. Findings can reference these exchanges as
          evidence.
        </p>
      </div>
    );
  }

  return (
    <div className="split">
      <div className="traffic-list" aria-label="Captured requests">
        {list.map((item) => (
          <button
            key={item.id}
            type="button"
            className="traffic-row"
            aria-current={selectedId === item.id ? "true" : undefined}
            onClick={() => select(item.id)}
          >
            <span className="row-item-head">
              <Badge tone={statusToneCode(item.status)} dot={false}>
                HTTP {item.status ?? "—"}
              </Badge>
              <span className="mono faint">{item.method}</span>
              <span className="mono faint">{formatClock(item.created_at)}</span>
            </span>
            <span className="traffic-url">{item.url}</span>
          </button>
        ))}
      </div>

      <div className="traffic-detail">
        {!selectedId && (
          <p className="muted">Select a request to inspect its headers and body.</p>
        )}
        {selectedId && detailLoading && (
          <p className="muted" role="status">
            Loading exchange...
          </p>
        )}
        {selectedId && detailError && !detailLoading && (
          <div className="alert-error" role="alert">
            <span>{detailError}</span>
          </div>
        )}
        {detail && !detailLoading && (
          <>
            <p className="detail-heading">
              {detail.traffic.method} {detail.traffic.url}
            </p>
            <div className="button-row">
              <Badge tone={statusToneCode(detail.traffic.status)} dot={false}>
                HTTP {detail.traffic.status ?? "—"}
              </Badge>
              <span className="note-line">
                {detail.traffic.source} · {formatClock(detail.traffic.created_at)}
              </span>
            </div>

            <h3 className="detail-subhead">Request headers</h3>
            <pre className="code-block">
              {JSON.stringify(detail.traffic.req_headers, null, 2)}
            </pre>

            {detail.traffic.req_body && (
              <>
                <h3 className="detail-subhead">Request body</h3>
                <pre className="code-block">{detail.traffic.req_body}</pre>
              </>
            )}

            <h3 className="detail-subhead">Response headers</h3>
            <pre className="code-block">
              {JSON.stringify(detail.traffic.resp_headers, null, 2)}
            </pre>

            <h3 className="detail-subhead">Response body</h3>
            <pre className="code-block">{detail.traffic.resp_body || "(empty)"}</pre>

            {detail.evidence.length > 0 && (
              <>
                <h3 className="detail-subhead">Bound evidence</h3>
                {detail.evidence.map((ev) => (
                  <div key={ev.id}>
                    {ev.quote && <blockquote className="evidence-quote">{ev.quote}</blockquote>}
                    {ev.note && <p className="note-line">{ev.note}</p>}
                  </div>
                ))}
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}
