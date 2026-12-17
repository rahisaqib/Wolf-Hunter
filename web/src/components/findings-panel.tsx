"use client";

import type { Finding } from "@/lib/api";
import { formatDateTime, shortId } from "@/lib/format";
import { SeverityBadge, StatusBadge } from "@/components/badges";

export function FindingsPanel({
  findings,
  onViewTraffic,
}: {
  findings: Finding[];
  onViewTraffic: (trafficId: string) => void;
}) {
  if (findings.length === 0) {
    return (
      <div className="empty">
        <h3>No findings recorded</h3>
        <p>
          Workers record findings when a test proves an issue. Each finding carries its
          severity, endpoint, remediation and any captured evidence. Findings appear here
          as soon as a worker writes them back.
        </p>
      </div>
    );
  }

  return (
    <div>
      {findings.map((finding) => (
        <article className="finding-item" key={finding.id} aria-label={finding.title}>
          <div className="finding-head">
            <SeverityBadge severity={finding.severity} />
            <h3 className="finding-title">{finding.title}</h3>
            <StatusBadge status={finding.status} />
          </div>
          <div className="finding-meta">
            {finding.endpoint && <span className="mono">{finding.endpoint}</span>}
            {finding.owasp && <span>{finding.owasp}</span>}
            {finding.cvss != null && <span className="num">CVSS {finding.cvss}</span>}
            <span>Found {formatDateTime(finding.created_at)}</span>
          </div>
          {finding.description && <p className="finding-body">{finding.description}</p>}
          {finding.remediation && (
            <p className="finding-remediation">
              <span className="faint">Remediation: </span>
              {finding.remediation}
            </p>
          )}
          {finding.evidence.length > 0 && (
            <div>
              {finding.evidence.map((ev) => (
                <div key={ev.id}>
                  {ev.quote && <blockquote className="evidence-quote">{ev.quote}</blockquote>}
                  {ev.note && <p className="note-line">{ev.note}</p>}
                </div>
              ))}
            </div>
          )}
          <div className="button-row" style={{ marginTop: 12 }}>
            {finding.traffic_id && (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onViewTraffic(finding.traffic_id as string)}
              >
                View captured exchange
              </button>
            )}
            {finding.evidence
              .filter((ev) => ev.traffic_id && ev.traffic_id !== finding.traffic_id)
              .map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onViewTraffic(ev.traffic_id as string)}
                >
                  Evidence exchange {shortId(ev.traffic_id)}
                </button>
              ))}
          </div>
        </article>
      ))}
    </div>
  );
}
