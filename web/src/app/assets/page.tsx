"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, getAssets } from "@/lib/api";
import type { Asset } from "@/lib/api";
import { formatNumber, shortId } from "@/lib/format";
import { RefreshIcon } from "@/components/icons";

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [company, setCompany] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const data = await getAssets();
      setAssets(data.assets);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load assets.");
    } finally {
      if (manual) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const companies = useMemo(
    () => Array.from(new Set((assets ?? []).map((a) => a.company))).sort(),
    [assets],
  );

  const filtered = useMemo(
    () => (assets ?? []).filter((a) => !company || a.company === company),
    [assets, company],
  );

  const maxTested = Math.max(1, ...filtered.map((a) => a.intents_tested ?? 0));
  const testedCount = filtered.filter((a) => (a.intents_tested ?? 0) > 0).length;
  const withFindings = filtered.filter((a) => (a.findings ?? 0) > 0).length;

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Assets</h1>
          <p className="page-sub">
            The shared asset graph across tasks: root domains, subdomains, IPs, services, apps
            and endpoints. Coverage shows which assets a tested intent touched and where
            findings are anchored.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-quiet"
          onClick={() => load(true)}
          disabled={refreshing}
          aria-label="Refresh assets"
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

      <dl className="metric-strip" aria-label="Asset overview">
        <div className="metric">
          <dt>Assets</dt>
          <dd>{assets ? formatNumber(filtered.length) : "—"}</dd>
        </div>
        <div className="metric">
          <dt>Companies</dt>
          <dd>{assets ? formatNumber(companies.length) : "—"}</dd>
        </div>
        <div className="metric">
          <dt>Tested assets</dt>
          <dd>{assets ? formatNumber(testedCount) : "—"}</dd>
        </div>
        <div className="metric">
          <dt>Assets with findings</dt>
          <dd>{assets ? formatNumber(withFindings) : "—"}</dd>
        </div>
      </dl>

      <div className="control-strip">
        <div className="field" style={{ maxWidth: 260, width: "100%" }}>
          <label htmlFor="company-filter">Company</label>
          <select
            id="company-filter"
            value={company}
            onChange={(event) => setCompany(event.target.value)}
          >
            <option value="">All companies</option>
            {companies.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </div>
        <span className="note-line">
          Coverage bars scale to the most-tested asset in this view.
        </span>
      </div>

      {!error && assets === null && (
        <div className="table-wrap" aria-busy="true">
          <p className="visually-hidden">Loading assets</p>
          {[0, 1, 2, 3].map((row) => (
            <div className="skeleton-row" key={row}>
              <div className="skeleton" style={{ width: 84 }} />
              <div className="skeleton" style={{ flex: 1 }} />
              <div className="skeleton" style={{ width: 140 }} />
            </div>
          ))}
        </div>
      )}

      {!error && assets !== null && filtered.length === 0 && (
        <div className="empty">
          <h3>No assets recorded</h3>
          <p>
            Assets appear automatically when a task is created (target host, service, app) and
            whenever workers fetch URLs or record assets in the asset graph. Create a task to
            populate this view.
          </p>
        </div>
      )}

      {!error && assets !== null && filtered.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption className="visually-hidden">
              Assets with kind, value, company, parent and coverage
            </caption>
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Value</th>
                <th scope="col">Company</th>
                <th scope="col">Parent</th>
                <th scope="col">Coverage</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((asset) => {
                const tested = asset.intents_tested ?? 0;
                const findings = asset.findings ?? 0;
                const pct = Math.round((tested / maxTested) * 100);
                return (
                  <tr key={asset.id}>
                    <td>
                      <span className="mono faint">{asset.kind}</span>
                    </td>
                    <td>
                      <span className="mono value-cell">{asset.value}</span>
                    </td>
                    <td>{asset.company}</td>
                    <td>
                      {asset.parent_id ? (
                        <span className="mono faint">{shortId(asset.parent_id)}</span>
                      ) : (
                        <span className="faint">—</span>
                      )}
                    </td>
                    <td>
                      <div className="coverage">
                        <span className="num faint">
                          {tested} intent{tested === 1 ? "" : "s"} tested
                        </span>
                        <span className="coverage-bar" aria-hidden="true">
                          <span style={{ width: `${pct}%` }} />
                        </span>
                        <span className="num faint">
                          {findings} finding{findings === 1 ? "" : "s"}
                        </span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
