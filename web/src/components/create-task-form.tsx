"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { ApiError, createTask } from "@/lib/api";
import { parseHostList } from "@/lib/format";

export function CreateTaskForm({
  onCreated,
  onCancel,
}: {
  onCreated: (taskId: string) => void;
  onCancel: () => void;
}) {
  const [goal, setGoal] = useState("");
  const [target, setTarget] = useState("");
  const [company, setCompany] = useState("default");
  const [inScope, setInScope] = useState("");
  const [outScope, setOutScope] = useState("");
  const [workers, setWorkers] = useState("2");
  const [budgetTokens, setBudgetTokens] = useState("0");
  const [budgetTurns, setBudgetTurns] = useState("0");
  const [authorized, setAuthorized] = useState(false);
  const [authType, setAuthType] = useState<"none" | "form" | "bearer" | "cookie">("none");
  const [loginUrl, setLoginUrl] = useState("");
  const [authUsername, setAuthUsername] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authToken, setAuthToken] = useState("");
  const [authCookie, setAuthCookie] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function buildAuth(): Record<string, unknown> | null {
    if (authType === "form") {
      if (!loginUrl.trim() || !authUsername.trim()) {
        setError("Grey-box form login needs a login URL and username.");
        return null;
      }
      return {
        type: "form",
        login_url: loginUrl.trim(),
        username: authUsername.trim(),
        password: authPassword,
      };
    }
    if (authType === "bearer") {
      if (!authToken.trim()) {
        setError("Grey-box bearer auth needs a token.");
        return null;
      }
      return { type: "bearer", token: authToken };
    }
    if (authType === "cookie") {
      if (!authCookie.trim()) {
        setError("Grey-box cookie auth needs a Cookie value.");
        return null;
      }
      return { type: "cookie", cookie: authCookie };
    }
    return null;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    if (!authorized) {
      setError("Confirm you are authorized to test this target before starting a run.");
      return;
    }
    const auth = buildAuth();
    if (authType !== "none" && !auth) return;
    setSubmitting(true);
    try {
      const res = await createTask({
        goal: goal.trim(),
        target: target.trim(),
        company: company.trim() || "default",
        allowed_hosts: parseHostList(inScope),
        denied_hosts: parseHostList(outScope),
        authorized: true,
        max_workers: Number(workers) || 2,
        budget_tokens: Number(budgetTokens) || 0,
        budget_turns: Number(budgetTurns) || 0,
        autostart: true,
        auth,
      });
      onCreated(res.task.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create the task. Try again.");
      setSubmitting(false);
    }
  }

  return (
    <section className="panel section" aria-labelledby="create-task-heading">
      <div className="panel-head">
        <h2 id="create-task-heading">New task</h2>
        <button type="button" className="btn btn-quiet" onClick={onCancel} disabled={submitting}>
          Close
        </button>
      </div>
      <form className="panel-body" onSubmit={handleSubmit} aria-busy={submitting}>
        <div className="form-grid">
          <div className="field span-2">
            <label htmlFor="task-goal">Goal</label>
            <textarea
              id="task-goal"
              required
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              placeholder="Assess the app for authentication and injection flaws"
            />
            <span className="hint">
              What the main agent should prove or find. Workers report results back after every intent.
            </span>
          </div>

          <div className="field">
            <label htmlFor="task-target">Target URL or IP</label>
            <input
              id="task-target"
              type="text"
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="http://127.0.0.1:8080"
            />
          </div>

          <div className="field">
            <label htmlFor="task-company">Company</label>
            <input
              id="task-company"
              type="text"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
            />
            <span className="hint">Scopes the shared asset graph.</span>
          </div>

          <div className="field">
            <label htmlFor="task-in-scope">Additional in-scope hosts</label>
            <input
              id="task-in-scope"
              type="text"
              value={inScope}
              onChange={(e) => setInScope(e.target.value)}
              placeholder="api.example.test, *.example.test"
            />
            <span className="hint">Comma separated. The target host is always included.</span>
          </div>

          <div className="field">
            <label htmlFor="task-out-scope">Out-of-scope hosts</label>
            <input
              id="task-out-scope"
              type="text"
              value={outScope}
              onChange={(e) => setOutScope(e.target.value)}
              placeholder="internal.example.test"
            />
            <span className="hint">Denylist wins over the allowlist.</span>
          </div>

          <div className="field">
            <label htmlFor="task-workers">Concurrent workers</label>
            <input
              id="task-workers"
              type="number"
              min={1}
              max={16}
              value={workers}
              onChange={(e) => setWorkers(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="task-budget-tokens">Token budget</label>
            <input
              id="task-budget-tokens"
              type="number"
              min={0}
              value={budgetTokens}
              onChange={(e) => setBudgetTokens(e.target.value)}
            />
            <span className="hint">0 means unlimited.</span>
          </div>

          <div className="field">
            <label htmlFor="task-budget-turns">Turn budget</label>
            <input
              id="task-budget-turns"
              type="number"
              min={0}
              value={budgetTurns}
              onChange={(e) => setBudgetTurns(e.target.value)}
            />
            <span className="hint">Caps planner and worker LLM calls. 0 means unlimited.</span>
          </div>

          <div className="field">
            <label htmlFor="task-auth-type">Grey-box authentication</label>
            <select
              id="task-auth-type"
              value={authType}
              onChange={(e) =>
                setAuthType(e.target.value as "none" | "form" | "bearer" | "cookie")
              }
            >
              <option value="none">None (black-box)</option>
              <option value="form">Form login</option>
              <option value="bearer">Bearer token</option>
              <option value="cookie">Cookie header</option>
            </select>
            <span className="hint">
              Credentials are stored in the local platform database and redacted in API output.
            </span>
          </div>

          {authType === "form" && (
            <>
              <div className="field">
                <label htmlFor="task-login-url">Login URL</label>
                <input
                  id="task-login-url"
                  type="text"
                  value={loginUrl}
                  onChange={(e) => setLoginUrl(e.target.value)}
                  placeholder="https://target.test/admin/login"
                />
              </div>
              <div className="field">
                <label htmlFor="task-auth-username">Username</label>
                <input
                  id="task-auth-username"
                  type="text"
                  value={authUsername}
                  onChange={(e) => setAuthUsername(e.target.value)}
                  autoComplete="off"
                />
              </div>
              <div className="field">
                <label htmlFor="task-auth-password">Password</label>
                <input
                  id="task-auth-password"
                  type="password"
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
            </>
          )}

          {authType === "bearer" && (
            <div className="field span-2">
              <label htmlFor="task-auth-token">Bearer token</label>
              <input
                id="task-auth-token"
                type="password"
                value={authToken}
                onChange={(e) => setAuthToken(e.target.value)}
                autoComplete="off"
              />
            </div>
          )}

          {authType === "cookie" && (
            <div className="field span-2">
              <label htmlFor="task-auth-cookie">Cookie header</label>
              <input
                id="task-auth-cookie"
                type="password"
                value={authCookie}
                onChange={(e) => setAuthCookie(e.target.value)}
                placeholder="session=abc123; csrftoken=..."
                autoComplete="off"
              />
            </div>
          )}

          <div className="field span-2">
            <div className="checkbox-field">
              <input
                id="task-authorized"
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              <label htmlFor="task-authorized">
                I confirm I am authorized to test this target
              </label>
            </div>
          </div>
        </div>

        {error && (
          <div className="form-error" role="alert">
            <span>{error}</span>
          </div>
        )}

        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Starting task..." : "Start task"}
          </button>
          <button type="button" className="btn btn-secondary" onClick={onCancel} disabled={submitting}>
            Cancel
          </button>
          <span className="note-line">
            {submitting
              ? "Main agent is taking the goal and creating the first intents."
              : "The engine starts immediately and dispatches intents to workers."}
          </span>
        </div>
      </form>
    </section>
  );
}
