"use client";

import { useEffect, useState } from "react";
import { getHealth } from "@/lib/api";
import type { HealthResponse } from "@/lib/api";

export function ServerStatus() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [down, setDown] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function check() {
      try {
        const data = await getHealth();
        if (!cancelled) {
          setHealth(data);
          setDown(false);
        }
      } catch {
        if (!cancelled) {
          setHealth(null);
          setDown(true);
        }
      }
    }

    check();
    const timer = window.setInterval(check, 30000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  if (down) {
    return (
      <div className="server-line" role="status">
        <span className="dot tone-danger" aria-hidden="true" />
        <span>Server unreachable</span>
      </div>
    );
  }

  if (!health) {
    return (
      <div className="server-line" role="status">
        <span className="dot" aria-hidden="true" />
        <span>Checking server</span>
      </div>
    );
  }

  return (
    <>
      <div className="server-line" role="status">
        <span className="dot tone-ok" aria-hidden="true" />
        <span>Server online</span>
      </div>
      <div className="mono">
        {health.llm.configured ? `${health.llm.provider}: ${health.llm.model}` : "No LLM configured"}
      </div>
    </>
  );
}
