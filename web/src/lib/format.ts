export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatClock(iso: string | null | undefined): string {
  if (!iso) return "--:--:--";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "--:--:--";
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function shortId(id: string | null | undefined): string {
  if (!id) return "—";
  const parts = id.split("_");
  return parts.length > 1 ? parts[parts.length - 1].slice(0, 8) : id.slice(0, 8);
}

export function formatNumber(n: number | null | undefined): string {
  return new Intl.NumberFormat().format(n ?? 0);
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export const TERMINAL_STATUSES = new Set(["done", "timeout", "failed", "cancelled"]);

export type Tone = "ok" | "info" | "warn" | "danger" | "neutral" | "high";

export function statusTone(status: string): Tone {
  switch (status) {
    case "done":
    case "proven":
      return "ok";
    case "running":
    case "active":
    case "open":
      return "info";
    case "pending":
    case "paused":
    case "timeout":
    case "skipped":
      return "warn";
    case "failed":
    case "error":
      return "danger";
    default:
      return "neutral";
  }
}

export function severityTone(severity: string): Tone {
  switch (severity?.toLowerCase()) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warn";
    case "low":
      return "info";
    default:
      return "neutral";
  }
}

export function activityTone(kind: string): Tone {
  switch (kind) {
    case "status":
      return "info";
    case "intent":
      return "ok";
    case "warning":
      return "warn";
    case "error":
      return "danger";
    case "planner":
    case "hint":
      return "warn";
    case "auth":
      return "info";
    default:
      return "neutral";
  }
}

export function truncate(text: string, max: number): string {
  if (!text) return "";
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function statusLabel(status: string): string {
  switch (status) {
    case "done":
      return "Done";
    case "timeout":
      return "Timed out";
    case "failed":
      return "Failed";
    case "cancelled":
      return "Cancelled";
    case "running":
      return "Running";
    case "paused":
      return "Paused";
    case "pending":
      return "Pending";
    default:
      return status;
  }
}

export function parseHostList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}
