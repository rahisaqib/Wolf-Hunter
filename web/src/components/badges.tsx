import type { Tone } from "@/lib/format";
import { severityTone, statusLabel, statusTone } from "@/lib/format";

export function Badge({
  tone,
  children,
  dot = true,
}: {
  tone: Tone;
  children: React.ReactNode;
  dot?: boolean;
}) {
  return (
    <span className={`badge tone-${tone}${dot ? "" : " no-dot"}`}>{children}</span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  return <Badge tone={statusTone(status)}>{statusLabel(status)}</Badge>;
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge tone={severityTone(severity)} dot={false}>
      {severity || "unknown"}
    </Badge>
  );
}

export function KindBadge({ kind }: { kind: string }) {
  const tone: Tone =
    kind === "goal"
      ? "info"
      : kind === "intent"
        ? "info"
        : kind === "fact"
          ? "ok"
          : kind === "finding"
            ? "danger"
            : kind === "hint"
              ? "warn"
              : "neutral";
  return (
    <Badge tone={tone} dot={false}>
      {kind}
    </Badge>
  );
}
