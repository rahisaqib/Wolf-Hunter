import type { GraphNode, GraphEdge } from "@/lib/api";
import { truncate } from "@/lib/format";

const KIND_STROKE: Record<string, string> = {
  goal: "var(--info)",
  intent: "var(--info)",
  fact: "var(--ok)",
  finding: "var(--danger)",
  hint: "var(--warn)",
};

const LEGEND = [
  { kind: "goal", label: "Goal" },
  { kind: "intent", label: "Intent" },
  { kind: "fact", label: "Fact" },
  { kind: "finding", label: "Finding" },
  { kind: "hint", label: "Hint" },
];

const NODE_W = 232;
const NODE_H = 40;
const ROW_GAP = 56;
const COL_X = [26, 364, 702];
const CANVAS_W = 960;

function sortNodes(nodes: GraphNode[]): GraphNode[] {
  return [...nodes].sort((a, b) => a.created_at.localeCompare(b.created_at));
}

export function GraphView({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  if (nodes.length === 0) {
    return (
      <div className="empty">
        <h3>No graph nodes yet</h3>
        <p>
          The exploration graph is built as workers write back facts and findings. The goal node
          appears when the task is created.
        </p>
      </div>
    );
  }

  const layers: GraphNode[][] = [[], [], []];
  for (const node of nodes) {
    const layer = node.kind === "goal" ? 0 : node.kind === "intent" ? 1 : 2;
    layers[layer].push(node);
  }
  layers.forEach((layer, index) => {
    layers[index] = sortNodes(layer);
  });

  const positions = new Map<string, { x: number; y: number }>();
  layers.forEach((layer, column) => {
    layer.forEach((node, row) => {
      positions.set(node.id, { x: COL_X[column], y: 28 + row * ROW_GAP });
    });
  });

  const rows = Math.max(...layers.map((layer) => layer.length), 1);
  const height = Math.max(160, 28 + rows * ROW_GAP + 16);
  const nodeMap = new Map(nodes.map((node) => [node.id, node]));

  return (
    <div>
      <div className="graph-wrap">
        <svg
          viewBox={`0 0 ${CANVAS_W} ${height}`}
          width="100%"
          role="img"
          aria-label="Exploration graph: the goal spawns intents, intents yield facts, prove findings and produce hints."
          style={{ minWidth: 760, height: "auto", display: "block" }}
        >
          <defs>
            <marker id="graph-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0.75 L7 4 L0 7.25 z" fill="var(--border-strong)" />
            </marker>
          </defs>

          {edges.map((edge) => {
            const src = positions.get(edge.src);
            const dst = positions.get(edge.dst);
            if (!src || !dst) return null;
            const sx = src.x + NODE_W;
            const sy = src.y + NODE_H / 2;
            const dx = dst.x;
            const dy = dst.y + NODE_H / 2;
            if (dx <= sx) {
              return (
                <path
                  key={edge.id}
                  d={`M ${sx} ${sy} C ${sx + 40} ${sy}, ${dx - 40} ${dy}, ${dx - 4} ${dy}`}
                  fill="none"
                  stroke="var(--border-strong)"
                  strokeWidth="1.2"
                  markerEnd="url(#graph-arrow)"
                />
              );
            }
            return (
              <path
                key={edge.id}
                d={`M ${sx} ${sy} C ${sx + 70} ${sy}, ${dx - 70} ${dy}, ${dx - 4} ${dy}`}
                fill="none"
                stroke="var(--border-strong)"
                strokeWidth="1.2"
                markerEnd="url(#graph-arrow)"
              />
            );
          })}

          {nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const stroke = KIND_STROKE[node.kind] ?? "var(--border-strong)";
            const label =
              node.title ||
              node.body ||
              (nodeMap.get(node.id)?.kind ?? "node");
            const data = node.data as { severity?: string; summary?: string };
            const secondary =
              node.kind === "finding" && data.severity
                ? ` · ${data.severity}`
                : node.kind === "intent"
                  ? ` · ${node.status}`
                  : "";
            return (
              <g key={node.id}>
                <title>
                  {node.kind}: {label}
                  {secondary}
                </title>
                <rect
                  x={pos.x}
                  y={pos.y}
                  width={NODE_W}
                  height={NODE_H}
                  rx="4"
                  fill="var(--bg-panel)"
                  stroke={stroke}
                  strokeWidth="1.3"
                />
                <text x={pos.x + 10} y={pos.y + 15} fontSize="9.5" fill={stroke} fontWeight="600">
                  {node.kind.toUpperCase()}
                </text>
                <text x={pos.x + 10} y={pos.y + 30} fontSize="11.5" fill="var(--text)">
                  {truncate(label, 30)}
                  {secondary}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="graph-legend">
        {LEGEND.map((item) => (
          <span key={item.kind}>
            <span
              className="legend-swatch"
              style={{ background: KIND_STROKE[item.kind] }}
              aria-hidden="true"
            />
            {item.label}
          </span>
        ))}
        <span>Edges: spawns, yields, proves, hinted_by</span>
      </div>
    </div>
  );
}
