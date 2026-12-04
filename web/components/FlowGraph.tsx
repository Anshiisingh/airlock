import { COLUMN_X, NODE_W, layoutFlow, type FlowNode } from "@/lib/flow";
import type { ToolCall } from "@/lib/types";

const H = 30;
const PAD = 28;

/** Where each tool call's inputs came from. The only highlighted route is the one that caused
 * a block. A text version of the same information sits next to it for screen readers. */
export function FlowGraph({ calls }: { calls: ToolCall[] }) {
  const { nodes, edges, height } = layoutFlow(calls);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const width = COLUMN_X.call + NODE_W.call + 24;
  const svgHeight = height + PAD * 2;

  const right = (n: FlowNode) => n.x + NODE_W[n.kind];
  const midY = (n: FlowNode) => n.y + PAD + H / 2;

  // Draw culprit edges last so they sit on top.
  const ordered = [...edges].sort((a, b) => Number(a.culprit) - Number(b.culprit));

  return (
    <div className="overflow-x-auto rounded-lg border border-border bg-surface">
      <svg
        viewBox={`0 0 ${width} ${svgHeight}`}
        width={width}
        height={svgHeight}
        role="img"
        aria-label="Data flow from sources to tool calls"
        className="block max-w-none"
      >
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" fill="var(--border)" />
          </marker>
          <marker id="arrow-hot" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0L10 5L0 10z" fill="var(--blocked)" />
          </marker>
        </defs>
        <g fontSize="11" fill="var(--text-2)">
          <text x={COLUMN_X.source} y={16}>Source</text>
          <text x={COLUMN_X.argument} y={16}>Argument</text>
          <text x={COLUMN_X.call} y={16}>Tool call</text>
        </g>
        {ordered.map((e, i) => {
          const a = byId.get(e.from)!;
          const b = byId.get(e.to)!;
          const x1 = right(a);
          const x2 = b.x - 2;
          const y1 = midY(a);
          const y2 = midY(b);
          const mx = (x1 + x2) / 2;
          return (
            <path
              key={i}
              d={`M${x1} ${y1} C${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
              fill="none"
              stroke={e.culprit ? "var(--blocked)" : "var(--border)"}
              strokeWidth={e.culprit ? 2 : 1.25}
              strokeDasharray={e.kind === "control" ? "4 4" : undefined}
              markerEnd={`url(#${e.culprit ? "arrow-hot" : "arrow"})`}
            />
          );
        })}
        {nodes.map((n) => {
          const stroke = n.culprit ? "var(--blocked)" : n.untrusted ? "var(--untrusted)" : "var(--border)";
          const fill = n.culprit ? "var(--blocked-bg)" : n.untrusted ? "var(--untrusted-bg)" : "var(--surface)";
          const suffix =
            n.kind === "call" ? (n.executed ? "  ✓" : "  ✕ blocked") : n.kind === "source" && n.untrusted ? "  untrusted" : "";
          return (
            <g key={n.id}>
              <rect x={n.x} y={n.y + PAD} width={NODE_W[n.kind]} height={H} rx={6} fill={fill} stroke={stroke} strokeWidth={n.culprit ? 1.75 : 1} />
              <text
                x={n.x + 10}
                y={n.y + PAD + H / 2 + 4}
                fontSize="12"
                fontFamily={n.kind === "source" ? "var(--font-sans)" : "var(--font-mono)"}
                fill={n.culprit ? "var(--blocked)" : "var(--text)"}
              >
                {n.label}
                <tspan fill={n.culprit ? "var(--blocked)" : "var(--text-2)"} fontSize="10.5">{suffix}</tspan>
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
