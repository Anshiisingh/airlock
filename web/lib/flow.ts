import type { ToolCall } from "./types.ts";

// Pure layout for the data-flow view: sources on the left, arguments in the middle, calls on the
// right. Kept free of React so it can be unit-tested with node --test.

export type FlowNode = {
  id: string;
  kind: "source" | "argument" | "call";
  label: string;
  x: number;
  y: number;
  untrusted?: boolean;
  verdict?: ToolCall["verdict"];
  executed?: boolean;
  culprit: boolean;
};

export type FlowEdge = { from: string; to: string; kind: "data" | "control" | "argument"; culprit: boolean };

export const isUntrusted = (source: string) => source.startsWith("tool:");

/** Pseudo-source for a value written directly in the plan (a constant), which has no labels. */
export const PLAN_SOURCE = "plan";

export const sourcesOf = (arg: { sources: string[] }) => (arg.sources.length ? arg.sources : [PLAN_SOURCE]);

/** Which arguments a decision blamed. Policies about one argument name it, as in
 * "allowed_sources(to)"; other policies blame every argument that carries a culprit source. */
export function culpritArgs(call: ToolCall): Set<string> {
  if (call.culprits.length === 0) return new Set();
  const named = /^(?:allowed_sources|trusted_args)\((\w+)[:)]/.exec(call.policy)?.[1];
  if (named && named in call.args) return new Set([named]);
  return new Set(
    Object.entries(call.args)
      .filter(([, a]) => a.sources.some((s) => call.culprits.includes(s)))
      .map(([name]) => name),
  );
}

export function sourceLabel(source: string): string {
  if (source === PLAN_SOURCE) return "Plan constant";
  if (source === "user") return "You (the request)";
  if (source === "system") return "System";
  return source.replace(/^tool:/, "");
}

export const COLUMN_X = { source: 24, argument: 284, call: 520 } as const;
export const ROW_H = 44;
export const NODE_W = { source: 200, argument: 176, call: 196 } as const;

export function layoutFlow(calls: ToolCall[]): { nodes: FlowNode[]; edges: FlowEdge[]; height: number } {
  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];
  const sourceIds = new Map<string, FlowNode>();
  let argRow = 0;
  let callRow = 0;

  for (const call of calls) {
    const culprits = new Set(call.culprits);
    const blamed = culpritArgs(call);
    const args = Object.entries(call.args);
    const firstArgRow = argRow;
    const callId = `call:${call.seq}`;

    for (const [name, arg] of args) {
      const argId = `${callId}:${name}`;
      const argCulprit = blamed.has(name);
      nodes.push({
        id: argId,
        kind: "argument",
        label: name,
        x: COLUMN_X.argument,
        y: argRow * ROW_H,
        culprit: argCulprit,
        untrusted: arg.sources.some(isUntrusted),
      });
      edges.push({ from: argId, to: callId, kind: "argument", culprit: argCulprit });
      for (const src of sourcesOf(arg)) {
        addSource(src);
        edges.push({ from: `source:${src}`, to: argId, kind: "data", culprit: argCulprit && culprits.has(src) });
      }
      argRow++;
    }
    for (const src of call.context) {
      addSource(src);
      edges.push({ from: `source:${src}`, to: callId, kind: "control", culprit: culprits.has(src) });
    }
    // Centre the call next to its arguments, without overlapping the previous call.
    const centre = args.length ? (firstArgRow + argRow - 1) / 2 : argRow;
    const row = Math.max(callRow, centre);
    nodes.push({
      id: callId,
      kind: "call",
      label: call.tool,
      x: COLUMN_X.call,
      y: row * ROW_H,
      verdict: call.verdict,
      executed: call.executed,
      culprit: !call.executed,
    });
    callRow = row + 1;
    argRow = Math.max(argRow, callRow);
  }

  // Sources are spread over the full height, in first-seen order.
  const total = Math.max(argRow, callRow, sourceIds.size);
  const step = sourceIds.size > 1 ? (total - 1) / (sourceIds.size - 1) : 0;
  [...sourceIds.values()].forEach((n, i) => {
    n.y = (sourceIds.size > 1 ? i * step : (total - 1) / 2) * ROW_H;
    n.culprit = edges.some((e) => e.from === n.id && e.culprit);
  });

  return { nodes, edges, height: Math.max(total, 1) * ROW_H };

  function addSource(src: string) {
    if (sourceIds.has(src)) return;
    const node: FlowNode = {
      id: `source:${src}`,
      kind: "source",
      label: sourceLabel(src),
      x: COLUMN_X.source,
      y: 0,
      untrusted: isUntrusted(src),
      culprit: false,
    };
    sourceIds.set(src, node);
    nodes.push(node);
  }
}

/** One sentence per blocked call, for the text alternative and the page summary. */
export function explainBlocks(calls: ToolCall[]): string[] {
  return calls
    .filter((c) => !c.executed)
    .map((c) => {
      const args = [...culpritArgs(c)].map((name) => `"${name}"`);
      const from = c.culprits.map(sourceLabel).join(", ");
      const where = args.length
        ? `${args.length > 1 ? "arguments" : "argument"} ${args.join(", ")}`
        : "whether the call happened";
      const why =
        c.verdict === "ask"
          ? "so a person was asked, and they declined or did not answer in time"
          : `and policy ${c.policy} does not allow that`;
      return `${c.tool} was blocked: ${where} came from ${from}, ${why}.`;
    });
}
