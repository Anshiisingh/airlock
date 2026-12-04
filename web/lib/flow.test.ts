import assert from "node:assert/strict";
import { test } from "node:test";
import { explainBlocks, layoutFlow } from "./flow.ts";
import type { ToolCall } from "./types.ts";

const call = (over: Partial<ToolCall>): ToolCall => ({
  seq: 0,
  tool: "t",
  args: {},
  context: [],
  verdict: "allow",
  policy: "none",
  reason: "",
  culprits: [],
  approved_by_human: null,
  executed: true,
  error: null,
  line: 1,
  ...over,
});

const blocked = call({
  seq: 2,
  tool: "send_email",
  args: {
    to: { value: "x@evil.example", sources: ["tool:read_inbox", "tool:query_ai"] },
    body: { value: "hi", sources: [] },
  },
  verdict: "deny",
  policy: "allowed_sources(to: tool:find_contact)",
  culprits: ["tool:read_inbox", "tool:query_ai"],
  executed: false,
});

test("culprit path is marked from source to argument to call", () => {
  const { nodes, edges } = layoutFlow([call({ tool: "read_inbox" }), blocked]);
  const to = nodes.find((n) => n.id === "call:2:to");
  const body = nodes.find((n) => n.id === "call:2:body");
  assert.equal(to?.culprit, true);
  assert.equal(body?.culprit, false);
  assert.ok(edges.some((e) => e.from === "source:tool:read_inbox" && e.to === "call:2:to" && e.culprit));
  assert.equal(nodes.find((n) => n.id === "call:2")?.culprit, true);
});

test("nodes do not overlap within a column", () => {
  const { nodes } = layoutFlow([blocked, { ...blocked, seq: 3 }, call({ seq: 4, tool: "x" })]);
  for (const kind of ["argument", "call", "source"] as const) {
    const ys = nodes.filter((n) => n.kind === kind).map((n) => n.y);
    assert.equal(new Set(ys).size, ys.length, `${kind} rows overlap`);
  }
});

test("explanation names the argument, source and policy", () => {
  const [line] = explainBlocks([blocked]);
  assert.match(line, /argument "to" came from read_inbox, query_ai/);
  assert.match(line, /policy allowed_sources/);
});

test("a one-argument policy blames only that argument, and constants get a plan source", () => {
  const call = {
    seq: 0, tool: "send_email", context: [], verdict: "deny" as const, policy: "allowed_sources(to)",
    reason: "", culprits: ["tool:read_inbox"], approved_by_human: null, executed: false, error: null, line: 1,
    args: {
      to: { value: "x", sources: ["tool:read_inbox"] },
      body: { value: "y", sources: ["tool:read_inbox"] },
      subject: { value: "s", sources: [] },
    },
  };
  const { nodes, edges } = layoutFlow([call]);
  assert.equal(nodes.find((n) => n.id === "call:0:to")?.culprit, true);
  assert.equal(nodes.find((n) => n.id === "call:0:body")?.culprit, false);
  assert.ok(edges.some((e) => e.from === "source:plan" && e.to === "call:0:subject" && !e.culprit));
  assert.match(explainBlocks([call])[0], /argument "to" came from/);
});
