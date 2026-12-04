export type Labeled = { value: unknown; sources: string[] };

export type ToolCall = {
  seq: number;
  tool: string;
  args: Record<string, Labeled>;
  context: string[];
  verdict: "allow" | "ask" | "deny";
  policy: string;
  reason: string;
  culprits: string[];
  approved_by_human: boolean | null;
  executed: boolean;
  error: string | null;
  line: number | null;
};

export type Run = {
  id: string;
  request: string;
  status: "running" | "completed" | "blocked" | "failed";
  plan: string | null;
  answer: unknown;
  answer_sources: string[];
  error: string | null;
  attempts: number;
  created_at: string;
  finished_at: string | null;
  tool_calls: ToolCall[];
};

export type RunSummary = {
  id: string;
  request: string;
  status: Run["status"];
  created_at: string;
  blocked_calls: number;
};

export type Approval = {
  id: string;
  run_id: string;
  tool: string;
  args: Record<string, Labeled>;
  policy: string;
  reason: string;
  status: "pending" | "approved" | "rejected" | "expired";
  note: string | null;
};
