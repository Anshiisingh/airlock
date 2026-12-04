import type { Run, ToolCall } from "@/lib/types";

const STYLES: Record<string, { cls: string; icon: string; text: string }> = {
  completed: { cls: "text-allowed bg-allowed-bg", icon: "✓", text: "Completed" },
  blocked: { cls: "text-blocked bg-blocked-bg", icon: "✕", text: "Blocked" },
  failed: { cls: "text-text-2 bg-surface-2", icon: "!", text: "Failed" },
  running: { cls: "text-accent bg-surface-2", icon: "…", text: "Running" },
  allow: { cls: "text-allowed bg-allowed-bg", icon: "✓", text: "Allowed" },
  deny: { cls: "text-blocked bg-blocked-bg", icon: "✕", text: "Denied" },
  ask: { cls: "text-human bg-human-bg", icon: "?", text: "Needed approval" },
};

export function StatusBadge({ status }: { status: Run["status"] | ToolCall["verdict"] }) {
  const s = STYLES[status] ?? STYLES.failed;
  return (
    <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium ${s.cls}`}>
      <span aria-hidden="true">{s.icon}</span>
      {s.text}
    </span>
  );
}
