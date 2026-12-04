import type { ToolCall } from "@/lib/types";

/** The plan with line numbers. Lines that made tool calls get a marker; the blocked line is
 * highlighted. */
export function PlanView({ plan, calls }: { plan: string; calls: ToolCall[] }) {
  const byLine = new Map<number, ToolCall[]>();
  for (const c of calls) if (c.line != null) byLine.set(c.line, [...(byLine.get(c.line) ?? []), c]);
  const lines = plan.replace(/\n$/, "").split("\n");
  return (
    <ol className="overflow-x-auto rounded-lg border border-border bg-surface py-2 font-mono text-[13px] leading-6">
      {lines.map((text, i) => {
        const n = i + 1;
        const here = byLine.get(n) ?? [];
        const blocked = here.some((c) => !c.executed);
        return (
          <li
            key={n}
            className={`flex gap-3 px-3 ${blocked ? "bg-blocked-bg" : ""}`}
            aria-label={blocked ? `Line ${n}, blocked` : undefined}
          >
            <span className="w-6 shrink-0 select-none text-right text-text-2">{n}</span>
            <span className="w-4 shrink-0 text-center" aria-hidden="true">
              {blocked ? <span className="text-blocked">✕</span> : here.length ? <span className="text-allowed">✓</span> : ""}
            </span>
            <code className="whitespace-pre">{text}</code>
          </li>
        );
      })}
    </ol>
  );
}
