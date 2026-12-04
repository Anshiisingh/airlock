import { isUntrusted, sourceLabel } from "@/lib/flow";

export function SourceChip({ source, culprit = false }: { source: string; culprit?: boolean }) {
  const untrusted = isUntrusted(source);
  const cls = culprit
    ? "border-blocked text-blocked bg-blocked-bg"
    : untrusted
      ? "border-transparent text-untrusted bg-untrusted-bg"
      : "border-transparent text-text-2 bg-surface-2";
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-px font-mono text-[11px] ${cls}`}>
      <span className="sr-only">{untrusted ? "untrusted source:" : "trusted source:"}</span>
      {sourceLabel(source)}
    </span>
  );
}
