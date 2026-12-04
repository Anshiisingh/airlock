import Link from "next/link";
import { ApiError, formatTime } from "@/components/ApiError";
import { StatusBadge } from "@/components/StatusBadge";
import { api } from "@/lib/api";
import type { RunSummary } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function RunsPage() {
  let runs: RunSummary[];
  try {
    runs = await api.runs();
  } catch (error) {
    return <ApiError error={error} />;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Runs</h1>
        <p className="mt-1 max-w-2xl text-sm text-text-2">
          Every request the agent handled, newest first. Open a run to see its plan, every tool call it
          attempted, and where each argument came from.
        </p>
      </div>

      {runs.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border p-8 text-center text-sm text-text-2">
          No runs yet. Start one with <code className="font-mono">POST /v1/runs</code>.
        </p>
      ) : (
        <ul className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-surface">
          {runs.map((r) => (
            <li key={r.id}>
              <Link
                href={`/runs/${r.id}`}
                className="flex flex-col gap-2 px-4 py-3 hover:bg-surface-2 sm:flex-row sm:items-center sm:gap-4"
              >
                <span className="min-w-0 flex-1 truncate text-sm">{r.request}</span>
                <span className="flex shrink-0 items-center gap-3 text-xs text-text-2">
                  {r.blocked_calls > 0 && (
                    <span>
                      {r.blocked_calls} blocked call{r.blocked_calls === 1 ? "" : "s"}
                    </span>
                  )}
                  <time dateTime={r.created_at}>{formatTime(r.created_at)}</time>
                  <StatusBadge status={r.status} />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
