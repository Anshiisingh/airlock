import Link from "next/link";
import { ApiError, formatValue } from "@/components/ApiError";
import { SourceChip } from "@/components/SourceChip";
import { sourcesOf } from "@/lib/flow";
import { api } from "@/lib/api";
import type { Approval } from "@/lib/types";
import { decide } from "./actions";

export const dynamic = "force-dynamic";

export default async function ApprovalsPage() {
  let approvals: Approval[];
  try {
    approvals = await api.approvals();
  } catch (error) {
    return <ApiError error={error} />;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Approvals</h1>
        <p className="mt-1 max-w-2xl text-sm text-text-2">
          Calls a policy wanted a person to check. The run is paused until you decide; if nobody answers
          in time, the call is rejected.
        </p>
      </div>

      {approvals.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border p-8 text-center text-sm text-text-2">
          Nothing is waiting for a decision.
        </p>
      ) : (
        <ul className="space-y-3">
          {approvals.map((a) => (
            <li key={a.id} className="rounded-lg border border-human bg-surface p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-medium">{a.tool}</span>
                <Link href={`/runs/${a.run_id}`} className="ml-auto text-xs text-text-2 hover:text-text">
                  View run →
                </Link>
              </div>
              <p className="mt-1 text-sm text-text-2">{a.reason}</p>
              <dl className="mt-3 space-y-2 text-sm">
                {Object.entries(a.args).map(([name, arg]) => (
                  <div key={name} className="grid gap-1 sm:grid-cols-[8rem_1fr]">
                    <dt className="font-mono text-text-2">{name}</dt>
                    <dd className="min-w-0 space-y-1">
                      <pre className="whitespace-pre-wrap break-words font-mono text-[13px]">
                        {formatValue(arg.value)}
                      </pre>
                      <div className="flex flex-wrap gap-1">
                        {sourcesOf(arg).map((s) => (
                          <SourceChip key={s} source={s} />
                        ))}
                      </div>
                    </dd>
                  </div>
                ))}
              </dl>
              <form action={decide} className="mt-4 flex gap-2">
                <input type="hidden" name="id" value={a.id} />
                <button
                  name="decision"
                  value="approve"
                  className="rounded-md bg-allowed px-3 py-1.5 text-sm font-medium text-bg hover:opacity-90"
                >
                  Approve
                </button>
                <button
                  name="decision"
                  value="reject"
                  className="rounded-md border border-border px-3 py-1.5 text-sm font-medium hover:bg-surface-2"
                >
                  Reject
                </button>
              </form>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
