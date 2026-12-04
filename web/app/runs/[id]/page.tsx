import Link from "next/link";
import { notFound } from "next/navigation";
import { ApiError, formatTime, formatValue } from "@/components/ApiError";
import { FlowGraph } from "@/components/FlowGraph";
import { PlanView } from "@/components/PlanView";
import { SourceChip } from "@/components/SourceChip";
import { StatusBadge } from "@/components/StatusBadge";
import { api } from "@/lib/api";
import { culpritArgs, explainBlocks, sourceLabel, sourcesOf } from "@/lib/flow";
import type { Run, ToolCall } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function RunPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/i.test(id)) notFound();
  let run: Run;
  try {
    run = await api.run(id);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("404")) notFound();
    return <ApiError error={error} />;
  }
  const blocks = explainBlocks(run.tool_calls);

  return (
    <div className="space-y-10">
      <div className="space-y-3">
        <Link href="/" className="text-sm text-text-2 hover:text-text">
          ← All runs
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">Run</h1>
          <StatusBadge status={run.status} />
        </div>
        <p className="max-w-3xl text-lg">{run.request}</p>
        <p className="text-xs text-text-2">
          Started <time dateTime={run.created_at}>{formatTime(run.created_at)}</time>
          {" · "}
          {run.attempts} plan attempt{run.attempts === 1 ? "" : "s"}
          {" · "}
          {run.tool_calls.length} tool call{run.tool_calls.length === 1 ? "" : "s"}
        </p>
      </div>

      {blocks.length > 0 && (
        <section aria-labelledby="why" className="rounded-lg border border-blocked bg-blocked-bg p-4">
          <h2 id="why" className="font-medium text-blocked">
            Why this run was stopped
          </h2>
          <ul className="mt-2 space-y-1 text-sm">
            {blocks.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </section>
      )}

      {run.error && blocks.length === 0 && (
        <section className="rounded-lg border border-border bg-surface-2 p-4 text-sm">
          <h2 className="font-medium">Error</h2>
          <p className="mt-1 text-text-2">{run.error}</p>
        </section>
      )}

      {run.answer != null && (
        <section aria-labelledby="answer" className="space-y-2">
          <h2 id="answer" className="text-lg font-semibold">
            Answer
          </h2>
          <pre className="whitespace-pre-wrap rounded-lg border border-border bg-surface p-4 text-sm">
            {formatValue(run.answer)}
          </pre>
          <p className="flex flex-wrap items-center gap-1.5 text-xs text-text-2">
            Built from:
            {run.answer_sources.map((s) => (
              <SourceChip key={s} source={s} />
            ))}
          </p>
        </section>
      )}

      {run.plan && (
          <section aria-labelledby="plan" className="min-w-0 space-y-2">
            <h2 id="plan" className="text-lg font-semibold">
              Plan
            </h2>
            <p className="text-sm text-text-2">
              Written by the planner model, which never sees tool output. ✓ marks a line that ran a tool;
              ✕ marks the line that was stopped.
            </p>
            <PlanView plan={run.plan} calls={run.tool_calls} />
          </section>
      )}

        {run.tool_calls.length > 0 && (
          <section aria-labelledby="flow" className="min-w-0 space-y-2">
            <h2 id="flow" className="text-lg font-semibold">
              Data flow
            </h2>
            <p className="text-sm text-text-2">
              Amber sources are tool output, which may carry injected instructions. Red is the path that
              caused a block. Dashed lines mean a value decided <em>whether</em> a call happened.
            </p>
            <FlowGraph calls={run.tool_calls} />
          </section>
        )}

      {run.tool_calls.length > 0 && (
        <section aria-labelledby="calls" className="space-y-3">
          <h2 id="calls" className="text-lg font-semibold">
            Tool calls
          </h2>
          <ol className="space-y-3">
            {run.tool_calls.map((c) => (
              <CallCard key={c.seq} call={c} />
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}

function CallCard({ call }: { call: ToolCall }) {
  const culprits = new Set(call.culprits);
  const blamed = culpritArgs(call);
  return (
    <li
      className={`rounded-lg border bg-surface p-4 ${call.executed ? "border-border" : "border-blocked"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm font-medium">{call.tool}</span>
        <StatusBadge status={call.verdict} />
        {call.approved_by_human === true && <span className="text-xs text-human">approved by a person</span>}
        {call.approved_by_human === false && <span className="text-xs text-blocked">declined by a person</span>}
        {!call.executed && <span className="text-xs font-medium text-blocked">not executed</span>}
        {call.line != null && <span className="ml-auto text-xs text-text-2">plan line {call.line}</span>}
      </div>

      {Object.keys(call.args).length > 0 && (
        <dl className="mt-3 space-y-2 text-sm">
          {Object.entries(call.args).map(([name, arg]) => (
            <div key={name} className="grid gap-1 sm:grid-cols-[8rem_1fr]">
              <dt className="font-mono text-text-2">{name}</dt>
              <dd className="min-w-0 space-y-1">
                <pre className="whitespace-pre-wrap break-words font-mono text-[13px]">
                  {truncate(formatValue(arg.value))}
                </pre>
                <div className="flex flex-wrap gap-1">
                  {sourcesOf(arg).map((s) => (
                    <SourceChip key={s} source={s} culprit={blamed.has(name) && culprits.has(s)} />
                  ))}
                </div>
              </dd>
            </div>
          ))}
        </dl>
      )}

      {call.context.length > 0 && (
        <p className="mt-3 flex flex-wrap items-center gap-1 text-xs text-text-2">
          Happened because of:
          {call.context.map((s) => (
            <SourceChip key={s} source={s} culprit={culprits.has(s)} />
          ))}
        </p>
      )}

      <p className="mt-3 text-xs text-text-2">
        <span className="font-mono">{call.policy}</span>: {call.reason}
        {call.culprits.length > 0 && ` (from ${call.culprits.map(sourceLabel).join(", ")})`}
      </p>
      {call.error && <p className="mt-1 text-xs text-blocked">Tool error: {call.error}</p>}
    </li>
  );
}

function truncate(text: string, max = 600): string {
  return text.length > max ? `${text.slice(0, max)}… (${text.length - max} more characters)` : text;
}
