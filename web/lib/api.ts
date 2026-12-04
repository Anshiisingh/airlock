import "server-only";
import type { Approval, Run, RunSummary } from "./types";

// The API key stays on the server: pages fetch data in server components and the browser never
// sees AIRLOCK_API_KEY.
const BASE = process.env.AIRLOCK_API_URL ?? "http://localhost:8000";

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (process.env.AIRLOCK_API_KEY) headers.Authorization = `Bearer ${process.env.AIRLOCK_API_KEY}`;
  const res = await fetch(`${BASE}${path}`, { ...init, headers, cache: "no-store" });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ message: res.statusText }));
    throw new Error(`${res.status}: ${body.message ?? "request failed"}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  runs: () => call<RunSummary[]>("/v1/runs?limit=50"),
  run: (id: string) => call<Run>(`/v1/runs/${encodeURIComponent(id)}`),
  approvals: () => call<Approval[]>("/v1/approvals?status=pending"),
  decide: (id: string, approved: boolean) =>
    call<Approval>(`/v1/approvals/${encodeURIComponent(id)}`, {
      method: "POST",
      body: JSON.stringify({ approved }),
    }),
};
