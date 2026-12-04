export function ApiError({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div role="alert" className="rounded-lg border border-blocked bg-blocked-bg p-4 text-sm">
      <p className="font-medium text-blocked">Could not reach the Airlock API.</p>
      <p className="mt-1 text-text-2">
        {message}. Check that the API is running and that <code className="font-mono">AIRLOCK_API_URL</code> and{" "}
        <code className="font-mono">AIRLOCK_API_KEY</code> are set for the web server.
      </p>
    </div>
  );
}

export function formatTime(iso: string): string {
  return new Date(iso).toLocaleString("en-GB", {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "UTC",
    timeZoneName: "short",
  });
}

export function formatValue(value: unknown): string {
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2);
}
