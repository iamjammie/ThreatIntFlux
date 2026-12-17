"use client";

import { useCallback, useEffect, useState } from "react";

// Status colours are reserved for state and always appear with a text label.
export const SEVERITY_COLORS: Record<string, string> = {
  critical: "#dc3c3d",
  high: "#f18a59",
  medium: "#fbb315",
  low: "#338ced",
};
export const VERDICT_COLORS: Record<string, string> = {
  malicious: "#dc3c3d",
  suspicious: "#fbb315",
  clean: "#0aac23",
  unknown: "#9c9c9c",
};
// Categorical series colours, assigned in this fixed order (validated for dark surfaces).
export const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23"];
export const VERDICT_LABEL: Record<string, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  clean: "No detections",
  unknown: "Unknown",
};

export function Dot({ color }: { color: string }) {
  return <span className="inline-block h-2 w-2 shrink-0 rounded-full" style={{ background: color }} />;
}

export function Badge({ kind, value }: { kind: "severity" | "verdict" | "plain"; value?: string | null }) {
  if (!value) return <span className="text-muted">-</span>;
  const color = kind === "severity" ? SEVERITY_COLORS[value] : kind === "verdict" ? VERDICT_COLORS[value] : "#9c9c9c";
  const label = kind === "verdict" ? VERDICT_LABEL[value] || value : value.replace(/_/g, " ");
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded border border-line bg-raised px-2 py-0.5 text-xs capitalize text-ink">
      <Dot color={color || "#9c9c9c"} />
      {label}
    </span>
  );
}

export function Card({ title, subtitle, actions, children, className = "" }: {
  title?: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode; className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div>
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="card">
      <div className="text-xs uppercase tracking-wide text-muted">{label}</div>
      <div className="mt-1 text-3xl font-semibold tabular-nums text-ink">
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
      {hint && <div className="mt-1 text-xs text-muted">{hint}</div>}
    </div>
  );
}

export function PageTitle({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold text-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions}
    </div>
  );
}

export function ErrorBox({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <div role="alert" className="mb-4 rounded-md border border-critical bg-surface px-3 py-2 text-sm text-ink">
      <span className="font-semibold">Error:</span> {message}
    </div>
  );
}

export function Notice({ children }: { children: React.ReactNode }) {
  return <div className="mb-4 rounded-md border border-line bg-surface px-3 py-2 text-sm text-muted">{children}</div>;
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="px-3 py-8 text-center text-sm text-muted">{children}</div>;
}

export function Pagination({ page, pageSize, total, onChange }: {
  page: number; pageSize: number; total: number; onChange: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="mt-3 flex items-center justify-between text-xs text-muted">
      <span>{total.toLocaleString()} result{total === 1 ? "" : "s"}</span>
      <div className="flex items-center gap-2">
        <button className="btn" disabled={page <= 1} onClick={() => onChange(page - 1)}>Previous</button>
        <span>Page {page} of {pages}</span>
        <button className="btn" disabled={page >= pages} onClick={() => onChange(page + 1)}>Next</button>
      </div>
    </div>
  );
}

/** Load data on mount and whenever `deps` change; exposes reload, loading and error state. */
export function useLoad<T>(loader: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setData(await loader());
      setError(null);
    } catch (e: any) {
      setError(e?.message || "Request failed");
    } finally {
      setLoading(false);
    }
  }, deps);
  useEffect(() => {
    reload();
  }, [reload]);
  return { data, error, loading, reload, setData };
}

export const chartTheme = {
  grid: "#2b2b2b",
  axis: { fill: "#9c9c9c", fontSize: 11 },
  tooltip: {
    contentStyle: { background: "#232323", border: "1px solid #333333", borderRadius: 6, fontSize: 12, color: "#efefef" },
    labelStyle: { color: "#efefef" },
    itemStyle: { color: "#efefef" },
    cursor: { fill: "#ffffff10", stroke: "#666666" },
  },
};

export function shortDate(value: string): string {
  return value.slice(5);
}
