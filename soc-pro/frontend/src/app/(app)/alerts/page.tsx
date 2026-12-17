"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, PageTitle, Pagination, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const TYPES: Record<string, string> = {
  new_malicious_indicator: "New malicious indicator",
  high_risk_domain: "High-risk domain",
  malicious_ip: "Known malicious IP",
  suspicious_url: "Suspicious URL",
  intel_change: "Threat intelligence change",
};
const PAGE_SIZE = 25;

export default function AlertsPage() {
  const { can } = useAuth();
  const [filters, setFilters] = useState({ status: "active", severity: "", alert_type: "", q: "", sort: "newest" });
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<any | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const list = useLoad<any>(() => api("/alerts", { params: { ...filters, page, page_size: PAGE_SIZE } }), [filters, page]);

  // Deep link from notifications and the dashboard: /alerts?id=123
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("id");
    if (id && /^\d+$/.test(id)) api(`/alerts/${id}`).then(setSelected).catch(() => undefined);
  }, []);

  const set = (key: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    setPage(1);
    setFilters({ ...filters, [key]: e.target.value });
  };

  async function act(action: "acknowledge" | "investigate" | "resolve", body?: any) {
    if (!selected) return;
    setError(null);
    try {
      const updated = await api(`/alerts/${selected.id}/${action}`, { method: "POST", body: action === "acknowledge" ? undefined : body || {} });
      setSelected(updated);
      setNote("");
      list.reload();
    } catch (e: any) {
      setError(e?.message || "Action failed");
    }
  }

  return (
    <>
      <PageTitle title="Threat alerts" subtitle="Raised when a source reports an indicator as malicious, or when its verdict changes." />
      <ErrorBox message={error || list.error} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-3 grid gap-2 sm:grid-cols-5">
            <select className="input" value={filters.status} onChange={set("status")} aria-label="Status">
              <option value="active">Active (unresolved)</option><option value="">All statuses</option>
              <option value="open">Open</option><option value="acknowledged">Acknowledged</option>
              <option value="investigating">Investigating</option><option value="resolved">Resolved</option>
            </select>
            <select className="input" value={filters.severity} onChange={set("severity")} aria-label="Severity">
              <option value="">All severities</option>
              {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
            </select>
            <select className="input" value={filters.alert_type} onChange={set("alert_type")} aria-label="Alert type">
              <option value="">All types</option>
              {Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
            <input className="input" placeholder="Search title" value={filters.q} onChange={set("q")} />
            <select className="input" value={filters.sort} onChange={set("sort")} aria-label="Sort">
              <option value="newest">Newest first</option><option value="severity">Most severe first</option>
            </select>
          </div>
          {list.data && list.data.items.length === 0 && <Empty>No alerts match these filters.</Empty>}
          <ul>
            {(list.data?.items || []).map((a: any) => (
              <li key={a.id}>
                <button onClick={() => { setSelected(a); setError(null); }}
                  className={`flex w-full items-start gap-3 border-t border-line px-2 py-2 text-left text-sm hover:bg-raised ${selected?.id === a.id ? "bg-raised" : ""}`}>
                  <Badge kind="severity" value={a.severity} />
                  <span className="min-w-0 flex-1">
                    <span className="block break-all">{a.title}</span>
                    <span className="text-xs text-muted">{TYPES[a.alert_type] || a.alert_type} - {formatDate(a.created_at)}</span>
                  </span>
                  <Badge kind="plain" value={a.status} />
                </button>
              </li>
            ))}
          </ul>
          {list.data && <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onChange={setPage} />}
        </Card>

        <Card title={selected ? `Alert #${selected.id}` : "Alert detail"}>
          {!selected ? <Empty>Select an alert to triage it.</Empty> : (
            <div className="space-y-3 text-sm">
              <div className="flex flex-wrap gap-2"><Badge kind="severity" value={selected.severity} /><Badge kind="plain" value={selected.status} /></div>
              <p className="break-all font-medium">{selected.title}</p>
              <p className="break-words text-muted">{selected.description}</p>
              <dl className="space-y-1 text-xs">
                <div><dt className="inline text-muted">Type: </dt><dd className="inline">{TYPES[selected.alert_type] || selected.alert_type}</dd></div>
                <div><dt className="inline text-muted">Sources: </dt><dd className="inline">{selected.source_names.join(", ") || "-"}</dd></div>
                <div><dt className="inline text-muted">Raised: </dt><dd className="inline">{formatDate(selected.created_at)}</dd></div>
                {selected.acknowledged_at && <div><dt className="inline text-muted">Acknowledged: </dt><dd className="inline">{selected.acknowledged_by || "unknown"}, {formatDate(selected.acknowledged_at)}</dd></div>}
                {selected.resolved_at && <div><dt className="inline text-muted">Resolved: </dt><dd className="inline">{selected.resolved_by || "unknown"}, {formatDate(selected.resolved_at)}</dd></div>}
                {selected.resolution_note && <div><dt className="inline text-muted">Resolution: </dt><dd className="inline whitespace-pre-wrap">{selected.resolution_note}</dd></div>}
              </dl>
              <div className="flex flex-col gap-1">
                {selected.indicator && <Link className="text-accent hover:underline" href={`/indicators/${selected.indicator.id}`}>Open indicator</Link>}
                {selected.investigation_id && <Link className="text-accent hover:underline" href={`/investigations/${selected.investigation_id}`}>Open investigation #{selected.investigation_id}</Link>}
              </div>
              {can("analyst") && selected.status !== "resolved" && (
                <div className="space-y-2 border-t border-line pt-3">
                  <textarea className="input h-20" placeholder="Note (used for the case description or the resolution)" value={note} onChange={(e) => setNote(e.target.value)} maxLength={5000} />
                  <div className="flex flex-wrap gap-2">
                    {selected.status === "open" && <button className="btn" onClick={() => act("acknowledge")}>Acknowledge</button>}
                    {selected.status !== "investigating" && <button className="btn" onClick={() => act("investigate", { note: note || null })}>Investigate</button>}
                    {!selected.investigation_id && <button className="btn" onClick={() => act("investigate", { note: note || null, create_case: true })}>Open a case</button>}
                    <button className="btn btn-primary" onClick={() => act("resolve", { note: note || null })}>Resolve</button>
                  </div>
                </div>
              )}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
