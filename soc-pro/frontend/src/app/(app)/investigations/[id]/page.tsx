"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, PageTitle, useLoad } from "@/components/ui";
import { api, download, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

export default function InvestigationDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { can, user } = useAuth();
  const { data, error, setData } = useLoad<any>(() => api(`/investigations/${id}`), [id]);
  const analysts = useLoad<any[]>(() => (can("analyst") ? api("/users/analysts") : Promise.resolve([])), [user?.role]);
  const [actionError, setActionError] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [indicator, setIndicator] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setActionError(null);
    try {
      await action();
    } catch (e: any) {
      setActionError(e?.message || "Action failed");
    } finally {
      setBusy(false);
    }
  }

  const patch = (body: any) => run(async () => setData(await api(`/investigations/${id}`, { method: "PATCH", body })));
  const addNote = (e: React.FormEvent) => { e.preventDefault(); return run(async () => {
    await api(`/investigations/${id}/notes`, { method: "POST", body: { body: note } });
    setNote("");
    setData(await api(`/investigations/${id}`));
  }); };
  const addIndicator = (e: React.FormEvent) => { e.preventDefault(); return run(async () => {
    // Analyze (or re-use) the indicator first, then attach it to the case.
    const analyzed = await api("/indicators/analyze", { method: "POST", body: { value: indicator } });
    setData(await api(`/investigations/${id}/indicators`, { method: "POST", body: { indicator_id: analyzed.id } }));
    setIndicator("");
  }); };
  const removeIndicator = (indicatorId: number) => run(async () =>
    setData(await api(`/investigations/${id}/indicators/${indicatorId}`, { method: "DELETE" })));
  const exportReport = (format: string) => run(() => download(`/investigations/${id}/report`, { format }, `threatintflux-case-${id}.${format}`));

  if (error) return <ErrorBox message={error} />;
  if (!data) return <Empty>Loading investigation...</Empty>;
  const editable = can("analyst");

  return (
    <>
      <PageTitle title={`Case #${data.id}: ${data.title}`}
        subtitle={`Opened ${formatDate(data.created_at)} by ${data.created_by?.full_name || "unknown"}${data.closed_at ? ` - closed ${formatDate(data.closed_at)}` : ""}`}
        actions={<div className="flex flex-wrap gap-2">
          <span className="self-center text-xs text-muted">Export report:</span>
          {["pdf", "md", "json"].map((f) => <button key={f} className="btn" disabled={busy} onClick={() => exportReport(f)}>{f.toUpperCase()}</button>)}
        </div>} />
      <ErrorBox message={actionError} />

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Case" className="lg:col-span-1">
          <div className="space-y-3 text-sm">
            <div><span className="label">Status</span>
              {editable ? (
                <select className="input" value={data.status} disabled={busy} onChange={(e) => patch({ status: e.target.value })} aria-label="Status">
                  <option value="open">Open</option><option value="in_progress">In progress</option><option value="closed">Closed</option>
                </select>) : <Badge kind="plain" value={data.status} />}
            </div>
            <div><span className="label">Priority</span>
              {editable ? (
                <select className="input" value={data.priority} disabled={busy} onChange={(e) => patch({ priority: e.target.value })} aria-label="Priority">
                  {["critical", "high", "medium", "low"].map((p) => <option key={p} value={p}>{p}</option>)}
                </select>) : <Badge kind="severity" value={data.priority} />}
            </div>
            <div><span className="label">Assigned analyst</span>
              {editable ? (
                <select className="input" value={data.assignee?.id || ""} disabled={busy} aria-label="Assignee"
                  onChange={(e) => patch({ assignee_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">Unassigned</option>
                  {(analysts.data || []).map((a) => <option key={a.id} value={a.id}>{a.full_name}</option>)}
                </select>) : <span>{data.assignee?.full_name || "Unassigned"}</span>}
            </div>
            <div><span className="label">Description</span>
              <p className="whitespace-pre-wrap break-words text-muted">{data.description || "No description."}</p></div>
          </div>
        </Card>

        <Card title={`Indicators (${data.indicators.length})`} className="lg:col-span-2">
          {data.indicators.length === 0 && <Empty>No indicators linked to this case.</Empty>}
          <div className="overflow-x-auto">
            <table className="w-full">
              <tbody>
                {data.indicators.map((i: any) => (
                  <tr key={i.id} className="border-t border-line first:border-t-0">
                    <td className="td"><Link className="mono hover:text-accent" href={`/indicators/${i.id}`}>{i.defanged}</Link>
                      <div className="text-xs text-muted">{i.type} - sources: {i.source_names.join(", ") || "none"}</div></td>
                    <td className="td"><Badge kind="verdict" value={i.verdict} /></td>
                    <td className="td text-right">{editable && <button className="text-xs text-muted hover:text-ink" onClick={() => removeIndicator(i.id)}>Remove</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {editable && (
            <form onSubmit={addIndicator} className="mt-3 flex gap-2">
              <input className="input mono" placeholder="Add indicator (analyzed, then linked)" value={indicator} onChange={(e) => setIndicator(e.target.value)} required spellCheck={false} />
              <button className="btn shrink-0" disabled={busy || !indicator.trim()}>Add</button>
            </form>
          )}
        </Card>

        <Card title={`Notes (${data.notes.length})`} className="lg:col-span-2">
          {data.notes.length === 0 && <Empty>No notes yet.</Empty>}
          <ul className="space-y-2">
            {data.notes.map((n: any) => (
              <li key={n.id} className="rounded border border-line px-3 py-2 text-sm">
                <div className="text-xs text-muted">{n.author || "Unknown"} - {formatDate(n.created_at)}</div>
                <p className="mt-1 whitespace-pre-wrap break-words">{n.body}</p>
              </li>
            ))}
          </ul>
          {editable && (
            <form onSubmit={addNote} className="mt-3">
              <textarea className="input h-24" placeholder="Add an investigation note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={10000} required />
              <button className="btn mt-2" disabled={busy || !note.trim()}>Add note</button>
            </form>
          )}
        </Card>

        <Card title={`Linked alerts (${data.alerts.length})`}>
          {data.alerts.length === 0 && <Empty>No alerts linked.</Empty>}
          <ul className="space-y-2 text-sm">
            {data.alerts.map((a: any) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2">
                <Badge kind="severity" value={a.severity} />
                <Link className="break-all hover:text-accent" href={`/alerts?id=${a.id}`}>{a.title}</Link>
                <Badge kind="plain" value={a.status} />
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}
