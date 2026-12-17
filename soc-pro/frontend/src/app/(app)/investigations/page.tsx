"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, PageTitle, Pagination, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const PAGE_SIZE = 25;

export default function InvestigationsPage() {
  const { can, user } = useAuth();
  const router = useRouter();
  const [filters, setFilters] = useState({ status: "", assignee_id: "", q: "" });
  const [page, setPage] = useState(1);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({ title: "", description: "", priority: "medium", assignee_id: "" });
  const [error, setError] = useState<string | null>(null);
  const list = useLoad<any>(() => api("/investigations", { params: { ...filters, page, page_size: PAGE_SIZE } }), [filters, page]);
  const analysts = useLoad<any[]>(() => (can("analyst") ? api("/users/analysts") : Promise.resolve([])), [user?.role]);

  const set = (key: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    setPage(1);
    setFilters({ ...filters, [key]: e.target.value });
  };

  async function create(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    try {
      const created = await api("/investigations", {
        method: "POST",
        body: { title: form.title, description: form.description || null, priority: form.priority,
                assignee_id: form.assignee_id ? Number(form.assignee_id) : null },
      });
      router.push(`/investigations/${created.id}`);
    } catch (e: any) {
      setError(e?.message || "Could not create the case");
    }
  }

  return (
    <>
      <PageTitle title="Investigations" subtitle="Cases that group indicators, alerts and analyst notes."
        actions={can("analyst") && <button className="btn btn-primary" onClick={() => setShowForm(!showForm)}>{showForm ? "Cancel" : "New case"}</button>} />
      <ErrorBox message={error || list.error} />

      {showForm && (
        <Card title="Create an investigation case" className="mb-4">
          <form onSubmit={create} className="grid gap-3 md:grid-cols-2">
            <div className="md:col-span-2"><label className="label" htmlFor="c-title">Title</label>
              <input id="c-title" className="input" required minLength={3} maxLength={200} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} /></div>
            <div className="md:col-span-2"><label className="label" htmlFor="c-desc">Description</label>
              <textarea id="c-desc" className="input h-24" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
            <div><label className="label" htmlFor="c-priority">Priority</label>
              <select id="c-priority" className="input" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
                {["critical", "high", "medium", "low"].map((p) => <option key={p} value={p}>{p}</option>)}
              </select></div>
            <div><label className="label" htmlFor="c-assignee">Assign to</label>
              <select id="c-assignee" className="input" value={form.assignee_id} onChange={(e) => setForm({ ...form, assignee_id: e.target.value })}>
                <option value="">Unassigned</option>
                {(analysts.data || []).map((a) => <option key={a.id} value={a.id}>{a.full_name}</option>)}
              </select></div>
            <div className="md:col-span-2"><button className="btn btn-primary">Create case</button></div>
          </form>
        </Card>
      )}

      <Card>
        <div className="mb-3 grid gap-2 sm:grid-cols-3">
          <input className="input" placeholder="Search title" value={filters.q} onChange={set("q")} />
          <select className="input" value={filters.status} onChange={set("status")} aria-label="Status">
            <option value="">All statuses</option><option value="open">Open</option>
            <option value="in_progress">In progress</option><option value="closed">Closed</option>
          </select>
          <select className="input" value={filters.assignee_id} onChange={set("assignee_id")} aria-label="Assignee">
            <option value="">Any assignee</option>
            {(analysts.data || []).map((a) => <option key={a.id} value={a.id}>{a.full_name}</option>)}
          </select>
        </div>
        {list.data && list.data.items.length === 0 ? <Empty>No investigations yet.</Empty> : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr><th className="th">Case</th><th className="th">Status</th><th className="th">Priority</th><th className="th">Assignee</th>
                <th className="th">Indicators</th><th className="th">Alerts</th><th className="th">Updated</th></tr></thead>
              <tbody>
                {(list.data?.items || []).map((c: any) => (
                  <tr key={c.id} className="border-t border-line">
                    <td className="td"><Link className="hover:text-accent" href={`/investigations/${c.id}`}>#{c.id} {c.title}</Link></td>
                    <td className="td"><Badge kind="plain" value={c.status} /></td>
                    <td className="td"><Badge kind="severity" value={c.priority} /></td>
                    <td className="td text-muted">{c.assignee?.full_name || "Unassigned"}</td>
                    <td className="td tabular-nums">{c.indicator_count}</td>
                    <td className="td tabular-nums">{c.alert_count}</td>
                    <td className="td whitespace-nowrap text-muted">{formatDate(c.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {list.data && <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onChange={setPage} />}
      </Card>
    </>
  );
}
