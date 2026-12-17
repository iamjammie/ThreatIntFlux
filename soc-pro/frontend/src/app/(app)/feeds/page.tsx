"use client";

import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, Notice, PageTitle, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const FORMATS: Record<string, string> = {
  plaintext: "Plain text (one indicator per line)",
  urlhaus_csv: "URLhaus CSV dump",
  feodo_json: "Feodo Tracker JSON",
  threatfox_json: "ThreatFox JSON",
};
const EMPTY = { name: "", url: "", format: "plaintext", asserted_verdict: "malicious", interval_minutes: 60, description: "" };

export default function FeedsPage() {
  const { can } = useAuth();
  const feeds = useLoad<any[]>(() => api("/feeds"), []);
  const logs = useLoad<any[]>(() => api("/feeds/logs", { params: { limit: 40 } }), []);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [form, setForm] = useState<any>(EMPTY);
  const [showForm, setShowForm] = useState(false);

  async function act(action: () => Promise<any>, done?: string) {
    setError(null);
    setMessage(null);
    try {
      await action();
      if (done) setMessage(done);
      await Promise.all([feeds.reload(), logs.reload()]);
    } catch (e: any) {
      setError(e?.message || "Action failed");
    }
  }

  const runNow = (feed: any) => act(async () => {
    const result = await api(`/feeds/${feed.id}/run`, { method: "POST" });
    setMessage(result.queued ? `Update of "${feed.name}" queued. Refresh the log in a moment.` : `Update of "${feed.name}" finished: ${result.log.status}.`);
  });
  const toggle = (feed: any) => act(() => api(`/feeds/${feed.id}`, { method: "PATCH", body: { enabled: !feed.enabled } }));
  const create = (e: React.FormEvent) => {
    e.preventDefault();
    return act(async () => {
      await api("/feeds", { method: "POST", body: { ...form, interval_minutes: Number(form.interval_minutes), description: form.description || null } });
      setForm(EMPTY);
      setShowForm(false);
    }, "Feed added.");
  };

  return (
    <>
      <PageTitle title="Threat intelligence feeds" subtitle="Public feeds ingested on a schedule by the background workers."
        actions={<div className="flex gap-2">
          <button className="btn" onClick={() => { feeds.reload(); logs.reload(); }}>Refresh</button>
          {can("admin") && <button className="btn btn-primary" onClick={() => setShowForm(!showForm)}>{showForm ? "Cancel" : "Add feed"}</button>}
        </div>} />
      <ErrorBox message={error || feeds.error || logs.error} />
      {message && <Notice>{message}</Notice>}

      {showForm && (
        <Card title="Add a feed" subtitle="HTTPS only. The feed host must resolve to a public address." className="mb-4">
          <form onSubmit={create} className="grid gap-3 md:grid-cols-2">
            <div><label className="label" htmlFor="f-name">Name (used as the source label)</label>
              <input id="f-name" className="input" required minLength={2} maxLength={64} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div><label className="label" htmlFor="f-url">URL</label>
              <input id="f-url" className="input mono" required type="url" placeholder="https://" value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} /></div>
            <div><label className="label" htmlFor="f-format">Format</label>
              <select id="f-format" className="input" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
                {Object.entries(FORMATS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select></div>
            <div><label className="label" htmlFor="f-verdict">What the publisher says a listing means</label>
              <select id="f-verdict" className="input" value={form.asserted_verdict} onChange={(e) => setForm({ ...form, asserted_verdict: e.target.value })}>
                <option value="malicious">Malicious</option><option value="suspicious">Suspicious</option>
              </select></div>
            <div><label className="label" htmlFor="f-interval">Update interval (minutes)</label>
              <input id="f-interval" className="input" type="number" min={5} max={10080} value={form.interval_minutes} onChange={(e) => setForm({ ...form, interval_minutes: e.target.value })} /></div>
            <div><label className="label" htmlFor="f-desc">Description</label>
              <input id="f-desc" className="input" maxLength={500} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
            <div className="md:col-span-2"><button className="btn btn-primary">Save feed</button></div>
          </form>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        {(feeds.data || []).map((feed) => (
          <Card key={feed.id} title={feed.name} subtitle={feed.description || undefined}
            actions={<Badge kind="plain" value={!feed.enabled ? "disabled" : feed.last_status || "never run"} />}>
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <div className="col-span-2"><dt className="label">URL</dt><dd className="mono text-muted">{feed.url}</dd></div>
              <div><dt className="label">Format</dt><dd>{FORMATS[feed.format] || feed.format}</dd></div>
              <div><dt className="label">Listed as</dt><dd><Badge kind="verdict" value={feed.asserted_verdict} /></dd></div>
              <div><dt className="label">Interval</dt><dd>Every {feed.interval_minutes} min</dd></div>
              <div><dt className="label">Last run</dt><dd>{formatDate(feed.last_run_at)}</dd></div>
              <div><dt className="label">Last success</dt><dd>{formatDate(feed.last_success_at)}</dd></div>
            </dl>
            {feed.last_error && <p className="mt-2 rounded border border-critical px-2 py-1 text-xs">Last error: {feed.last_error}</p>}
            <div className="mt-3 flex gap-2">
              {can("analyst") && <button className="btn" onClick={() => runNow(feed)}>Update now</button>}
              {can("admin") && <button className="btn" onClick={() => toggle(feed)}>{feed.enabled ? "Disable" : "Enable"}</button>}
            </div>
          </Card>
        ))}
      </div>
      {feeds.data && feeds.data.length === 0 && <Empty>No feeds configured.</Empty>}

      <Card title="Feed update log" subtitle="Most recent runs" className="mt-4">
        {logs.data && logs.data.length === 0 ? <Empty>No feed has run yet.</Empty> : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr>
                <th className="th">Started</th><th className="th">Feed</th><th className="th">Status</th><th className="th">Fetched</th>
                <th className="th">New</th><th className="th">Newly attributed</th><th className="th">Duplicates</th><th className="th">Invalid</th><th className="th">Detail</th>
              </tr></thead>
              <tbody>
                {(logs.data || []).map((run) => (
                  <tr key={run.id} className="border-t border-line">
                    <td className="td whitespace-nowrap text-muted">{formatDate(run.started_at)}</td>
                    <td className="td">{run.feed_name}</td>
                    <td className="td"><Badge kind="plain" value={run.status} /></td>
                    <td className="td tabular-nums">{run.fetched_count}</td>
                    <td className="td tabular-nums">{run.new_count}</td>
                    <td className="td tabular-nums">{run.updated_count}</td>
                    <td className="td tabular-nums">{run.duplicate_count}</td>
                    <td className="td tabular-nums">{run.invalid_count}</td>
                    <td className="td text-xs text-muted">{run.error || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
