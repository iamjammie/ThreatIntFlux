"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, Notice, PageTitle, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const RELATIONS = ["related_to", "resolves_to", "hosts", "downloads", "communicates_with", "drops", "same_campaign"];
const STATUS_TEXT: Record<string, string> = {
  ok: "Returned data", not_found: "No record", not_configured: "Not configured", unsupported: "Type not supported",
  error: "Lookup failed", submitted: "Submitted",
};

function renderValue(value: any): string {
  if (value === null || value === undefined) return "-";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export default function IndicatorDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const { can } = useAuth();
  const { data, error, reload, setData } = useLoad<any>(() => api(`/indicators/${id}`), [id]);
  const cases = useLoad<any>(() => api("/investigations", { params: { page_size: 100 } }), []);
  const [providerStatus, setProviderStatus] = useState<any[] | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [link, setLink] = useState({ target_value: "", relation_type: "related_to", note: "" });
  const [caseId, setCaseId] = useState("");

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

  const reanalyze = () => run(async () => {
    const result = await api(`/indicators/${id}/reanalyze`, { method: "POST" });
    setProviderStatus(result.provider_status);
    setData(result);
  });
  const addNote = (e: React.FormEvent) => { e.preventDefault(); return run(async () => {
    await api(`/indicators/${id}/notes`, { method: "POST", body: { body: note } });
    setNote("");
    await reload();
  }); };
  const addLink = (e: React.FormEvent) => { e.preventDefault(); return run(async () => {
    await api(`/indicators/${id}/relationships`, { method: "POST", body: { ...link, note: link.note || null } });
    setLink({ target_value: "", relation_type: "related_to", note: "" });
    await reload();
  }); };
  const removeLink = (relId: number) => run(async () => {
    await api(`/indicators/relationships/${relId}`, { method: "DELETE" });
    await reload();
  });
  const addToCase = () => run(async () => {
    await api(`/investigations/${caseId}/indicators`, { method: "POST", body: { indicator_id: Number(id) } });
    setCaseId("");
    await reload();
  });

  if (error) return <ErrorBox message={error} />;
  if (!data) return <Empty>Loading indicator...</Empty>;

  return (
    <>
      <PageTitle
        title={`${data.type.toUpperCase()} indicator`}
        subtitle={`Added ${formatDate(data.created_at)} - last analyzed ${formatDate(data.last_analyzed_at)}`}
        actions={can("analyst") && <button className="btn btn-primary" onClick={reanalyze} disabled={busy}>{busy ? "Working..." : "Re-analyze now"}</button>}
      />
      <ErrorBox message={actionError} />

      <Card className="mb-4">
        <div className="mono text-base text-ink" title="Shown defanged so it cannot be clicked">{data.defanged}</div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Badge kind="verdict" value={data.verdict} />
          {data.severity && <Badge kind="severity" value={data.severity} />}
          <span className="text-xs text-muted">
            {data.source_count} source{data.source_count === 1 ? "" : "s"} returned data
            {data.score !== null && ` - highest source score ${data.score}/100`}
          </span>
        </div>
        <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <div><dt className="label">Threat category</dt><dd>{data.categories.join(", ") || "Not reported"}</dd></div>
          <div><dt className="label">Associated malware</dt><dd>{data.malware_families.join(", ") || "Not reported"}</dd></div>
          <div><dt className="label">First seen</dt><dd>{data.first_seen ? formatDate(data.first_seen) : "Not reported"}</dd></div>
          <div><dt className="label">Last seen</dt><dd>{data.last_seen ? formatDate(data.last_seen) : "Not reported"}</dd></div>
          <div><dt className="label">Tags</dt><dd>{data.tags.join(", ") || "None"}</dd></div>
          <div>
            <dt className="label">Approximate geolocation</dt>
            <dd>{data.country_code ? `${data.country_code} (per ${data.geo_source})` : "Not reported"}</dd>
          </div>
        </dl>
        {data.country_code && (
          <p className="mt-3 text-xs text-muted">
            Geolocation is approximate registration/hosting data from the cited source. It is not the confirmed physical location of an attacker.
          </p>
        )}
      </Card>

      {providerStatus && (
        <Card title="Result of this analysis run" className="mb-4">
          <ul className="grid gap-2 text-sm sm:grid-cols-2">
            {providerStatus.map((p) => (
              <li key={p.provider} className="rounded border border-line px-3 py-2">
                <span className="font-medium">{p.label}</span>: {STATUS_TEXT[p.status] || p.status}
                {p.verdict && <> - <Badge kind="verdict" value={p.verdict} /></>}
                {p.message && <div className="text-xs text-muted">{p.message}</div>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card title="Source attribution" subtitle="Everything known about this indicator, by the source that reported it." className="mb-4">
        {data.sources.map((s: any) => (
          <div key={s.id} className="border-t border-line py-3 first:border-t-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{s.source_name}</span>
              <Badge kind="plain" value={s.source_type} />
              <span className="text-xs text-muted">{STATUS_TEXT[s.status] || s.status}</span>
              {s.status === "ok" && <Badge kind="verdict" value={s.verdict} />}
              {s.score !== null && <span className="text-xs text-muted">score {s.score}/100</span>}
              <span className="ml-auto text-xs text-muted">checked {formatDate(s.fetched_at)}</span>
            </div>
            {s.status === "ok" && (
              <dl className="mt-2 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
                {Object.entries(s.detections).map(([key, value]) => (
                  <div key={key} className="flex gap-2"><dt className="text-muted">{key.replace(/_/g, " ")}:</dt><dd className="break-all">{renderValue(value)}</dd></div>
                ))}
                {s.categories.length > 0 && <div className="flex gap-2"><dt className="text-muted">categories:</dt><dd>{s.categories.join(", ")}</dd></div>}
                {s.malware.length > 0 && <div className="flex gap-2"><dt className="text-muted">malware:</dt><dd>{s.malware.join(", ")}</dd></div>}
                {s.first_seen && <div className="flex gap-2"><dt className="text-muted">first seen:</dt><dd>{formatDate(s.first_seen)}</dd></div>}
                {s.last_seen && <div className="flex gap-2"><dt className="text-muted">last seen:</dt><dd>{formatDate(s.last_seen)}</dd></div>}
              </dl>
            )}
            {s.reference_url && (
              <a className="mt-1 inline-block text-xs text-accent hover:underline" href={s.reference_url} target="_blank" rel="noopener noreferrer">
                Open report at {s.source_name}
              </a>
            )}
          </div>
        ))}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Related indicators" subtitle="Links are analyst-asserted.">
          {data.relationships.length === 0 && <Empty>No linked indicators.</Empty>}
          <ul className="space-y-2 text-sm">
            {data.relationships.map((r: any) => {
              const outgoing = r.source.id === data.id;
              const other = outgoing ? r.target : r.source;
              return (
                <li key={r.id} className="flex items-start justify-between gap-2 rounded border border-line px-3 py-2">
                  <div>
                    <span className="text-muted">{outgoing ? r.relation_type.replace(/_/g, " ") : `${r.relation_type.replace(/_/g, " ")} (from)`}</span>{" "}
                    <Link className="mono hover:text-accent" href={`/indicators/${other.id}`}>{other.defanged}</Link>
                    {r.note && <div className="text-xs text-muted">{r.note}</div>}
                  </div>
                  {can("analyst") && <button className="text-xs text-muted hover:text-ink" onClick={() => removeLink(r.id)}>Remove</button>}
                </li>
              );
            })}
          </ul>
          {can("analyst") && (
            <form onSubmit={addLink} className="mt-3 grid gap-2 sm:grid-cols-3">
              <input className="input mono sm:col-span-2" placeholder="Other indicator (IP, domain, URL, hash)" required
                value={link.target_value} onChange={(e) => setLink({ ...link, target_value: e.target.value })} spellCheck={false} />
              <select className="input" value={link.relation_type} onChange={(e) => setLink({ ...link, relation_type: e.target.value })} aria-label="Relation">
                {RELATIONS.map((r) => <option key={r} value={r}>{r.replace(/_/g, " ")}</option>)}
              </select>
              <input className="input sm:col-span-2" placeholder="Note (optional)" maxLength={500}
                value={link.note} onChange={(e) => setLink({ ...link, note: e.target.value })} />
              <button className="btn" disabled={busy}>Link indicator</button>
            </form>
          )}
        </Card>

        <Card title="Investigations and alerts">
          <ul className="space-y-1 text-sm">
            {data.investigations.map((c: any) => (
              <li key={c.id}><Link className="hover:text-accent" href={`/investigations/${c.id}`}>Case #{c.id}: {c.title}</Link> <Badge kind="plain" value={c.status} /></li>
            ))}
            {data.alerts.map((a: any) => (
              <li key={`a${a.id}`} className="flex flex-wrap items-center gap-2">
                <Badge kind="severity" value={a.severity} />
                <Link className="break-all hover:text-accent" href={`/alerts?id=${a.id}`}>{a.title}</Link>
                <Badge kind="plain" value={a.status} />
              </li>
            ))}
          </ul>
          {data.investigations.length === 0 && data.alerts.length === 0 && <Empty>Not part of any case or alert.</Empty>}
          {can("analyst") && (
            <div className="mt-3 flex gap-2">
              <select className="input" value={caseId} onChange={(e) => setCaseId(e.target.value)} aria-label="Investigation">
                <option value="">Add to investigation...</option>
                {(cases.data?.items || []).filter((c: any) => c.status !== "closed").map((c: any) => (
                  <option key={c.id} value={c.id}>#{c.id} {c.title}</option>
                ))}
              </select>
              <button className="btn shrink-0" disabled={!caseId || busy} onClick={addToCase}>Add</button>
            </div>
          )}
        </Card>

        <Card title="Investigation notes">
          {data.notes.length === 0 && <Empty>No notes yet.</Empty>}
          <ul className="space-y-2">
            {data.notes.map((n: any) => (
              <li key={n.id} className="rounded border border-line px-3 py-2 text-sm">
                <div className="text-xs text-muted">{n.author || "Unknown"} - {formatDate(n.created_at)}</div>
                <p className="mt-1 whitespace-pre-wrap break-words">{n.body}</p>
              </li>
            ))}
          </ul>
          {can("analyst") && (
            <form onSubmit={addNote} className="mt-3">
              <textarea className="input h-24" placeholder="Add a note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={10000} required />
              <button className="btn mt-2" disabled={busy || !note.trim()}>Add note</button>
            </form>
          )}
        </Card>

        <Card title="Indicator history">
          <ol className="max-h-96 space-y-2 overflow-auto text-sm">
            {data.history.map((h: any) => (
              <li key={h.id} className="border-l-2 border-line pl-3">
                <div className="capitalize">{h.event_type.replace(/_/g, " ")}
                  {h.event_type === "verdict_changed" && <span className="text-muted"> - {h.detail.from} to {h.detail.to}</span>}
                  {h.event_type === "feed_sighting" && <span className="text-muted"> - {h.detail.feed}</span>}
                  {h.event_type === "created" && h.detail.origin && <span className="text-muted"> - {h.detail.origin}</span>}
                  {h.event_type === "enriched" && <span className="text-muted"> - verdict {h.detail.verdict}</span>}
                </div>
                <div className="text-xs text-muted">{formatDate(h.created_at)}{h.actor ? ` - ${h.actor}` : " - system"}</div>
              </li>
            ))}
          </ol>
        </Card>
      </div>
      <Notice>External source links open the provider&apos;s own report page. The indicator itself is never linked.</Notice>
    </>
  );
}
