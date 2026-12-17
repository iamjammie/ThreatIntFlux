"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, Notice, PageTitle, Pagination, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"];
const PAGE_SIZE = 25;

export default function IndicatorsPage() {
  const { can } = useAuth();
  const router = useRouter();
  const [value, setValue] = useState("");
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [filters, setFilters] = useState({ q: "", type: "", verdict: "", severity: "", source: "", sort: "newest" });
  const [applied, setApplied] = useState(filters);
  const [page, setPage] = useState(1);

  const sources = useLoad<string[]>(() => api("/indicators/sources"), []);
  const list = useLoad<any>(
    () => api("/indicators", { params: { ...applied, page, page_size: PAGE_SIZE } }),
    [applied, page],
  );

  async function analyze(event: React.FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setSubmitError(null);
    try {
      const result = await api("/indicators/analyze", { method: "POST", body: { value } });
      router.push(`/indicators/${result.id}`);
    } catch (e: any) {
      setSubmitError(e?.message || "Analysis failed");
    } finally {
      setSubmitting(false);
    }
  }

  function applyFilters(event: React.FormEvent) {
    event.preventDefault();
    setPage(1);
    setApplied(filters);
  }

  const set = (key: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setFilters({ ...filters, [key]: e.target.value });

  return (
    <>
      <PageTitle title="Indicators" subtitle="Submit an indicator for analysis or search everything collected so far." />

      {can("analyst") && (
        <Card title="Analyze an indicator" subtitle="IPv4/IPv6 address, domain, URL, or MD5/SHA1/SHA256 hash. Defanged input (hxxp://, [.]) is accepted." className="mb-4">
          <ErrorBox message={submitError} />
          <form onSubmit={analyze} className="flex flex-col gap-2 sm:flex-row">
            <input className="input mono" placeholder="e.g. 8.8.8.8, example[.]com, hxxps://example[.]com/a, or a file hash"
              value={value} onChange={(e) => setValue(e.target.value)} maxLength={2100} required spellCheck={false} autoComplete="off" />
            <button className="btn btn-primary shrink-0" disabled={submitting || !value.trim()}>
              {submitting ? "Querying sources..." : "Analyze"}
            </button>
          </form>
          <p className="mt-2 text-xs text-muted">
            ThreatIntFlux only queries reputation APIs about the indicator. It never visits, executes or downloads it.
          </p>
        </Card>
      )}

      <Card title="Search and filter">
        <form onSubmit={applyFilters} className="mb-3 grid gap-2 md:grid-cols-6">
          <input className="input md:col-span-2" placeholder="Search value (substring)" value={filters.q} onChange={set("q")} spellCheck={false} />
          <select className="input" value={filters.type} onChange={set("type")} aria-label="Type">
            <option value="">All types</option>
            {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <select className="input" value={filters.verdict} onChange={set("verdict")} aria-label="Verdict">
            <option value="">All verdicts</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="clean">No detections</option>
            <option value="unknown">Unknown</option>
          </select>
          <select className="input" value={filters.source} onChange={set("source")} aria-label="Source">
            <option value="">All sources</option>
            {(sources.data || []).map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <div className="flex gap-2">
            <select className="input" value={filters.sort} onChange={set("sort")} aria-label="Sort">
              <option value="newest">Newest</option>
              <option value="oldest">Oldest</option>
              <option value="last_seen">Last seen</option>
              <option value="score">Score</option>
            </select>
            <button className="btn btn-primary">Apply</button>
          </div>
        </form>
        <ErrorBox message={list.error} />
        {list.data && list.data.items.length === 0 && (
          <Empty>No indicators match. Indicators arrive from threat feeds and analyst submissions.</Empty>
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr>
                  <th className="th">Indicator (defanged)</th><th className="th">Type</th><th className="th">Verdict</th>
                  <th className="th">Severity</th><th className="th">Sources</th><th className="th">First seen</th><th className="th">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((i: any) => (
                  <tr key={i.id} className="border-t border-line">
                    <td className="td max-w-md"><Link className="mono hover:text-accent" href={`/indicators/${i.id}`}>{i.defanged}</Link></td>
                    <td className="td text-muted">{i.type}</td>
                    <td className="td"><Badge kind="verdict" value={i.verdict} /></td>
                    <td className="td"><Badge kind="severity" value={i.severity} /></td>
                    <td className="td text-muted">{i.source_names.join(", ") || "-"}</td>
                    <td className="td whitespace-nowrap text-muted">{formatDate(i.first_seen)}</td>
                    <td className="td whitespace-nowrap text-muted">{formatDate(i.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {list.data && <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onChange={setPage} />}
      </Card>
      <Notice>
        Verdicts are the most severe result reported by any attached source. &quot;Unknown&quot; means no configured source
        returned data; first-seen and last-seen are shown only when a source reports them.
      </Notice>
    </>
  );
}
