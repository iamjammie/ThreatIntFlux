"use client";

import dynamic from "next/dynamic";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, Dot, Empty, ErrorBox, PageTitle, SERIES, SEVERITY_COLORS, VERDICT_COLORS, VERDICT_LABEL, chartTheme, shortDate, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";

const GeoMap = dynamic(() => import("@/components/GeoMap"), { ssr: false, loading: () => <Empty>Loading map...</Empty> });

const axis = { tick: chartTheme.axis, stroke: chartTheme.grid };
const legendStyle = { fontSize: 12, color: "#9c9c9c" };

function HBar({ data, labelKey, color = SERIES[0], name }: { data: any[]; labelKey: string; color?: string; name: string }) {
  if (!data.length) return <Empty>No data reported by sources in this period.</Empty>;
  return (
    <div style={{ height: Math.max(160, data.length * 30 + 30) }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 40, bottom: 0, left: 8 }}>
          <CartesianGrid stroke={chartTheme.grid} horizontal={false} />
          <XAxis type="number" allowDecimals={false} {...axis} />
          <YAxis type="category" dataKey={labelKey} width={140} {...axis} />
          <Tooltip {...chartTheme.tooltip} />
          <Bar dataKey="count" name={name} fill={color} radius={[0, 4, 4, 0]} barSize={16}>
            <LabelList dataKey="count" position="right" fill="#efefef" fontSize={11} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function AnalyticsPage() {
  const [days, setDays] = useState(30);
  const { data, error } = useLoad<any>(() => api("/analytics/overview", { params: { days } }), [days]);
  const geo = useLoad<any>(() => api("/analytics/geo"), []);
  const feeds: string[] = (data?.ingestion.feeds || []).slice(0, SERIES.length);
  const hiddenFeeds = (data?.ingestion.feeds || []).length - feeds.length;

  return (
    <>
      <PageTitle title="Analytics" subtitle={data ? `Computed from the database - generated ${formatDate(data.generated_at)}` : "Loading..."}
        actions={<select className="input w-auto" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Time range">
          {[7, 30, 90, 180, 365].map((d) => <option key={d} value={d}>Last {d} days</option>)}
        </select>} />
      <ErrorBox message={error || geo.error} />
      {data && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Threat trends" subtitle="New indicators per day by current verdict" className="lg:col-span-2">
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={data.trend} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                  <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                  <XAxis dataKey="date" tickFormatter={shortDate} {...axis} />
                  <YAxis allowDecimals={false} {...axis} />
                  <Tooltip {...chartTheme.tooltip} />
                  <Legend wrapperStyle={legendStyle} />
                  {(["malicious", "suspicious", "clean", "unknown"] as const).map((v) => (
                    <Line key={v} type="monotone" dataKey={v} name={VERDICT_LABEL[v]} stroke={VERDICT_COLORS[v]} strokeWidth={2} dot={false}
                      strokeDasharray={v === "unknown" ? "4 3" : undefined} />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card title="Daily indicator ingestion" subtitle="New indicators added per feed, from the feed update log" className="lg:col-span-2">
            {feeds.length === 0 ? <Empty>No feed updates recorded in this period.</Empty> : (
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.ingestion.series} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                    <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                    <XAxis dataKey="date" tickFormatter={shortDate} {...axis} />
                    <YAxis allowDecimals={false} {...axis} />
                    <Tooltip {...chartTheme.tooltip} />
                    <Legend wrapperStyle={legendStyle} />
                    {feeds.map((feed, index) => (
                      <Bar key={feed} dataKey={(row: any) => row[feed] ?? 0} name={feed} stackId="feeds" fill={SERIES[index]} stroke="#191919" strokeWidth={1} maxBarSize={28} />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
            {hiddenFeeds > 0 && <p className="mt-2 text-xs text-muted">{hiddenFeeds} more feed(s) not charted; see the source table below.</p>}
          </Card>

          <Card title="Indicator categories" subtitle="Threat categories as reported by sources (flagged indicators)">
            <HBar data={data.categories} labelKey="category" name="Indicators" />
          </Card>
          <Card title="Associated malware families" subtitle="As named by sources (flagged indicators)">
            <HBar data={data.malware_families} labelKey="family" name="Indicators" color={SERIES[2]} />
          </Card>

          <Card title="Indicators by type" subtitle="All indicators in the database">
            <HBar data={data.indicator_types} labelKey="type" name="Indicators" />
          </Card>
          <Card title="Threat severity distribution" subtitle={`Alerts raised in the last ${data.days} days`}>
            {data.alert_severity.every((s: any) => s.count === 0) ? <Empty>No alerts in this period.</Empty> : (
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.alert_severity} layout="vertical" margin={{ top: 4, right: 40, bottom: 0, left: 8 }}>
                    <CartesianGrid stroke={chartTheme.grid} horizontal={false} />
                    <XAxis type="number" allowDecimals={false} {...axis} />
                    <YAxis type="category" dataKey="severity" width={70} {...axis} />
                    <Tooltip {...chartTheme.tooltip} />
                    <Bar dataKey="count" name="Alerts" radius={[0, 4, 4, 0]} barSize={18}>
                      {data.alert_severity.map((s: any) => <Cell key={s.severity} fill={SEVERITY_COLORS[s.severity]} />)}
                      <LabelList dataKey="count" position="right" fill="#efefef" fontSize={11} />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </Card>

          <Card title="Historical alert activity" subtitle="Alerts raised per day" className="lg:col-span-2">
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.alerts_by_day} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                  <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                  <XAxis dataKey="date" tickFormatter={shortDate} {...axis} />
                  <YAxis allowDecimals={false} {...axis} />
                  <Tooltip {...chartTheme.tooltip} />
                  <Bar dataKey="alerts" name="Alerts raised" fill={SERIES[0]} radius={[4, 4, 0, 0]} maxBarSize={24} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card title="Source comparison" className="lg:col-span-2"
            subtitle="Measured from stored data: coverage, verdict mix, overlap with other sources and feed run success. These are observations, not a quality score.">
            {data.sources.length === 0 ? <Empty>No source has returned data yet.</Empty> : (
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead><tr>
                    <th className="th">Source</th><th className="th">Kind</th><th className="th">Indicators</th><th className="th">Malicious</th>
                    <th className="th">Suspicious</th><th className="th">No detections</th><th className="th">Also seen by another source</th>
                    <th className="th">Feed runs succeeded</th><th className="th">Last update</th>
                  </tr></thead>
                  <tbody>
                    {data.sources.map((s: any) => (
                      <tr key={s.source} className="border-t border-line">
                        <td className="td">{s.source}</td>
                        <td className="td text-muted">{s.source_type}</td>
                        <td className="td tabular-nums">{s.indicators.toLocaleString()}</td>
                        <td className="td tabular-nums">{s.malicious.toLocaleString()}</td>
                        <td className="td tabular-nums">{s.suspicious.toLocaleString()}</td>
                        <td className="td tabular-nums">{s.clean.toLocaleString()}</td>
                        <td className="td tabular-nums">{s.corroboration_rate === null ? "-" : `${s.corroboration_rate}% (${s.corroborated})`}</td>
                        <td className="td tabular-nums">{s.run_success_rate === null ? "-" : `${s.run_success_rate}% of ${s.runs}`}</td>
                        <td className="td whitespace-nowrap text-muted">{formatDate(s.last_update)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card title="Approximate geolocation of flagged indicators" className="lg:col-span-2"
            subtitle="Where flagged infrastructure is registered or hosted, according to the cited source.">
            <p className="mb-3 rounded border border-warning px-3 py-2 text-xs text-ink">
              <strong>Approximate only.</strong> {geo.data?.notice || "Geolocation is approximate and is not the confirmed physical location of an attacker."}
            </p>
            {geo.data && geo.data.countries.length === 0 && geo.data.points.length === 0
              ? <Empty>No source has reported geolocation for a flagged indicator yet.</Empty>
              : geo.data && <GeoMap countries={geo.data.countries} points={geo.data.points} />}
            {geo.data && geo.data.countries.length > 0 && (
              <>
                <div className="mt-3 flex flex-wrap gap-4 text-xs text-muted">
                  <span className="flex items-center gap-1.5"><Dot color="#338ced" /> Country-level count (bubble at country centre)</span>
                  <span className="flex items-center gap-1.5"><Dot color={VERDICT_COLORS.malicious} /> Malicious, source-reported coordinates</span>
                  <span className="flex items-center gap-1.5"><Dot color={VERDICT_COLORS.suspicious} /> Suspicious, source-reported coordinates</span>
                </div>
                <table className="mt-3 w-full max-w-sm">
                  <thead><tr><th className="th">Country (registration)</th><th className="th">Flagged indicators</th></tr></thead>
                  <tbody>
                    {geo.data.countries.slice(0, 15).map((c: any) => (
                      <tr key={c.country_code} className="border-t border-line"><td className="td">{c.country_code}</td><td className="td tabular-nums">{c.count}</td></tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
