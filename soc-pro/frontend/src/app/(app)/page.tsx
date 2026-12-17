"use client";

import Link from "next/link";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, Card, Empty, ErrorBox, PageTitle, SERIES, SEVERITY_COLORS, Stat, chartTheme, shortDate, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";

export default function DashboardPage() {
  const [days, setDays] = useState(14);
  const { data, error, loading, reload } = useLoad<any>(() => api("/dashboard/summary", { params: { days } }), [days]);
  const totals = data?.totals;

  return (
    <>
      <PageTitle
        title="SOC dashboard"
        subtitle={data ? `Live from the database - generated ${formatDate(data.generated_at)}` : "Loading..."}
        actions={
          <div className="flex items-center gap-2">
            <select className="input w-auto" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Time range">
              {[7, 14, 30, 90].map((d) => <option key={d} value={d}>Last {d} days</option>)}
            </select>
            <button className="btn" onClick={reload} disabled={loading}>Refresh</button>
          </div>
        }
      />
      <ErrorBox message={error} />
      {totals && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
            <Stat label="Indicators collected" value={totals.indicators} />
            <Stat label="Malicious IPs" value={totals.malicious_ips} />
            <Stat label="Suspicious domains" value={totals.suspicious_domains} hint="Suspicious or malicious" />
            <Stat label="Malicious URLs" value={totals.malicious_urls} />
            <Stat label="File hashes analyzed" value={totals.file_hashes} />
            <Stat label="Active alerts" value={totals.active_alerts} hint="Not yet resolved" />
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <Card title="Threat activity over time" subtitle="New indicators, flagged indicators and alerts per day (UTC)" className="lg:col-span-2">
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={data.activity} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
                    <CartesianGrid stroke={chartTheme.grid} vertical={false} />
                    <XAxis dataKey="date" tickFormatter={shortDate} tick={chartTheme.axis} stroke={chartTheme.grid} />
                    <YAxis allowDecimals={false} tick={chartTheme.axis} stroke={chartTheme.grid} />
                    <Tooltip {...chartTheme.tooltip} />
                    <Legend wrapperStyle={{ fontSize: 12, color: "#9c9c9c" }} />
                    <Line type="monotone" dataKey="new_indicators" name="New indicators" stroke={SERIES[0]} strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="flagged_indicators" name="Flagged (malicious or suspicious)" stroke={SERIES[1]} strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="alerts" name="Alerts raised" stroke={SERIES[2]} strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card title="Threat severity distribution" subtitle="Active alerts by severity">
              <div className="h-72">
                {totals.active_alerts === 0 ? <Empty>No active alerts.</Empty> : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.severity_distribution} layout="vertical" margin={{ top: 8, right: 32, bottom: 0, left: 8 }}>
                      <CartesianGrid stroke={chartTheme.grid} horizontal={false} />
                      <XAxis type="number" allowDecimals={false} tick={chartTheme.axis} stroke={chartTheme.grid} />
                      <YAxis type="category" dataKey="severity" width={64} tick={{ ...chartTheme.axis, textTransform: "capitalize" } as any} stroke={chartTheme.grid} />
                      <Tooltip {...chartTheme.tooltip} />
                      <Bar dataKey="count" name="Active alerts" radius={[0, 4, 4, 0]} barSize={22}>
                        {data.severity_distribution.map((row: any) => <Cell key={row.severity} fill={SEVERITY_COLORS[row.severity]} />)}
                        <LabelList dataKey="count" position="right" fill="#efefef" fontSize={12} />
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Card>
          </div>

          <Card title="Latest active alerts" className="mt-4" actions={<Link className="text-xs text-accent hover:underline" href="/alerts">View all alerts</Link>}>
            {data.recent_alerts.length === 0 ? <Empty>No active alerts. Alerts appear when a source reports an indicator as malicious or its verdict changes.</Empty> : (
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">Sources</th><th className="th">Status</th><th className="th">Raised</th></tr></thead>
                  <tbody>
                    {data.recent_alerts.map((a: any) => (
                      <tr key={a.id} className="border-t border-line">
                        <td className="td"><Badge kind="severity" value={a.severity} /></td>
                        <td className="td"><Link className="break-all hover:text-accent" href={`/alerts?id=${a.id}`}>{a.title}</Link></td>
                        <td className="td text-muted">{a.source_names.join(", ") || "-"}</td>
                        <td className="td"><Badge kind="plain" value={a.status} /></td>
                        <td className="td whitespace-nowrap text-muted">{formatDate(a.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </>
  );
}
