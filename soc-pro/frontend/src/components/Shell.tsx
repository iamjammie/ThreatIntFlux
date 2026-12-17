"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Badge } from "./ui";

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/indicators", label: "Indicators" },
  { href: "/alerts", label: "Alerts" },
  { href: "/investigations", label: "Investigations" },
  { href: "/feeds", label: "Threat feeds" },
  { href: "/analytics", label: "Analytics" },
  { href: "/settings", label: "Settings" },
];

function Notifications() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<{ items: any[]; unread: number }>({ items: [], unread: 0 });

  const load = useCallback(async () => {
    try {
      setData(await api("/notifications", { params: { limit: 15 } }));
    } catch {
      /* the bell is best-effort */
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 30000);
    return () => window.clearInterval(timer);
  }, [load]);

  async function markAll() {
    await api("/notifications/read-all", { method: "POST" });
    load();
  }

  return (
    <div className="relative">
      <button className="btn" aria-label={`Notifications, ${data.unread} unread`} onClick={() => setOpen(!open)}>
        Notifications
        {data.unread > 0 && (
          <span className="rounded-full bg-critical px-1.5 text-xs font-semibold text-white">{data.unread}</span>
        )}
      </button>
      {open && (
        <div className="absolute right-0 z-[1100] mt-2 w-96 max-w-[90vw] rounded-lg border border-line bg-surface shadow-xl">
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="text-sm font-semibold">Notifications</span>
            <button className="text-xs text-accent hover:underline" onClick={markAll}>Mark all read</button>
          </div>
          <ul className="max-h-96 overflow-auto">
            {data.items.length === 0 && <li className="px-3 py-6 text-center text-sm text-muted">No notifications yet.</li>}
            {data.items.map((n) => (
              <li key={n.id} className={`border-b border-line px-3 py-2 text-sm ${n.is_read ? "opacity-60" : ""}`}>
                <Link onClick={() => setOpen(false)} className="block hover:text-accent"
                  href={n.investigation_id ? `/investigations/${n.investigation_id}` : n.alert_id ? `/alerts?id=${n.alert_id}` : "/alerts"}>
                  <div className="flex items-start justify-between gap-2">
                    <span className="break-words">{n.title}</span>
                    {n.severity && <Badge kind="severity" value={n.severity} />}
                  </div>
                  <div className="mt-0.5 text-xs text-muted">{formatDate(n.created_at)}</div>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const { user, loading, logout } = useAuth();
  const pathname = usePathname();
  const router = useRouter();

  useEffect(() => {
    if (!loading && !user) router.replace("/login");
  }, [loading, user, router]);

  if (loading || !user) {
    return <div className="flex min-h-screen items-center justify-center text-sm text-muted">Loading...</div>;
  }

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="border-b border-line bg-surface md:w-56 md:shrink-0 md:border-b-0 md:border-r">
        <div className="px-4 py-4">
          <div className="text-lg font-semibold">ThreatIntFlux</div>
          <div className="text-xs text-muted">Threat intelligence console</div>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-2 pb-2 md:block md:space-y-1">
          {NAV.map((item) => {
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link key={item.href} href={item.href} aria-current={active ? "page" : undefined}
                className={`block whitespace-nowrap rounded-md px-3 py-2 text-sm ${active ? "bg-raised font-medium text-ink" : "text-muted hover:bg-raised hover:text-ink"}`}>
                {item.label}
              </Link>
            );
          })}
        </nav>
      </aside>
      <div className="min-w-0 flex-1">
        <header className="flex items-center justify-end gap-3 border-b border-line px-4 py-2">
          <Notifications />
          <div className="text-right text-xs">
            <div className="text-ink">{user.full_name}</div>
            <div className="capitalize text-muted">{user.role}</div>
          </div>
          <button className="btn" onClick={logout}>Sign out</button>
        </header>
        <main className="mx-auto max-w-7xl p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
