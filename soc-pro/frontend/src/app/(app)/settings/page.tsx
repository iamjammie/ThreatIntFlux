"use client";

import { useState } from "react";
import { Badge, Card, Empty, ErrorBox, Notice, PageTitle, Pagination, useLoad } from "@/components/ui";
import { api, formatDate } from "@/lib/api";
import { useAuth } from "@/lib/auth";

function Preferences() {
  const { user, refresh } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [passwords, setPasswords] = useState({ current_password: "", new_password: "" });
  if (!user) return null;

  async function update(body: any) {
    setError(null);
    setSaved(false);
    try {
      await api("/auth/me/preferences", { method: "PATCH", body });
      await refresh();
      setSaved(true);
    } catch (e: any) {
      setError(e?.message || "Could not save");
    }
  }

  async function changePassword(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setSaved(false);
    try {
      await api("/auth/change-password", { method: "POST", body: passwords });
      setPasswords({ current_password: "", new_password: "" });
      setSaved(true);
    } catch (e: any) {
      setError(e?.message || "Could not change the password");
    }
  }

  return (
    <Card title="Notification preferences" subtitle={`Signed in as ${user.email}`}>
      <ErrorBox message={error} />
      {saved && <Notice>Saved.</Notice>}
      <div className="grid gap-4 md:grid-cols-3">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={user.notify_in_app} onChange={(e) => update({ notify_in_app: e.target.checked })} />
          In-app notifications
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={user.notify_email} onChange={(e) => update({ notify_email: e.target.checked })} />
          Email notifications (requires SMTP)
        </label>
        <div>
          <label className="label" htmlFor="min-sev">Notify me from severity</label>
          <select id="min-sev" className="input" value={user.min_severity} onChange={(e) => update({ min_severity: e.target.value })}>
            <option value="low">Low and above (everything)</option><option value="medium">Medium and above</option>
            <option value="high">High and above</option><option value="critical">Critical only</option>
          </select>
        </div>
      </div>
      <form onSubmit={changePassword} className="mt-5 grid gap-2 border-t border-line pt-4 md:grid-cols-3">
        <input className="input" type="password" placeholder="Current password" autoComplete="current-password" required
          value={passwords.current_password} onChange={(e) => setPasswords({ ...passwords, current_password: e.target.value })} />
        <input className="input" type="password" placeholder="New password (12+ characters)" autoComplete="new-password" required minLength={12}
          value={passwords.new_password} onChange={(e) => setPasswords({ ...passwords, new_password: e.target.value })} />
        <button className="btn">Change password</button>
      </form>
    </Card>
  );
}

function Integrations() {
  const { data, error, reload } = useLoad<any>(() => api("/integrations"), []);
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [actionError, setActionError] = useState<string | null>(null);

  async function save(provider: string) {
    setActionError(null);
    try {
      await api(`/integrations/${provider}`, { method: "PUT", body: { api_key: keys[provider] } });
      setKeys({ ...keys, [provider]: "" });
      reload();
    } catch (e: any) {
      setActionError(e?.message || "Could not save the key");
    }
  }
  async function remove(provider: string) {
    setActionError(null);
    try {
      await api(`/integrations/${provider}`, { method: "DELETE" });
      reload();
    } catch (e: any) {
      setActionError(e?.message || "Could not remove the key");
    }
  }

  return (
    <Card title="Integrations" subtitle="API keys are encrypted at rest and are never shown again after saving.">
      <ErrorBox message={error || actionError} />
      <div className="space-y-3">
        {(data?.items || []).map((item: any) => (
          <div key={item.provider} className="rounded border border-line p-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">{item.label}</span>
              <Badge kind="plain" value={item.configured ? `configured (${item.origin})` : "not configured"} />
              {item.updated_at && <span className="text-xs text-muted">updated {formatDate(item.updated_at)}</span>}
            </div>
            <div className="mt-1 text-xs text-muted">Used by {item.used_by.join(", ")} for: {item.indicator_types.join(", ")}</div>
            <div className="mt-2 flex gap-2">
              <input className="input mono" type="password" autoComplete="off" placeholder="Paste a new key"
                value={keys[item.provider] || ""} onChange={(e) => setKeys({ ...keys, [item.provider]: e.target.value })} />
              <button className="btn btn-primary shrink-0" disabled={(keys[item.provider] || "").length < 8} onClick={() => save(item.provider)}>Save</button>
              {item.origin === "database" && <button className="btn btn-danger shrink-0" onClick={() => remove(item.provider)}>Remove</button>}
            </div>
          </div>
        ))}
      </div>
      {data && (
        <p className="mt-3 text-xs text-muted">
          SMTP: {data.smtp_configured ? `configured (${data.smtp_host})` : "not configured - email notifications are disabled. Set SMTP_* in the environment."}
        </p>
      )}
    </Card>
  );
}

function Users() {
  const { data, error, reload } = useLoad<any[]>(() => api("/users"), []);
  const [form, setForm] = useState({ email: "", full_name: "", password: "", role: "analyst" });
  const [actionError, setActionError] = useState<string | null>(null);

  async function act(action: () => Promise<any>) {
    setActionError(null);
    try {
      await action();
      reload();
    } catch (e: any) {
      setActionError(e?.message || "Action failed");
    }
  }
  const create = (e: React.FormEvent) => { e.preventDefault(); return act(async () => {
    await api("/users", { method: "POST", body: form });
    setForm({ email: "", full_name: "", password: "", role: "analyst" });
  }); };

  return (
    <Card title="Users and roles" subtitle="Admin: full control. Analyst: analyze, triage, investigate. Viewer: read-only.">
      <ErrorBox message={error || actionError} />
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead><tr><th className="th">User</th><th className="th">Role</th><th className="th">Status</th><th className="th">Last sign-in</th><th className="th" /></tr></thead>
          <tbody>
            {(data || []).map((u) => (
              <tr key={u.id} className="border-t border-line">
                <td className="td">{u.full_name}<div className="text-xs text-muted">{u.email}</div></td>
                <td className="td">
                  <select className="input w-auto" value={u.role} aria-label={`Role for ${u.email}`}
                    onChange={(e) => act(() => api(`/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } }))}>
                    <option value="admin">admin</option><option value="analyst">analyst</option><option value="viewer">viewer</option>
                  </select>
                </td>
                <td className="td"><Badge kind="plain" value={u.is_active ? "active" : "disabled"} /></td>
                <td className="td whitespace-nowrap text-muted">{formatDate(u.last_login_at)}</td>
                <td className="td text-right">
                  <button className="btn" onClick={() => act(() => api(`/users/${u.id}`, { method: "PATCH", body: { is_active: !u.is_active } }))}>
                    {u.is_active ? "Disable" : "Enable"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <form onSubmit={create} className="mt-4 grid gap-2 border-t border-line pt-4 md:grid-cols-5">
        <input className="input" placeholder="Full name" required value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />
        <input className="input" type="email" placeholder="Email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        <input className="input" type="password" placeholder="Initial password (12+)" required minLength={12} autoComplete="new-password"
          value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        <select className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} aria-label="Role">
          <option value="analyst">analyst</option><option value="viewer">viewer</option><option value="admin">admin</option>
        </select>
        <button className="btn btn-primary">Add user</button>
      </form>
    </Card>
  );
}

function AuditLog() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const { data, error } = useLoad<any>(() => api("/audit-logs", { params: { page, page_size: 25, action } }), [page, action]);
  return (
    <Card title="Audit log" subtitle="Sign-ins, configuration changes and analyst actions."
      actions={<input className="input w-56" placeholder="Filter by action prefix, e.g. alert." value={action}
        onChange={(e) => { setPage(1); setAction(e.target.value); }} />}>
      <ErrorBox message={error} />
      {data && data.items.length === 0 ? <Empty>No audit entries.</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead><tr><th className="th">Time</th><th className="th">User</th><th className="th">Action</th><th className="th">Resource</th><th className="th">Detail</th><th className="th">IP</th></tr></thead>
            <tbody>
              {(data?.items || []).map((row: any) => (
                <tr key={row.id} className="border-t border-line">
                  <td className="td whitespace-nowrap text-muted">{formatDate(row.created_at)}</td>
                  <td className="td">{row.user_email || "-"}</td>
                  <td className="td mono">{row.action}</td>
                  <td className="td text-muted">{row.resource_type ? `${row.resource_type} ${row.resource_id || ""}` : "-"}</td>
                  <td className="td mono text-xs text-muted">{Object.keys(row.detail).length ? JSON.stringify(row.detail) : "-"}</td>
                  <td className="td text-muted">{row.ip_address || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && <Pagination page={page} pageSize={25} total={data.total} onChange={setPage} />}
    </Card>
  );
}

export default function SettingsPage() {
  const { can } = useAuth();
  return (
    <>
      <PageTitle title="Settings" subtitle="Your notification preferences, plus platform administration for admins." />
      <div className="space-y-4">
        <Preferences />
        {can("admin") ? (<><Integrations /><Users /><AuditLog /></>) : (
          <Notice>Integrations, user management and the audit log are available to administrators.</Notice>
        )}
      </div>
    </>
  );
}
