import React, { useState } from "react";
import { Users } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Card, PageHeader, PageState, Table } from "../components/ui";
import { ROLES } from "../lib/format";

export default function AdminUsers() {
  const { token, user: me, logout, refreshUser } = useAuth();
  const users = useApiData("/api/users/");
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const changeRole = async (user, role) => {
    setBusyId(user.id);
    setError("");
    setNotice("");
    try {
      await apiSend("PATCH", `/api/users/${user.id}/role`, token, { role });
      setNotice(`${user.full_name} is now ${ROLES.find((r) => r.value === role)?.label ?? role}.`);
      await users.reload();
      if (user.id === me?.id) await refreshUser();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader title="User Management" icon={Users} simulated={false} description="Assign roles. Admins and managers can delete incidents; only admins manage users." />
      <Card title={users.data ? `${users.data.length} users` : "Users"} icon={Users}>
        {error && <div className="mb-3 text-xs text-red-400">{error}</div>}
        {notice && <div className="mb-3 text-xs text-emerald-400">{notice}</div>}
        <PageState {...users}>
          <Table
            rowKey={(u) => u.id}
            rows={users.data}
            columns={[
              {
                key: "full_name",
                label: "Name",
                render: (u) => (
                  <span>
                    {u.full_name}
                    {u.id === me?.id && <span className="text-[10px] text-indigo-400 ml-1.5">(you)</span>}
                  </span>
                ),
              },
              { key: "email", label: "Email", className: "font-mono text-slate-400" },
              {
                key: "role",
                label: "Role",
                render: (u) => (
                  <select
                    value={u.role}
                    disabled={busyId === u.id}
                    onChange={(e) => changeRole(u, e.target.value)}
                    aria-label={`Role for ${u.full_name}`}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 outline-none focus:border-indigo-500 disabled:opacity-50"
                  >
                    {ROLES.map((r) => (
                      <option key={r.value} value={r.value}>{r.label}</option>
                    ))}
                  </select>
                ),
              },
            ]}
          />
        </PageState>
      </Card>
    </div>
  );
}
