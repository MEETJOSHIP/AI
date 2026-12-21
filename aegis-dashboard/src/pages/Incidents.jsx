import React, { useMemo, useState } from "react";
import { AlertTriangle, Plus, Trash2, X, RefreshCw } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import {
  Button, Card, EmptyState, PageHeader, PageState, SeverityBadge, StatusBadge, inputClass,
} from "../components/ui";
import { SEVERITIES, STATUSES, formatDateTime, humanize, timeAgo } from "../lib/format";

const PAGE_SIZE = 20;

const selectClass =
  "bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 outline-none focus:border-indigo-500";

function NewIncidentForm({ users, onCreated, onCancel }) {
  const { logout } = useAuth();
  const [form, setForm] = useState({ title: "", description: "", severity: "medium", assigned_to: "" });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const update = (field) => (e) => setForm((f) => ({ ...f, [field]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      await apiSend("POST", "/api/incidents/", {
        title: form.title.trim(),
        description: form.description.trim(),
        severity: form.severity,
        assigned_to: form.assigned_to || null,
      });
      onCreated();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card title="New incident" icon={Plus} actions={<Button variant="ghost" onClick={onCancel} aria-label="Close"><X className="w-4 h-4" /></Button>}>
      <form onSubmit={submit} className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <div className="md:col-span-2">
          <label className="text-[11px] uppercase tracking-wider text-slate-500 mb-1 block">Title</label>
          <input className={inputClass} value={form.title} onChange={update("title")} required maxLength={200} placeholder="Suspicious login on VPN gateway" />
        </div>
        <div className="md:col-span-2">
          <label className="text-[11px] uppercase tracking-wider text-slate-500 mb-1 block">Description</label>
          <textarea className={`${inputClass} min-h-20`} value={form.description} onChange={update("description")} maxLength={5000} />
        </div>
        <div>
          <label className="text-[11px] uppercase tracking-wider text-slate-500 mb-1 block">Severity</label>
          <select className={inputClass} value={form.severity} onChange={update("severity")}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{humanize(s)}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="text-[11px] uppercase tracking-wider text-slate-500 mb-1 block">Assignee</label>
          <select className={inputClass} value={form.assigned_to} onChange={update("assigned_to")}>
            <option value="">Unassigned</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>{u.full_name}</option>
            ))}
          </select>
        </div>
        {error && <div className="md:col-span-2 text-xs text-red-400">{error}</div>}
        <div className="md:col-span-2 flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onCancel}>Cancel</Button>
          <Button type="submit" disabled={saving || !form.title.trim()}>{saving ? "Creating..." : "Create incident"}</Button>
        </div>
      </form>
    </Card>
  );
}

export default function Incidents() {
  const { user, logout } = useAuth();
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [expanded, setExpanded] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const [actionError, setActionError] = useState("");
  const [page, setPage] = useState(0);

  const filters = new URLSearchParams();
  if (statusFilter) filters.set("status", statusFilter);
  if (severityFilter) filters.set("severity", severityFilter);
  const qs = filters.toString();
  const query = new URLSearchParams(filters);
  query.set("limit", String(PAGE_SIZE));
  query.set("offset", String(page * PAGE_SIZE));

  const incidents = useApiData(`/api/incidents/?${query}`, { interval: 10000 });
  const items = incidents.data?.items;
  const total = incidents.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  // If deletions shrink the list below the current page, step back.
  if (incidents.data && page > 0 && page >= pages) setPage(pages - 1);
  const users = useApiData("/api/users/");

  const userById = useMemo(() => Object.fromEntries((users.data ?? []).map((u) => [u.id, u])), [users.data]);
  const canDelete = user && ["admin", "manager"].includes(user.role);

  const mutate = async (id, method, body) => {
    setBusyId(id);
    setActionError("");
    try {
      await apiSend(method, `/api/incidents/${id}`, body);
      await incidents.reload();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setActionError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const remove = (incident) => {
    if (window.confirm(`Delete incident "${incident.title}"? This cannot be undone.`)) {
      mutate(incident.id, "DELETE");
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incidents"
        icon={AlertTriangle}
        simulated={false}
        description="Create, assign, triage and resolve incidents. Changes are saved to the database."
        actions={
          <>
            <Button variant="secondary" onClick={incidents.reload} aria-label="Refresh"><RefreshCw className="w-3.5 h-3.5" /></Button>
            <Button onClick={() => setShowForm(true)} disabled={showForm}><Plus className="w-3.5 h-3.5" /> New incident</Button>
          </>
        }
      />

      {showForm && (
        <NewIncidentForm
          users={users.data ?? []}
          onCancel={() => setShowForm(false)}
          onCreated={() => {
            setShowForm(false);
            incidents.reload();
          }}
        />
      )}

      <Card
        title={incidents.data ? `${total} incident${total === 1 ? "" : "s"}` : "Incidents"}
        actions={
          <>
            <select className={selectClass} value={statusFilter} onChange={(e) => { setStatusFilter(e.target.value); setPage(0); }} aria-label="Filter by status">
              <option value="">All statuses</option>
              {STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
            </select>
            <select className={selectClass} value={severityFilter} onChange={(e) => { setSeverityFilter(e.target.value); setPage(0); }} aria-label="Filter by severity">
              <option value="">All severities</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
            </select>
          </>
        }
      >
        {actionError && <div className="mb-3 text-xs text-red-400">{actionError}</div>}
        <PageState {...incidents}>
          {items?.length === 0 ? (
            <EmptyState>
              {qs ? "No incidents match these filters." : "No incidents yet. Create one, or run the Attack Simulator."}
            </EmptyState>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {items?.map((inc) => {
                const busy = busyId === inc.id;
                const isOpen = expanded === inc.id;
                return (
                  <div key={inc.id} className={`py-3 ${busy ? "opacity-60" : ""}`}>
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        className="flex-1 min-w-48 text-left"
                        onClick={() => setExpanded(isOpen ? null : inc.id)}
                        aria-expanded={isOpen}
                      >
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={inc.severity} />
                          <span className="text-sm text-slate-200">{inc.title}</span>
                        </div>
                        <div className="text-[10px] font-mono text-slate-600 mt-1">
                          Opened {timeAgo(inc.created_at)} · updated {timeAgo(inc.updated_at)}
                        </div>
                      </button>

                      <StatusBadge status={inc.status} />

                      <select
                        className={selectClass}
                        value={inc.status}
                        disabled={busy}
                        onChange={(e) => mutate(inc.id, "PATCH", { status: e.target.value })}
                        aria-label="Status"
                      >
                        {STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
                      </select>

                      <select
                        className={selectClass}
                        value={inc.severity}
                        disabled={busy}
                        onChange={(e) => mutate(inc.id, "PATCH", { severity: e.target.value })}
                        aria-label="Severity"
                      >
                        {SEVERITIES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
                      </select>

                      <select
                        className={`${selectClass} max-w-40`}
                        value={inc.assigned_to ?? ""}
                        disabled={busy}
                        onChange={(e) => mutate(inc.id, "PATCH", { assigned_to: e.target.value || null })}
                        aria-label="Assignee"
                      >
                        <option value="">Unassigned</option>
                        {(users.data ?? []).map((u) => <option key={u.id} value={u.id}>{u.full_name}</option>)}
                      </select>

                      {canDelete && (
                        <button
                          onClick={() => remove(inc)}
                          disabled={busy}
                          className="text-slate-600 hover:text-red-400 disabled:opacity-50"
                          aria-label={`Delete ${inc.title}`}
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>

                    {isOpen && (
                      <div className="mt-3 ml-1 pl-3 border-l border-slate-800 text-xs text-slate-400 space-y-1">
                        <div className="whitespace-pre-wrap">{inc.description || <span className="text-slate-600">No description.</span>}</div>
                        <div className="text-[10px] font-mono text-slate-600 pt-1">
                          ID {inc.id} · created {formatDateTime(inc.created_at)} · assignee{" "}
                          {inc.assigned_to ? userById[inc.assigned_to]?.full_name ?? "unknown user" : "none"}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          {total > PAGE_SIZE && (
            <div className="flex items-center justify-between pt-3 mt-1 border-t border-slate-800 text-xs text-slate-500">
              <span>
                Showing {page * PAGE_SIZE + 1}–{Math.min(total, (page + 1) * PAGE_SIZE)} of {total}
              </span>
              <div className="flex gap-2">
                <Button variant="secondary" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>Prev</Button>
                <Button variant="secondary" disabled={page >= pages - 1} onClick={() => setPage((p) => p + 1)}>Next</Button>
              </div>
            </div>
          )}
        </PageState>
      </Card>
    </div>
  );
}
