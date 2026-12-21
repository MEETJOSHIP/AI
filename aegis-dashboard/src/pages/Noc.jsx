import React, { useState } from "react";
import { Network, Server, Activity, Cpu, Plus, Trash2 } from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Button, Card, PageHeader, PageState, ProgressBar, StatTile, StatusBadge, Table, inputClass } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP, humanize, timeAgo } from "../lib/format";

const EDIT_ROLES = ["admin", "noc_engineer"];
const ZONES = ["local", "internet", "saas"];
const KINDS = ["service", "web", "database", "dns", "api"];
const dash = (v, suffix = "") => (v == null ? "—" : `${v}${suffix}`);

function formatUptime(seconds) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

function AddTargetForm({ onAdded }) {
  const { logout } = useAuth();
  const [form, setForm] = useState({ name: "", host: "", port: "443", zone: "internet", kind: "web" });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const update = (field) => (e) => setForm((f) => ({ ...f, [field]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      await apiSend("POST", "/api/noc/targets", { ...form, name: form.name.trim(), host: form.host.trim(), port: Number(form.port) });
      setForm((f) => ({ ...f, name: "", host: "" }));
      onAdded();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={submit} className="grid grid-cols-2 md:grid-cols-6 gap-2 items-end pt-3 mt-3 border-t border-slate-800">
      <input className={`${inputClass} md:col-span-2`} placeholder="Name" aria-label="Target name" value={form.name} onChange={update("name")} required maxLength={100} />
      <input className={`${inputClass} md:col-span-2`} placeholder="Host or IP" aria-label="Target host" value={form.host} onChange={update("host")} required maxLength={253} />
      <input className={inputClass} type="number" min={1} max={65535} aria-label="Target port" value={form.port} onChange={update("port")} required />
      <select className={inputClass} aria-label="Target zone" value={form.zone} onChange={update("zone")}>
        {ZONES.map((z) => <option key={z} value={z}>{humanize(z)}</option>)}
      </select>
      <select className={`${inputClass} md:col-span-2`} aria-label="Target kind" value={form.kind} onChange={update("kind")}>
        {KINDS.map((k) => <option key={k} value={k}>{humanize(k)}</option>)}
      </select>
      <Button type="submit" className="md:col-span-1" disabled={saving}><Plus className="w-3.5 h-3.5" /> {saving ? "Checking..." : "Add target"}</Button>
      {error && <div className="col-span-2 md:col-span-6 text-xs text-red-400">{error}</div>}
    </form>
  );
}

export default function Noc() {
  const { user, logout } = useAuth();
  const noc = useApiData("/api/noc/overview", { interval: 10000 });
  const [actionError, setActionError] = useState("");
  const d = noc.data;
  const canEdit = user && EDIT_ROLES.includes(user.role);

  const remove = async (t) => {
    if (!window.confirm(`Stop monitoring ${t.name}?`)) return;
    setActionError("");
    try {
      await apiSend("DELETE", `/api/noc/targets/${t.id}`);
      await noc.reload();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setActionError(err.message);
    }
  };

  const columns = [
    { key: "name", label: "Target", render: (t) => <span className="font-medium">{t.name}</span> },
    { key: "address", label: "Address", render: (t) => <span className="font-mono text-slate-500">{t.host}:{t.port}</span> },
    { key: "zone", label: "Zone", render: (t) => humanize(t.zone) },
    { key: "kind", label: "Kind", render: (t) => humanize(t.kind) },
    { key: "status", label: "Status", render: (t) => <span title={t.error ?? ""}><StatusBadge status={t.status} /></span> },
    { key: "latency_ms", label: "Latency", className: "text-right font-mono", render: (t) => dash(t.latency_ms, " ms") },
    { key: "checked_at", label: "Checked", className: "whitespace-nowrap text-slate-500", render: (t) => (t.checked_at ? timeAgo(t.checked_at) : "—") },
  ];
  if (canEdit) {
    columns.push({
      key: "actions", label: "",
      render: (t) => (
        <button onClick={() => remove(t)} className="text-slate-600 hover:text-red-400" aria-label={`Remove ${t.name}`}>
          <Trash2 className="w-3.5 h-3.5" />
        </button>
      ),
    });
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Network Operations Center"
        icon={Network}
        simulated={false}
        description="Live TCP reachability checks from the API host, plus that host's CPU, memory, disk and network throughput."
      />
      <PageState {...noc}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Targets up" value={`${d.stats.targets_up}/${d.stats.targets_total}`} valueClass="text-emerald-400" />
              <StatTile label="Degraded (>300 ms)" value={d.stats.targets_degraded} valueClass="text-amber-400" />
              <StatTile label="Down" value={d.stats.targets_down} valueClass={d.stats.targets_down ? "text-red-400" : "text-slate-100"} />
              <StatTile label="Avg latency" value={dash(d.stats.avg_latency_ms, " ms")} valueClass="text-indigo-400" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="Host network throughput (kbps)" icon={Activity} iconClass="text-cyan-400" className="lg:col-span-2">
                <div className="h-56">
                  {d.bandwidth.length < 2 ? (
                    <div className="text-xs text-slate-500">Collecting samples (every 10s)...</div>
                  ) : (
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={d.bandwidth} margin={{ top: 4, right: 8, left: -4, bottom: 0 }}>
                        <CartesianGrid stroke="#1e293b" vertical={false} />
                        <XAxis dataKey="time" tick={AXIS_TICK} interval="preserveStartEnd" minTickGap={40} axisLine={false} tickLine={false} />
                        <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={44} />
                        <Tooltip {...CHART_TOOLTIP} />
                        <Legend wrapperStyle={{ fontSize: 11 }} />
                        <Area isAnimationActive={false} type="monotone" dataKey="inbound_kbps" name="Inbound" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.15} />
                        <Area isAnimationActive={false} type="monotone" dataKey="outbound_kbps" name="Outbound" stroke="#818cf8" fill="#818cf8" fillOpacity={0.15} />
                      </AreaChart>
                    </ResponsiveContainer>
                  )}
                </div>
              </Card>

              <Card title="API host" icon={Cpu}>
                <div className="space-y-3 text-xs">
                  <div className="font-mono text-slate-300">{d.host.hostname}</div>
                  <div className="text-slate-500">{d.host.os} · {d.host.cpu_count} CPUs · up {formatUptime(d.host.uptime_s)}</div>
                  {[["CPU", d.host.cpu], ["Memory", d.host.memory], ["Disk", d.host.disk]].map(([label, v]) => (
                    <div key={label}>
                      <div className="flex justify-between mb-1">
                        <span className="text-slate-400">{label}</span>
                        <span className="font-mono text-slate-300">{v}%</span>
                      </div>
                      <ProgressBar value={v} colorClass={v > 85 ? "bg-red-500" : v > 65 ? "bg-amber-500" : "bg-emerald-500"} />
                    </div>
                  ))}
                </div>
              </Card>
            </div>

            <Card title="Monitored targets" icon={Server}>
              {actionError && <div className="mb-3 text-xs text-red-400">{actionError}</div>}
              <Table rowKey={(t) => t.id} rows={d.targets} columns={columns} empty="No targets configured." />
              {canEdit && <AddTargetForm onAdded={noc.reload} />}
            </Card>
          </>
        )}
      </PageState>
    </div>
  );
}
