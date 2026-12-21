import React, { useState } from "react";
import { ShieldAlert, Radio, Crosshair, Globe, ListTree, Check } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Button, Card, EmptyState, PageHeader, PageState, SeverityBadge, StatTile, Table, ProgressBar } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP, formatNumber, humanize, timeAgo } from "../lib/format";

const ACK_ROLES = ["admin", "manager", "soc_analyst"];

export default function Soc() {
  const { user, logout } = useAuth();
  const soc = useApiData("/api/soc/overview", { interval: 10000 });
  const [busyId, setBusyId] = useState(null);
  const [actionError, setActionError] = useState("");
  const d = soc.data;
  const maxTechnique = d ? Math.max(1, ...d.techniques.map((t) => t.detections)) : 1;
  const canAck = user && ACK_ROLES.includes(user.role);

  const setAlertStatus = async (alert, status) => {
    setBusyId(alert.id);
    setActionError("");
    try {
      await apiSend("PATCH", `/api/soc/alerts/${alert.id}`, { status });
      await soc.reload();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setActionError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Operations Center"
        icon={ShieldAlert}
        simulated={false}
        description="Alerts raised by detection rules over real security events: logins, rate limits, role changes and events sent to the ingest API."
      />
      <PageState {...soc}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Events (24h)" value={formatNumber(d.stats.events_24h)} />
              <StatTile label="Alerts (24h)" value={formatNumber(d.stats.alerts_24h)} valueClass="text-amber-400" />
              <StatTile label="Open alerts" value={formatNumber(d.stats.open_alerts)} valueClass="text-red-400" />
              <StatTile label="Failed logins (24h)" value={formatNumber(d.stats.failed_logins_24h)} valueClass="text-indigo-400" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card title={`Alerts by ATT&CK tactic (${d.technique_window_days}d)`} icon={Crosshair}>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={d.tactics} layout="vertical" margin={{ left: 40, right: 8 }}>
                      <CartesianGrid stroke="#1e293b" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
                      <YAxis type="category" dataKey="tactic" tick={AXIS_TICK} axisLine={false} tickLine={false} width={110} />
                      <Tooltip {...CHART_TOOLTIP} cursor={{ fill: "rgba(99,102,241,0.08)" }} />
                      <Bar isAnimationActive={false} dataKey="detections" name="Alerts" fill="#6366f1" radius={[0, 3, 3, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>

              <Card title="MITRE ATT&CK techniques seen" icon={Crosshair} iconClass="text-red-400">
                {d.techniques.length === 0 ? (
                  <EmptyState>No alerts mapped to a technique in the last {d.technique_window_days} days.</EmptyState>
                ) : (
                  <div className="space-y-2.5">
                    {d.techniques.slice(0, 8).map((t) => (
                      <div key={t.id}>
                        <div className="flex items-center justify-between text-xs mb-1">
                          <span className="text-slate-300 truncate">
                            <span className="font-mono text-indigo-400">{t.id}</span> {t.name}
                            <span className="text-slate-600"> · {t.tactic}</span>
                          </span>
                          <span className="font-mono text-slate-400 ml-2">{t.detections}</span>
                        </div>
                        <ProgressBar value={t.detections} max={maxTechnique} colorClass="bg-red-500/80" />
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="Alert queue" icon={Radio} iconClass="text-red-400" className="lg:col-span-2">
                {actionError && <div className="mb-3 text-xs text-red-400">{actionError}</div>}
                <Table
                  rowKey={(a) => a.id}
                  rows={d.alerts}
                  empty="No alerts. Failed logins, rate limits and ingested events will raise them."
                  columns={[
                    { key: "severity", label: "Severity", render: (a) => <SeverityBadge severity={a.severity} /> },
                    {
                      key: "text", label: "Alert",
                      render: (a) => (
                        <div>
                          <div>{a.text}</div>
                          <div className="text-[10px] font-mono text-slate-600">
                            {a.source}{a.event_count > 1 ? ` · ${a.event_count} events` : ""}
                          </div>
                        </div>
                      ),
                    },
                    {
                      key: "technique", label: "Technique",
                      render: (a) => <span className="font-mono text-indigo-400" title={a.technique_name ?? ""}>{a.technique ?? "—"}</span>,
                    },
                    { key: "timestamp", label: "Last seen", className: "whitespace-nowrap text-slate-500", render: (a) => timeAgo(a.timestamp) },
                    {
                      key: "status", label: "Status", className: "whitespace-nowrap",
                      render: (a) =>
                        a.status === "open" && canAck ? (
                          <Button variant="secondary" className="!px-2 !py-1" disabled={busyId === a.id}
                            onClick={() => setAlertStatus(a, "acknowledged")} aria-label={`Acknowledge alert ${a.id}`}>
                            <Check className="w-3 h-3" /> Ack
                          </Button>
                        ) : (
                          <span className={a.status === "open" ? "text-red-400" : "text-slate-500"}>{humanize(a.status)}</span>
                        ),
                    },
                  ]}
                />
              </Card>

              <Card title="Top event sources (24h)" icon={Globe} iconClass="text-amber-400">
                <Table
                  rowKey={(s) => s.ip}
                  rows={d.top_sources}
                  empty="No events with a source IP."
                  columns={[
                    { key: "ip", label: "IP", render: (s) => <span className="font-mono">{s.ip}</span> },
                    { key: "events", label: "Events", className: "text-right font-mono", render: (s) => formatNumber(s.events) },
                    { key: "failed_logins", label: "Failed logins", className: "text-right font-mono", render: (s) => formatNumber(s.failed_logins) },
                  ]}
                />
              </Card>
            </div>

            <Card title="Recent security events" icon={ListTree}>
              <Table
                rowKey={(e) => e.id}
                rows={d.events}
                empty="No events recorded yet."
                columns={[
                  { key: "severity", label: "Severity", render: (e) => <SeverityBadge severity={e.severity} /> },
                  { key: "event_type", label: "Type", render: (e) => <span className="font-mono">{e.event_type}</span> },
                  { key: "message", label: "Message" },
                  { key: "who", label: "User / IP", className: "font-mono whitespace-nowrap",
                    render: (e) => [e.username, e.src_ip].filter(Boolean).join(" · ") || "—" },
                  { key: "source", label: "Source", className: "whitespace-nowrap" },
                  { key: "timestamp", label: "When", className: "whitespace-nowrap text-slate-500", render: (e) => timeAgo(e.timestamp) },
                ]}
              />
            </Card>
          </>
        )}
      </PageState>
    </div>
  );
}
