import React from "react";
import { ShieldAlert, Radio, Crosshair, Globe } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { useApiData } from "../hooks/useApiData";
import { Card, PageHeader, PageState, SeverityBadge, StatTile, Table, ProgressBar } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP, formatNumber, timeAgo } from "../lib/format";

export default function Soc() {
  const soc = useApiData("/api/soc/overview", { interval: 10000 });
  const d = soc.data;
  const maxTechnique = d ? Math.max(1, ...d.techniques.map((t) => t.detections)) : 1;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Operations Center"
        icon={ShieldAlert}
        simulated
        description="Threat detection, MITRE ATT&CK coverage and attacker activity."
      />
      <PageState {...soc}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Events / sec" value={formatNumber(d.stats.events_per_second)} />
              <StatTile label="Alerts (24h)" value={formatNumber(d.stats.alerts_24h)} valueClass="text-amber-400" />
              <StatTile label="Open cases" value={d.stats.open_cases} valueClass="text-red-400" />
              <StatTile label="Mean time to detect" value={`${d.stats.mean_time_to_detect_min}m`} valueClass="text-indigo-400" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card title="Detections by ATT&CK tactic" icon={Crosshair}>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={d.tactics} layout="vertical" margin={{ left: 40, right: 8 }}>
                      <CartesianGrid stroke="#1e293b" horizontal={false} />
                      <XAxis type="number" tick={AXIS_TICK} axisLine={false} tickLine={false} />
                      <YAxis type="category" dataKey="tactic" tick={AXIS_TICK} axisLine={false} tickLine={false} width={110} />
                      <Tooltip {...CHART_TOOLTIP} cursor={{ fill: "rgba(99,102,241,0.08)" }} />
                      <Bar isAnimationActive={false} dataKey="detections" name="Detections" fill="#6366f1" radius={[0, 3, 3, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>

              <Card title="Top MITRE ATT&CK techniques" icon={Crosshair} iconClass="text-red-400">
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
              </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="Alert queue" icon={Radio} iconClass="text-red-400" className="lg:col-span-2">
                <Table
                  rowKey={(a) => a.id}
                  rows={d.alerts}
                  columns={[
                    { key: "severity", label: "Severity", render: (a) => <SeverityBadge severity={a.severity} /> },
                    { key: "text", label: "Alert" },
                    { key: "source", label: "Source", className: "whitespace-nowrap" },
                    { key: "technique", label: "Technique", render: (a) => <span className="font-mono text-indigo-400">{a.technique ?? "—"}</span> },
                    { key: "timestamp", label: "When", className: "whitespace-nowrap text-slate-500", render: (a) => timeAgo(a.timestamp) },
                  ]}
                />
              </Card>

              <Card title="Top attack sources" icon={Globe} iconClass="text-amber-400">
                <Table
                  rowKey={(s) => s.ip}
                  rows={d.top_sources}
                  columns={[
                    { key: "ip", label: "IP", render: (s) => <span className="font-mono">{s.ip}</span> },
                    { key: "country", label: "Geo" },
                    { key: "events", label: "Events", className: "text-right font-mono", render: (s) => formatNumber(s.events) },
                  ]}
                />
              </Card>
            </div>
          </>
        )}
      </PageState>
    </div>
  );
}
