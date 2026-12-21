import React from "react";
import { Cloud, DollarSign, ShieldAlert, CheckCircle2 } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { useApiData } from "../hooks/useApiData";
import { Card, PageHeader, PageState, ProgressBar, SeverityBadge, StatTile, Table } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP, formatCurrency, formatNumber } from "../lib/format";

export default function CloudOps() {
  const cloud = useApiData("/api/cloud/overview", { interval: 30000 });
  const d = cloud.data;

  return (
    <div className="space-y-5">
      <PageHeader title="CloudOps" icon={Cloud} simulated description="Multi-cloud inventory, spend and security posture." />
      <PageState {...cloud}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Cloud resources" value={formatNumber(d.stats.total_resources)} />
              <StatTile label="Monthly spend" value={formatCurrency(d.stats.monthly_cost)} valueClass="text-cyan-400" />
              <StatTile label="Open findings" value={d.stats.open_findings} valueClass="text-amber-400" />
              <StatTile label="Posture score" value={`${d.stats.posture_score}%`} valueClass="text-emerald-400" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              {d.providers.map((p) => (
                <Card key={p.provider} title={p.provider} icon={Cloud} iconClass="text-cyan-400">
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div>
                      <div className="text-lg font-mono text-slate-100">{p.resources}</div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-500">Resources</div>
                    </div>
                    <div>
                      <div className="text-lg font-mono text-cyan-400">{formatCurrency(p.monthly_cost)}</div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-500">Per month</div>
                    </div>
                    <div>
                      <div className="text-lg font-mono text-emerald-400">{p.health}%</div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-500">Health</div>
                    </div>
                  </div>
                </Card>
              ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card title="Spend by service (USD / month)" icon={DollarSign} iconClass="text-cyan-400">
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={d.cost_by_service} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
                      <CartesianGrid stroke="#1e293b" vertical={false} />
                      <XAxis dataKey="service" tick={AXIS_TICK} axisLine={false} tickLine={false} />
                      <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={48} />
                      <Tooltip {...CHART_TOOLTIP} formatter={(v) => formatCurrency(v)} cursor={{ fill: "rgba(34,211,238,0.08)" }} />
                      <Bar isAnimationActive={false} dataKey="cost" name="Cost" fill="#22d3ee" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>

              <Card title="Compliance frameworks" icon={CheckCircle2} iconClass="text-emerald-400">
                <div className="space-y-4 pt-1">
                  {d.compliance.map((c) => (
                    <div key={c.framework}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-300">{c.framework}</span>
                        <span className="font-mono text-slate-400">{c.score}%</span>
                      </div>
                      <ProgressBar value={c.score} colorClass={c.score >= 85 ? "bg-emerald-500" : c.score >= 75 ? "bg-amber-500" : "bg-red-500"} />
                    </div>
                  ))}
                </div>
              </Card>
            </div>

            <Card title="Security posture findings" icon={ShieldAlert} iconClass="text-amber-400">
              <Table
                rowKey={(f) => `${f.provider}-${f.resource}`}
                rows={d.findings}
                columns={[
                  { key: "severity", label: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
                  { key: "provider", label: "Provider" },
                  { key: "resource", label: "Resource", render: (f) => <span className="font-mono">{f.resource}</span> },
                  { key: "issue", label: "Issue" },
                ]}
              />
            </Card>
          </>
        )}
      </PageState>
    </div>
  );
}
