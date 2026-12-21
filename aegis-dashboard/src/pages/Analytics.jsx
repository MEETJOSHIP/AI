import React from "react";
import { BarChart3, TrendingUp, Clock, PieChart as PieIcon } from "lucide-react";
import {
  BarChart, Bar, LineChart, Line, PieChart, Pie, Cell, XAxis, YAxis, Tooltip, Legend,
  ResponsiveContainer, CartesianGrid,
} from "recharts";
import { useApiData } from "../hooks/useApiData";
import { Card, DataBadge, EmptyState, PageHeader, PageState, StatTile } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP, SEV_STYLE, SEVERITIES, humanize } from "../lib/format";

const STATUS_COLORS = { open: "#ef4444", investigating: "#f59e0b", resolved: "#34d399" };

const shortDate = (iso) => new Date(`${iso}T00:00:00`).toLocaleDateString(undefined, { month: "short", day: "numeric" });

export default function Analytics() {
  const analytics = useApiData("/api/analytics/overview", { interval: 30000 });
  const d = analytics.data;
  const inc = d?.incidents;
  const statusData = inc ? Object.entries(inc.by_status).map(([name, value]) => ({ name, value })).filter((s) => s.value > 0) : [];

  return (
    <div className="space-y-5">
      <PageHeader title="Analytics" icon={BarChart3} simulated={false} description="Incident, alert and security-event trends from the database." />
      <PageState {...analytics}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Total incidents" value={inc.total} />
              <StatTile label="Open critical" value={inc.open_critical} valueClass={inc.open_critical ? "text-red-400" : "text-emerald-400"} />
              <StatTile label="Unassigned & open" value={inc.unassigned_open} valueClass="text-amber-400" />
              <StatTile
                label="Mean time to resolve"
                value={inc.mttr_hours != null ? `${inc.mttr_hours}h` : "—"}
                valueClass="text-indigo-400"
                hint={inc.mttr_hours == null ? "No resolved incidents yet" : undefined}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="New incidents per day (14 days)" icon={TrendingUp} className="lg:col-span-2" actions={<DataBadge simulated={false} />}>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={inc.trend} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid stroke="#1e293b" vertical={false} />
                      <XAxis dataKey="date" tickFormatter={shortDate} tick={AXIS_TICK} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} width={32} />
                      <Tooltip {...CHART_TOOLTIP} labelFormatter={shortDate} cursor={{ fill: "rgba(99,102,241,0.08)" }} />
                      <Legend wrapperStyle={{ fontSize: 11 }} formatter={humanize} itemSorter={null} />
                      {SEVERITIES.map((s) => (
                        <Bar isAnimationActive={false} key={s} dataKey={s} stackId="sev" fill={SEV_STYLE[s].hex} name={s} />
                      ))}
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Card>

              <Card title="Incidents by status" icon={PieIcon} actions={<DataBadge simulated={false} />}>
                {statusData.length ? (
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie isAnimationActive={false} data={statusData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={2} stroke="none">
                          {statusData.map((s) => (
                            <Cell key={s.name} fill={STATUS_COLORS[s.name]} />
                          ))}
                        </Pie>
                        <Tooltip {...CHART_TOOLTIP} formatter={(v, name) => [v, humanize(name)]} />
                        <Legend wrapperStyle={{ fontSize: 11 }} formatter={humanize} itemSorter={null} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <EmptyState>No incidents recorded yet.</EmptyState>
                )}
              </Card>
            </div>

            <Card title="SOC alerts and security events per day (14 days)" icon={Clock} iconClass="text-cyan-400" actions={<DataBadge simulated={d.alerts.simulated} />}>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={d.alerts.trend} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
                    <CartesianGrid stroke="#1e293b" vertical={false} />
                    <XAxis dataKey="date" tickFormatter={shortDate} tick={AXIS_TICK} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} width={40} />
                    <Tooltip {...CHART_TOOLTIP} labelFormatter={shortDate} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line isAnimationActive={false} type="monotone" dataKey="alerts" name="Alerts" stroke="#818cf8" strokeWidth={2} dot={false} />
                    <Line isAnimationActive={false} type="monotone" dataKey="events" name="Security events" stroke="#f59e0b" strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </>
        )}
      </PageState>
    </div>
  );
}
