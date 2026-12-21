import React from "react";
import { Network, Server, Activity, Router } from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from "recharts";
import { useApiData } from "../hooks/useApiData";
import { Card, PageHeader, PageState, ProgressBar, StatTile, StatusBadge, Table } from "../components/ui";
import { AXIS_TICK, CHART_TOOLTIP } from "../lib/format";

const dash = (v, suffix = "") => (v == null ? "—" : `${v}${suffix}`);

export default function Noc() {
  const noc = useApiData("/api/noc/overview", { interval: 10000 });
  const d = noc.data;

  return (
    <div className="space-y-5">
      <PageHeader title="Network Operations Center" icon={Network} simulated description="Device health, WAN links and bandwidth." />
      <PageState {...noc}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Devices up" value={`${d.stats.devices_up}/${d.stats.devices_total}`} valueClass="text-emerald-400" />
              <StatTile label="Degraded" value={d.stats.devices_degraded} valueClass="text-amber-400" />
              <StatTile label="Down" value={d.stats.devices_down} valueClass={d.stats.devices_down ? "text-red-400" : "text-slate-100"} />
              <StatTile label="Availability (30d)" value={`${d.stats.availability}%`} valueClass="text-indigo-400" />
            </div>

            <Card title="Bandwidth (Mbps, last hour)" icon={Activity} iconClass="text-cyan-400">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={d.bandwidth} margin={{ top: 4, right: 8, left: -12, bottom: 0 }}>
                    <CartesianGrid stroke="#1e293b" vertical={false} />
                    <XAxis dataKey="time" tick={AXIS_TICK} interval={4} axisLine={false} tickLine={false} />
                    <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={36} />
                    <Tooltip {...CHART_TOOLTIP} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Area isAnimationActive={false} type="monotone" dataKey="inbound" name="Inbound" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.15} />
                    <Area isAnimationActive={false} type="monotone" dataKey="outbound" name="Outbound" stroke="#818cf8" fill="#818cf8" fillOpacity={0.15} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="Device inventory" icon={Server} className="lg:col-span-2">
                <Table
                  rowKey={(r) => r.name}
                  rows={d.devices}
                  columns={[
                    { key: "name", label: "Device", render: (r) => <span className="font-mono">{r.name}</span> },
                    { key: "type", label: "Type", className: "capitalize" },
                    { key: "site", label: "Site" },
                    { key: "ip", label: "IP", render: (r) => <span className="font-mono text-slate-500">{r.ip}</span> },
                    { key: "status", label: "Status", render: (r) => <StatusBadge status={r.status} /> },
                    { key: "cpu", label: "CPU", className: "text-right font-mono", render: (r) => dash(r.cpu, "%") },
                    { key: "latency_ms", label: "Latency", className: "text-right font-mono", render: (r) => dash(r.latency_ms, " ms") },
                    { key: "packet_loss", label: "Loss", className: "text-right font-mono", render: (r) => dash(r.packet_loss, "%") },
                  ]}
                />
              </Card>

              <Card title="WAN / Internet links" icon={Router}>
                <div className="space-y-3">
                  {d.links.map((l) => (
                    <div key={`${l.from}-${l.to}`}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-slate-300">
                          {l.from} → {l.to}
                        </span>
                        <span className="font-mono text-slate-400">
                          {l.utilization}% of {l.capacity_mbps >= 1000 ? `${l.capacity_mbps / 1000} Gbps` : `${l.capacity_mbps} Mbps`}
                        </span>
                      </div>
                      <ProgressBar value={l.utilization} />
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          </>
        )}
      </PageState>
    </div>
  );
}
