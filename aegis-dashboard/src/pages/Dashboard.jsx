import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Shield, Radio, AlertTriangle, ShieldAlert, Cloud, Network, Cpu,
  ChevronRight, Code2, Sparkles, Boxes, BarChart3, FileText, LayoutDashboard, Crosshair,
} from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import ThreatGlobe from "../components/ThreatGlobe";
import { Card, DataBadge, PageState } from "../components/ui";
import { useApiData } from "../hooks/useApiData";
import { AXIS_TICK, CHART_TOOLTIP, SEV_STYLE, SEVERITIES, timeAgo } from "../lib/format";

const KPI_STYLE = {
  security_score: { color: "text-indigo-400", bar: "bg-indigo-500" },
  service_availability: { color: "text-emerald-400", bar: "bg-emerald-500" },
  host_headroom: { color: "text-cyan-400", bar: "bg-cyan-500" },
  patch_health: { color: "text-amber-400", bar: "bg-amber-500" },
};

const MODULES = [
  { name: "SOC", to: "/soc", desc: "Threat detection, MITRE ATT&CK mapping, case management", icon: Shield },
  { name: "NOC", to: "/noc", desc: "Device, link, bandwidth & topology monitoring", icon: Network },
  { name: "CloudOps", to: "/cloud", desc: "Multi-cloud monitoring, cost & security posture", icon: Cloud },
  { name: "DevSecOps", to: "/devsecops", desc: "Code scanning, CI/CD, container & secrets security", icon: Code2 },
  { name: "AI Copilot", to: "/copilot", desc: "Conversational assistant for ops & security questions", icon: Sparkles },
  { name: "Digital Twin", to: "/twin", desc: "Interactive infrastructure map with live status", icon: Boxes },
  { name: "Incidents", to: "/incidents", desc: "Assign, triage and resolve incidents end to end", icon: AlertTriangle },
  { name: "Analytics", to: "/analytics", desc: "Trends across incidents, alerts and response times", icon: BarChart3 },
  { name: "Reports", to: "/reports", desc: "Executive, security & compliance report generation", icon: FileText },
  { name: "Attack Simulator", to: "/simulator", desc: "Attack simulation & detection coverage testing", icon: Crosshair },
];

function useNow(intervalMs = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const iv = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(iv);
  }, [intervalMs]);
  return now;
}

export default function Dashboard() {
  const overview = useApiData("/api/dashboard/overview", { interval: 5000 });
  const summary = useApiData("/api/incidents/summary", { interval: 5000 });
  const now = useNow();
  const data = overview.data;

  return (
    <PageState {...overview}>
      {data && (
        <div className="space-y-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <LayoutDashboard className="w-4 h-4 text-indigo-400" />
              <h1 className="text-lg font-semibold text-slate-100">Executive Command Center</h1>
            </div>
            {overview.error && <span className="text-[11px] text-amber-400">Connection lost — showing last data</span>}
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {data.kpis.map((k) => {
              const style = KPI_STYLE[k.key] ?? KPI_STYLE.security_score;
              const known = k.value !== null && k.value !== undefined;
              return (
                <div key={k.key} className="bg-slate-900/60 border border-slate-800 rounded-lg p-4" title={k.hint}>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <span className="min-w-0 text-[11px] uppercase tracking-wider text-slate-500">{k.label}</span>
                    <DataBadge simulated={false} />
                  </div>
                  <div className={`text-3xl font-mono font-semibold ${known ? style.color : "text-slate-600"}`}>
                    {known ? k.value : "n/a"}
                    {known && <span className="text-base text-slate-500">{k.suffix}</span>}
                  </div>
                  <div className="mt-3 h-1 bg-slate-800 rounded-full overflow-hidden">
                    <div className={`h-full ${style.bar} transition-all duration-700`} style={{ width: `${known ? k.value : 0}%` }} />
                  </div>
                  <div className="mt-2 text-[10px] text-slate-600 leading-snug">{known ? k.hint : "No data yet: run a DevSecOps scan"}</div>
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card
              title="Threat Activity (24h)"
              icon={Network}
              className="lg:col-span-2"
              actions={
                <span className="flex items-center gap-1.5 text-[10px] font-mono text-red-400 uppercase tracking-widest">
                  <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />
                  Live
                </span>
              }
            >
              <div className="h-72 relative">
                <ThreatGlobe />
                <div className="absolute top-2 right-2 text-right space-y-1 text-[11px] font-mono">
                  <div className="text-slate-500">
                    Attack Sources <span className="text-slate-200">{data.threat_map.attack_sources}</span>
                  </div>
                  <div className="text-slate-500">
                    Targeted Accounts <span className="text-slate-200">{data.threat_map.targeted_accounts}</span>
                  </div>
                  <div className="text-slate-500">
                    Total Incidents <span className="text-indigo-400">{summary.data?.total ?? "—"}</span>
                  </div>
                </div>
              </div>
            </Card>

            <Card
              title="Live Alerts"
              icon={Radio}
              iconClass="text-red-400"
              actions={
                <Link to="/soc" className="text-slate-600 hover:text-slate-300" aria-label="Open SOC">
                  <ChevronRight className="w-4 h-4" />
                </Link>
              }
            >
              <div className="space-y-2.5">
                {data.alerts.length === 0 && <div className="text-xs text-slate-500">No alerts yet.</div>}
                {data.alerts.map((a) => (
                  <div key={a.id} className="flex items-start gap-2 pb-2.5 border-b border-slate-800/70 last:border-0">
                    <span className={`mt-1.5 w-1.5 h-1.5 rounded-full flex-shrink-0 ${SEV_STYLE[a.severity].dot}`} />
                    <div className="min-w-0">
                      <div className="text-xs text-slate-300 truncate">{a.text}</div>
                      <div className="text-[10px] font-mono text-slate-600">
                        {a.source}{a.technique ? ` · ${a.technique}` : ""} · {a.status} · {timeAgo(a.timestamp, now)}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card
              title="Incidents by Severity"
              icon={ShieldAlert}
              iconClass="text-amber-400"
              actions={
                <>
                  <DataBadge simulated={false} />
                  <Link to="/incidents" className="text-slate-600 hover:text-slate-300" aria-label="Open incidents">
                    <ChevronRight className="w-4 h-4" />
                  </Link>
                </>
              }
            >
              {summary.data ? (
                <div className="space-y-2.5">
                  {SEVERITIES.map((sev) => (
                    <div key={sev} className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2 text-slate-400 capitalize">
                        <span className={`w-1.5 h-1.5 rounded-full ${SEV_STYLE[sev].dot}`} />
                        {sev}
                      </div>
                      <span className={`font-mono ${SEV_STYLE[sev].text}`}>{summary.data[sev] ?? 0}</span>
                    </div>
                  ))}
                  <div className="flex items-center justify-between text-xs pt-2 border-t border-slate-800">
                    <span className="text-slate-500">Total</span>
                    <span className="font-mono text-slate-200">{summary.data.total ?? 0}</span>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500">{summary.error || "Loading..."}</div>
              )}
            </Card>

            <Card title="Recommendations" icon={Cpu} actions={<DataBadge simulated={false} />}>
              <div className="space-y-2.5">
                {data.recommendations.map((r) => (
                  <div key={r} className="flex items-start gap-2 text-xs text-slate-400">
                    <span className="mt-1.5 w-1 h-1 rounded-full bg-indigo-500 flex-shrink-0" />
                    {r}
                  </div>
                ))}
              </div>
            </Card>

            <Card title="Host Network Traffic (Mbps)" icon={Cloud} iconClass="text-cyan-400" actions={<DataBadge simulated={false} />}>
              <div className="h-36">
                {data.traffic.length < 2 && <div className="text-xs text-slate-500">Collecting samples (every 10s)...</div>}
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.traffic} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
                    <defs>
                      <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#818cf8" stopOpacity={0.5} />
                        <stop offset="100%" stopColor="#818cf8" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#1e293b" vertical={false} />
                    <XAxis dataKey="time" tick={AXIS_TICK} interval="preserveStartEnd" minTickGap={30} axisLine={false} tickLine={false} />
                    <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={28} />
                    <Tooltip {...CHART_TOOLTIP} />
                    <Area isAnimationActive={false} type="monotone" dataKey="mbps" name="Mbps" stroke="#818cf8" strokeWidth={1.5} fill="url(#trafficFill)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>

          <div>
            <div className="flex items-center gap-2 mb-3">
              <LayoutDashboard className="w-4 h-4 text-indigo-400" />
              <span className="text-xs uppercase tracking-widest text-indigo-400 font-semibold">Core Modules</span>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
              {MODULES.map((m) => {
                const Icon = m.icon;
                return (
                  <Link
                    key={m.name}
                    to={m.to}
                    className="group bg-slate-900/60 border border-slate-800 rounded-lg p-4 hover:border-indigo-500/50 transition-colors"
                  >
                    <div className="w-8 h-8 rounded-md bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center mb-3">
                      <Icon className="w-4 h-4 text-indigo-400" />
                    </div>
                    <div className="text-sm font-medium text-slate-200 mb-1 flex items-center gap-1">
                      {m.name}
                      <ChevronRight className="w-3.5 h-3.5 text-slate-600 group-hover:text-indigo-400 transition-colors" />
                    </div>
                    <div className="text-[11px] text-slate-500 leading-snug">{m.desc}</div>
                  </Link>
                );
              })}
            </div>
          </div>

          <div className="text-center text-[11px] text-slate-600 pt-2 pb-4">
            AEGIS<span className="text-indigo-400">AI</span> — See Everything. Predict Everything. Secure Everything.
          </div>
        </div>
      )}
    </PageState>
  );
}
