export const SEVERITIES = ["critical", "high", "medium", "low"];
export const STATUSES = ["open", "investigating", "resolved"];

export const SEV_STYLE = {
  critical: { dot: "bg-red-500", text: "text-red-400", badge: "bg-red-500/10 text-red-400 border-red-500/30", hex: "#ef4444" },
  high: { dot: "bg-amber-500", text: "text-amber-400", badge: "bg-amber-500/10 text-amber-400 border-amber-500/30", hex: "#f59e0b" },
  medium: { dot: "bg-cyan-500", text: "text-cyan-400", badge: "bg-cyan-500/10 text-cyan-400 border-cyan-500/30", hex: "#06b6d4" },
  low: { dot: "bg-slate-500", text: "text-slate-400", badge: "bg-slate-500/10 text-slate-400 border-slate-500/30", hex: "#64748b" },
};

export const STATUS_STYLE = {
  open: "bg-red-500/10 text-red-400 border-red-500/30",
  investigating: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  resolved: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  up: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  ok: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  passed: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  contained: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  degraded: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  congested: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  detected_not_contained: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  down: "bg-red-500/10 text-red-400 border-red-500/30",
  failed: "bg-red-500/10 text-red-400 border-red-500/30",
  missed: "bg-red-500/10 text-red-400 border-red-500/30",
};

export const STATUS_HEX = { up: "#34d399", ok: "#6366f1", degraded: "#f59e0b", congested: "#f59e0b", down: "#ef4444" };

export const ROLES = [
  { value: "admin", label: "Admin" },
  { value: "soc_analyst", label: "SOC Analyst" },
  { value: "noc_engineer", label: "NOC Engineer" },
  { value: "cloud_engineer", label: "Cloud Engineer" },
  { value: "manager", label: "Manager" },
];

export const roleLabel = (role) => ROLES.find((r) => r.value === role)?.label ?? role;

export const humanize = (s) => (s ? s.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase()) : "");

export const CHART_TOOLTIP = {
  contentStyle: { background: "#0f172a", border: "1px solid #1e293b", borderRadius: 6, fontSize: 11 },
  labelStyle: { color: "#94a3b8" },
  itemStyle: { color: "#e2e8f0" },
};

export const AXIS_TICK = { fontSize: 10, fill: "#64748b" };

export function timeAgo(value, now = Date.now()) {
  const ts = typeof value === "number" ? value : Date.parse(value);
  if (Number.isNaN(ts)) return "";
  const s = Math.max(1, Math.round((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

export function formatDateTime(value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleString();
}

export const formatNumber = (n) => (n == null ? "—" : Number(n).toLocaleString());

export const formatCurrency = (n) =>
  n == null ? "—" : Number(n).toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: 0 });
