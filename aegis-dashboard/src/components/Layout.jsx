import React, { Suspense, useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Shield, LayoutDashboard, ShieldAlert, Network, Cloud, Code2, Sparkles, Boxes,
  AlertTriangle, BarChart3, FileText, Crosshair, Users, LogOut, Menu, X, Circle, ScrollText,
} from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { roleLabel } from "../lib/format";
import { LoadingState } from "./ui";

const NAV = [
  { to: "/", label: "Command Center", icon: LayoutDashboard, end: true },
  { to: "/incidents", label: "Incidents", icon: AlertTriangle },
  { to: "/soc", label: "SOC", icon: ShieldAlert },
  { to: "/noc", label: "NOC", icon: Network },
  { to: "/cloud", label: "CloudOps", icon: Cloud },
  { to: "/devsecops", label: "DevSecOps", icon: Code2 },
  { to: "/copilot", label: "AI Copilot", icon: Sparkles },
  { to: "/twin", label: "Digital Twin", icon: Boxes },
  { to: "/analytics", label: "Analytics", icon: BarChart3 },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/simulator", label: "Attack Simulator", icon: Crosshair },
];

function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const iv = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(iv);
  }, []);
  return (
    <div className="hidden sm:flex items-center gap-1.5 text-[11px] font-mono text-slate-500">
      <Circle className="w-2 h-2 fill-emerald-400 text-emerald-400" />
      {now.toLocaleTimeString()}
    </div>
  );
}

function NavItem({ item, onNavigate }) {
  const Icon = item.icon;
  return (
    <NavLink
      to={item.to}
      end={item.end}
      onClick={onNavigate}
      className={({ isActive }) =>
        `flex items-center gap-2.5 px-3 py-2 rounded-md text-xs transition-colors ${
          isActive
            ? "bg-indigo-500/15 text-indigo-300 border border-indigo-500/30"
            : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
        }`
      }
    >
      <Icon className="w-4 h-4 flex-shrink-0" />
      {item.label}
    </NavLink>
  );
}

export default function Layout() {
  const { user, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  // Close the mobile menu whenever the route changes
  useEffect(() => setMenuOpen(false), [location.pathname]);

  const items = [
    ...NAV,
    ...(["admin", "manager"].includes(user?.role) ? [{ to: "/audit", label: "Audit Log", icon: ScrollText }] : []),
    ...(user?.role === "admin" ? [{ to: "/admin/users", label: "User Management", icon: Users }] : []),
  ];

  const sidebar = (
    <nav className="flex flex-col gap-1 p-3" aria-label="Main">
      {items.map((item) => (
        <NavItem key={item.to} item={item} onNavigate={() => setMenuOpen(false)} />
      ))}
    </nav>
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-200 font-sans">
      <div
        className="print:hidden fixed inset-0 pointer-events-none opacity-[0.35]"
        style={{
          backgroundImage:
            "linear-gradient(rgba(99,102,241,0.06) 1px, transparent 1px), linear-gradient(90deg, rgba(99,102,241,0.06) 1px, transparent 1px)",
          backgroundSize: "42px 42px",
        }}
      />

      <header className="print:hidden sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur px-4 lg:px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <button
            className="lg:hidden text-slate-400 hover:text-slate-200"
            onClick={() => setMenuOpen((o) => !o)}
            aria-label={menuOpen ? "Close menu" : "Open menu"}
          >
            {menuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
          <div className="w-8 h-8 rounded-md bg-indigo-500/15 border border-indigo-500/40 flex items-center justify-center">
            <Shield className="w-4 h-4 text-indigo-400" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-wide text-slate-100">
              AEGIS<span className="text-indigo-400">AI</span>
            </div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Enterprise Operations Copilot</div>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <Clock />
          {user && (
            <div className="hidden md:block text-right">
              <div className="text-xs text-slate-200">{user.full_name}</div>
              <div className="text-[10px] text-slate-500">{roleLabel(user.role)}</div>
            </div>
          )}
          <button
            onClick={signOut}
            className="flex items-center gap-1.5 text-[11px] text-slate-400 hover:text-red-400 border border-slate-700 hover:border-red-500/40 rounded px-2 py-1 transition-colors"
          >
            <LogOut className="w-3 h-3" /> Log out
          </button>
        </div>
      </header>

      <div className="relative flex">
        <aside className="print:hidden hidden lg:block w-56 flex-shrink-0 border-r border-slate-800/80 min-h-[calc(100vh-57px)] sticky top-[57px] self-start">
          {sidebar}
        </aside>

        {menuOpen && (
          <div className="lg:hidden fixed inset-0 top-[57px] z-20 bg-slate-950/95 overflow-y-auto">{sidebar}</div>
        )}

        <main className="relative flex-1 min-w-0 p-4 lg:p-5 max-w-[1400px] mx-auto">
          <Suspense fallback={<LoadingState />}>
            <Outlet />
          </Suspense>
        </main>
      </div>
    </div>
  );
}
