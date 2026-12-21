import React from "react";
import { Code2, GitBranch, Package, KeyRound } from "lucide-react";
import { useApiData } from "../hooks/useApiData";
import { Card, PageHeader, PageState, StatTile, StatusBadge, Table } from "../components/ui";
import { SEV_STYLE, SEVERITIES, humanize, timeAgo } from "../lib/format";

function VulnCounts({ counts }) {
  return (
    <div className="flex items-center gap-2 font-mono">
      {SEVERITIES.map((s) => (
        <span key={s} title={humanize(s)} className={counts[s] ? SEV_STYLE[s].text : "text-slate-700"}>
          {counts[s]}
          <span className="text-[9px] ml-0.5 uppercase">{s[0]}</span>
        </span>
      ))}
    </div>
  );
}

export default function DevSecOps() {
  const dev = useApiData("/api/devsecops/overview", { interval: 30000 });
  const d = dev.data;

  return (
    <div className="space-y-5">
      <PageHeader
        title="DevSecOps"
        icon={Code2}
        simulated
        description="Code and dependency scanning, CI/CD pipelines, container and secrets security."
      />
      <PageState {...dev}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Repositories" value={d.stats.repositories} />
              <StatTile
                label="Open vulnerabilities"
                value={d.stats.open_vulnerabilities}
                valueClass="text-amber-400"
                hint={`${d.vulnerability_totals.critical} critical · ${d.vulnerability_totals.high} high`}
              />
              <StatTile label="Secrets exposed" value={d.stats.secrets_exposed} valueClass={d.stats.secrets_exposed ? "text-red-400" : "text-emerald-400"} />
              <StatTile label="Pipeline pass rate" value={`${d.stats.pipeline_pass_rate}%`} valueClass="text-indigo-400" />
            </div>

            <Card title="Repositories" icon={Code2}>
              <Table
                rowKey={(r) => r.name}
                rows={d.repositories}
                columns={[
                  { key: "name", label: "Repository", render: (r) => <span className="font-mono">{r.name}</span> },
                  { key: "vulnerabilities", label: "Vulnerabilities (C / H / M / L)", render: (r) => <VulnCounts counts={r.vulnerabilities} /> },
                  {
                    key: "secrets_found",
                    label: "Secrets",
                    render: (r) => (
                      <span className={`inline-flex items-center gap-1 ${r.secrets_found ? "text-red-400" : "text-slate-600"}`}>
                        <KeyRound className="w-3 h-3" /> {r.secrets_found}
                      </span>
                    ),
                  },
                  { key: "coverage", label: "Test coverage", className: "font-mono", render: (r) => `${r.coverage}%` },
                  { key: "last_scan", label: "Last scan", className: "text-slate-500 whitespace-nowrap", render: (r) => timeAgo(r.last_scan) },
                ]}
              />
            </Card>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <Card title="Recent pipeline runs" icon={GitBranch} className="lg:col-span-2">
                <Table
                  rowKey={(p) => p.id}
                  rows={d.pipelines}
                  columns={[
                    { key: "id", label: "Run", render: (p) => <span className="font-mono text-slate-500">{p.id}</span> },
                    { key: "repo", label: "Repository", render: (p) => <span className="font-mono">{p.repo}</span> },
                    { key: "branch", label: "Branch", render: (p) => <span className="font-mono text-indigo-300">{p.branch}</span> },
                    {
                      key: "status",
                      label: "Result",
                      render: (p) => (
                        <span className="flex items-center gap-2">
                          <StatusBadge status={p.status} />
                          {p.failed_stage && <span className="text-[10px] text-slate-500">at {p.failed_stage}</span>}
                        </span>
                      ),
                    },
                    { key: "duration_s", label: "Duration", className: "font-mono", render: (p) => `${Math.floor(p.duration_s / 60)}m ${p.duration_s % 60}s` },
                    { key: "started_at", label: "Started", className: "text-slate-500 whitespace-nowrap", render: (p) => timeAgo(p.started_at) },
                  ]}
                />
              </Card>

              <Card title="Container images" icon={Package} iconClass="text-cyan-400">
                <Table
                  rowKey={(i) => i.image}
                  rows={d.images}
                  columns={[
                    { key: "image", label: "Image", render: (i) => <span className="font-mono">{i.image}</span> },
                    { key: "base", label: "Base", className: "text-slate-500" },
                    { key: "critical", label: "Crit", className: "font-mono text-red-400 text-right" },
                    { key: "high", label: "High", className: "font-mono text-amber-400 text-right" },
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
