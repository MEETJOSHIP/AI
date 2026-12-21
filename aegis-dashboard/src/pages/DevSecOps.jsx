import React, { useState } from "react";
import { Code2, GitBranch, Package, KeyRound, Play, GitCommit } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Button, Card, EmptyState, PageHeader, PageState, SeverityBadge, StatTile, Table } from "../components/ui";
import { SEV_STYLE, formatNumber, humanize, timeAgo } from "../lib/format";

const VULN_KEYS = ["critical", "high", "medium", "low", "unknown"];

export default function DevSecOps() {
  const { logout } = useAuth();
  const dev = useApiData("/api/devsecops/overview", { interval: 30000 });
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState("");
  const d = dev.data;
  const scan = d?.scan;

  const runScan = async () => {
    setScanning(true);
    setScanError("");
    try {
      await apiSend("POST", "/api/devsecops/scan");
      await dev.reload();
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setScanError(err.message);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="DevSecOps"
        icon={Code2}
        simulated={false}
        description="Scans this repository: dependencies against the OSV.dev vulnerability database, tracked files for leaked secrets, and git status."
        actions={
          <Button onClick={runScan} disabled={scanning}>
            <Play className="w-3.5 h-3.5" /> {scanning ? "Scanning..." : "Run scan"}
          </Button>
        }
      />
      {scanError && <div className="text-xs text-red-400">{scanError}</div>}
      <PageState {...dev}>
        {d && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <StatTile label="Dependencies" value={formatNumber(d.stats.dependencies)}
                hint={scan ? Object.entries(scan.dependencies.by_ecosystem).map(([k, v]) => `${v} ${k}`).join(" · ") : "No scan yet"} />
              <StatTile
                label="Known vulnerabilities"
                value={formatNumber(d.stats.open_vulnerabilities)}
                valueClass={d.stats.open_vulnerabilities ? "text-amber-400" : "text-emerald-400"}
                hint={scan ? `${d.vulnerability_totals.critical} critical · ${d.vulnerability_totals.high} high` : undefined}
              />
              <StatTile label="Secrets found" value={formatNumber(d.stats.secrets_found)}
                valueClass={d.stats.secrets_found ? "text-red-400" : "text-emerald-400"}
                hint={scan ? `${scan.scanned_files} tracked files scanned` : undefined} />
              <StatTile label="Last scan" value={d.stats.last_scan ? timeAgo(d.stats.last_scan) : "never"} valueClass="text-indigo-400"
                hint={scan ? humanize(scan.status) : undefined} />
            </div>

            {!scan ? (
              <Card title="No scan yet" icon={Play}>
                <EmptyState>Run the first scan to check dependencies and look for committed secrets.</EmptyState>
              </Card>
            ) : (
              <>
                {scan.osv_error && (
                  <div className="text-xs text-amber-400 bg-amber-500/10 border border-amber-500/30 rounded px-3 py-2">
                    Partial scan: {scan.osv_error}. Secrets and git results are still current.
                  </div>
                )}
                <Card
                  title="Dependency vulnerabilities"
                  icon={Package}
                  iconClass="text-amber-400"
                  actions={
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      {VULN_KEYS.map((k) => (
                        <span key={k} title={humanize(k)} className={d.vulnerability_totals[k] ? SEV_STYLE[k]?.text ?? "text-slate-400" : "text-slate-700"}>
                          {d.vulnerability_totals[k]}<span className="text-[9px] ml-0.5 uppercase">{k[0]}</span>
                        </span>
                      ))}
                    </div>
                  }
                >
                  <Table
                    rowKey={(v) => `${v.id}-${v.package}-${v.version}`}
                    rows={scan.vulnerabilities}
                    empty={scan.osv_error ? "Vulnerability lookup did not complete." : "No known vulnerabilities in the pinned dependencies."}
                    columns={[
                      { key: "severity", label: "Severity", render: (v) => <SeverityBadge severity={v.severity} /> },
                      {
                        key: "package", label: "Package",
                        render: (v) => (
                          <span className="font-mono">
                            {v.package}@{v.version}
                            <span className="text-slate-600"> · {v.ecosystem}{v.dev ? " (dev)" : ""}</span>
                          </span>
                        ),
                      },
                      {
                        key: "id", label: "Advisory",
                        render: (v) => (
                          <a className="font-mono text-indigo-400 hover:underline" href={`https://osv.dev/vulnerability/${v.id}`} target="_blank" rel="noreferrer">
                            {v.aliases[0] ?? v.id}
                          </a>
                        ),
                      },
                      { key: "summary", label: "Summary", className: "max-w-md" },
                      { key: "fixed_in", label: "Fixed in", className: "font-mono whitespace-nowrap", render: (v) => v.fixed_in.join(", ") || "—" },
                    ]}
                  />
                </Card>

                <Card title="Secrets in tracked files" icon={KeyRound} iconClass="text-red-400">
                  <Table
                    rowKey={(s) => `${s.file}:${s.line}`}
                    rows={scan.secrets}
                    empty="No secrets found in git-tracked files."
                    columns={[
                      { key: "file", label: "Location", render: (s) => <span className="font-mono">{s.file}:{s.line}</span> },
                      { key: "rule", label: "Rule", render: (s) => humanize(s.rule) },
                      { key: "preview", label: "Match (masked)", render: (s) => <span className="font-mono text-slate-500">{s.preview}</span> },
                    ]}
                  />
                  {scan.ignored_paths?.length > 0 && (
                    <div className="mt-3 text-[10px] text-slate-600">Ignored via .secretsignore: {scan.ignored_paths.join(", ")}</div>
                  )}
                </Card>
              </>
            )}

            <Card
              title="Repository"
              icon={GitBranch}
              actions={
                d.git.available && (
                  <span className="text-[11px] font-mono text-slate-400">
                    {d.git.branch} · {d.git.uncommitted_changes} uncommitted change{d.git.uncommitted_changes === 1 ? "" : "s"}
                  </span>
                )
              }
            >
              {!d.git.available ? (
                <EmptyState>git is not available on the API host.</EmptyState>
              ) : (
                <div className="divide-y divide-slate-800/70">
                  {d.git.commits.map((c) => (
                    <div key={c.hash} className="flex items-center gap-3 py-2 text-xs">
                      <GitCommit className="w-3.5 h-3.5 text-slate-600 flex-shrink-0" />
                      <span className="font-mono text-indigo-400">{c.short}</span>
                      <span className="flex-1 text-slate-300 truncate">{c.subject}</span>
                      <span className="text-slate-500 whitespace-nowrap">{c.author} · {timeAgo(c.date)}</span>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </>
        )}
      </PageState>
    </div>
  );
}
