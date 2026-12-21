import React, { useState } from "react";
import { FileText, Download, Printer } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiGet, UnauthorizedError } from "../services/api";
import { Button, Card, DataBadge, LoadingState, PageHeader, PageState } from "../components/ui";
import { formatDateTime } from "../lib/format";

function downloadFile(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const csvCell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;

function toCsv(report) {
  const rows = [["Section", "Data", "Item", "Value"]];
  for (const section of report.sections) {
    for (const item of section.items) {
      rows.push([section.heading, section.simulated ? "simulated" : "live", item.label, item.value]);
    }
  }
  return rows.map((r) => r.map(csvCell).join(",")).join("\r\n");
}

export default function Reports() {
  const { token, logout } = useAuth();
  const types = useApiData("/api/reports");
  const [report, setReport] = useState(null);
  const [loadingId, setLoadingId] = useState(null);
  const [error, setError] = useState("");

  const generate = async (id) => {
    setLoadingId(id);
    setError("");
    try {
      setReport(await apiGet(`/api/reports/${id}`, token));
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setError(err.message);
    } finally {
      setLoadingId(null);
    }
  };

  const stamp = report ? report.generated_at.slice(0, 10) : "";

  return (
    <div className="space-y-5">
      <div className="print:hidden">
        <PageHeader title="Reports" icon={FileText} description="Generate executive, security and compliance reports. Export as CSV or JSON, or print to PDF." />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 print:hidden">
        <PageState {...types}>
          {types.data?.map((t) => (
            <Card key={t.id} title={t.title} icon={FileText}>
              <Button onClick={() => generate(t.id)} disabled={loadingId !== null} className="w-full">
                {loadingId === t.id ? "Generating..." : "Generate"}
              </Button>
            </Card>
          ))}
        </PageState>
      </div>

      {error && <div className="text-xs text-red-400">{error}</div>}
      {loadingId && !report && <LoadingState label="Generating report..." />}

      {report && (
        <Card
          title={report.title}
          icon={FileText}
          actions={
            <div className="flex gap-2 print:hidden">
              <Button variant="secondary" onClick={() => downloadFile(`aegis-${report.id}-${stamp}.csv`, toCsv(report), "text/csv")}>
                <Download className="w-3.5 h-3.5" /> CSV
              </Button>
              <Button variant="secondary" onClick={() => downloadFile(`aegis-${report.id}-${stamp}.json`, JSON.stringify(report, null, 2), "application/json")}>
                <Download className="w-3.5 h-3.5" /> JSON
              </Button>
              <Button variant="secondary" onClick={() => window.print()}>
                <Printer className="w-3.5 h-3.5" /> Print
              </Button>
            </div>
          }
        >
          <div className="text-[11px] text-slate-500 mb-4">
            Generated {formatDateTime(report.generated_at)} by {report.generated_by}
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {report.sections.map((section) => (
              <div key={section.heading} className="border border-slate-800 rounded-md p-3 break-inside-avoid">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">{section.heading}</h3>
                  <DataBadge simulated={section.simulated} />
                </div>
                <dl className="space-y-1.5 text-xs">
                  {section.items.map((item) => (
                    <div key={item.label} className="flex justify-between gap-4 border-b border-slate-800/50 last:border-0 pb-1.5">
                      <dt className="text-slate-400">{item.label}</dt>
                      <dd className="text-slate-200 font-mono text-right">{item.value}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
