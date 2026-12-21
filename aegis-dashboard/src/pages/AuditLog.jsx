import React, { useState } from "react";
import { ScrollText, RefreshCw } from "lucide-react";
import { useApiData } from "../hooks/useApiData";
import { Button, Card, PageHeader, PageState, Table } from "../components/ui";
import { formatDateTime, timeAgo } from "../lib/format";

const PAGE_SIZE = 25;

const selectClass =
  "bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 outline-none focus:border-indigo-500";

function Detail({ detail }) {
  const entries = Object.entries(detail ?? {});
  if (!entries.length) return <span className="text-slate-600">—</span>;
  return (
    <span className="font-mono text-[11px] text-slate-400 break-all">
      {entries.map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ")}
    </span>
  );
}

export default function AuditLog() {
  const [action, setAction] = useState("");
  const [page, setPage] = useState(0);
  const query = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
  if (action) query.set("action", action);
  const audit = useApiData(`/api/audit/?${query}`, { interval: 15000 });
  const total = audit.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="space-y-5">
      <PageHeader
        title="Audit Log"
        icon={ScrollText}
        simulated={false}
        description="Who did what: sign-ins, role changes, incident edits, scans and simulator runs. Visible to admins and managers."
        actions={<Button variant="secondary" onClick={audit.reload} aria-label="Refresh"><RefreshCw className="w-3.5 h-3.5" /></Button>}
      />
      <Card
        title={audit.data ? `${total} entr${total === 1 ? "y" : "ies"}` : "Entries"}
        actions={
          <select className={selectClass} value={action} aria-label="Filter by action"
            onChange={(e) => { setAction(e.target.value); setPage(0); }}>
            <option value="">All actions</option>
            {(audit.data?.actions ?? []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        }
      >
        <PageState {...audit}>
          {audit.data && (
            <>
              <Table
                rowKey={(r) => r.id}
                rows={audit.data.items}
                empty="No audit entries match."
                columns={[
                  { key: "created_at", label: "When", className: "whitespace-nowrap",
                    render: (r) => <span title={formatDateTime(r.created_at)}>{timeAgo(r.created_at)}</span> },
                  { key: "actor_email", label: "Actor", render: (r) => r.actor_email ?? <span className="text-slate-600">system</span> },
                  { key: "action", label: "Action", render: (r) => <span className="font-mono text-indigo-300">{r.action}</span> },
                  { key: "target", label: "Target", className: "whitespace-nowrap",
                    render: (r) => (r.target_type ? `${r.target_type} ${r.target_id ?? ""}` : "—") },
                  { key: "detail", label: "Detail", render: (r) => <Detail detail={r.detail} /> },
                  { key: "ip", label: "IP", render: (r) => <span className="font-mono text-slate-500">{r.ip ?? "—"}</span> },
                ]}
              />
              {total > PAGE_SIZE && (
                <div className="flex items-center justify-between pt-3 mt-1 border-t border-slate-800 text-xs text-slate-500">
                  <span>Showing {page * PAGE_SIZE + 1}–{Math.min(total, (page + 1) * PAGE_SIZE)} of {total}</span>
                  <div className="flex gap-2">
                    <Button variant="secondary" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>Prev</Button>
                    <Button variant="secondary" disabled={page >= pages - 1} onClick={() => setPage((p) => p + 1)}>Next</Button>
                  </div>
                </div>
              )}
            </>
          )}
        </PageState>
      </Card>
    </div>
  );
}
