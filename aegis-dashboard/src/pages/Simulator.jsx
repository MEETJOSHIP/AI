import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Crosshair, Play, CheckCircle2, XCircle, ShieldAlert } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Button, Card, PageHeader, PageState, SeverityBadge, StatusBadge } from "../components/ui";

const VERDICT_TEXT = {
  contained: "Attack contained",
  detected_not_contained: "Detected but not contained",
  missed: "Attack went undetected",
};

export default function Simulator() {
  const { token, logout } = useAuth();
  const scenarios = useApiData("/api/simulator/scenarios");
  const [selected, setSelected] = useState("phishing");
  const [createIncident, setCreateIncident] = useState(true);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  const run = async () => {
    setRunning(true);
    setError("");
    try {
      setResult(await apiSend("POST", "/api/simulator/run", token, { scenario: selected, create_incident: createIncident }));
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setError(err.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Attack Simulator"
        icon={Crosshair}
        simulated
        description="Run a simulated attack chain to test detection coverage. Nothing touches real systems."
      />

      <PageState {...scenarios}>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {scenarios.data?.map((s) => (
            <button
              key={s.id}
              onClick={() => setSelected(s.id)}
              aria-pressed={selected === s.id}
              className={`text-left rounded-lg p-4 border transition-colors ${
                selected === s.id ? "bg-indigo-500/10 border-indigo-500/50" : "bg-slate-900/60 border-slate-800 hover:border-slate-600"
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm font-medium text-slate-200">{s.name}</span>
                <SeverityBadge severity={s.severity} />
              </div>
              <p className="text-[11px] text-slate-500 leading-snug">{s.description}</p>
              <div className="text-[10px] font-mono text-slate-600 mt-2">{s.steps} stages</div>
            </button>
          ))}
        </div>
      </PageState>

      <div className="flex flex-wrap items-center gap-4">
        <Button onClick={run} disabled={running || !scenarios.data}>
          <Play className="w-3.5 h-3.5" /> {running ? "Running..." : "Run simulation"}
        </Button>
        <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
          <input type="checkbox" checked={createIncident} onChange={(e) => setCreateIncident(e.target.checked)} className="accent-indigo-500" />
          Open an incident if the attack is not contained
        </label>
        {error && <span className="text-xs text-red-400">{error}</span>}
      </div>

      {result && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Card title={`Kill chain: ${result.scenario.name}`} icon={Crosshair} iconClass="text-red-400" className="lg:col-span-2">
            <ol className="relative border-l border-slate-700 ml-2 space-y-4">
              {result.steps.map((s, i) => (
                <li key={i} className={`relative ml-5 ${s.reached ? "" : "opacity-40"}`}>
                  <span
                    className={`absolute -left-7 top-0.5 w-4 h-4 rounded-full ring-4 ring-slate-900 ${
                      !s.reached ? "bg-slate-600" : s.blocked ? "bg-emerald-500" : s.detected ? "bg-amber-500" : "bg-red-500"
                    }`}
                  />
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono text-slate-500">{s.reached ? `T+${s.time_offset_s}s` : "—"}</span>
                    <span className="font-mono text-indigo-400">{s.technique}</span>
                    <span className="text-slate-500">{s.technique_name}</span>
                  </div>
                  <div className={`text-sm mt-0.5 ${s.reached ? "text-slate-200" : "text-slate-400 line-through"}`}>{s.action}</div>
                  <div className="flex items-center gap-3 text-[11px] mt-1">
                    <span className="text-slate-500">Control: {s.control}</span>
                    {s.reached ? (
                      <>
                        <span className={`flex items-center gap-1 ${s.detected ? "text-emerald-400" : "text-red-400"}`}>
                          {s.detected ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
                          {s.detected ? "Detected" : "Missed"}
                        </span>
                        {s.blocked && <span className="text-emerald-400">Blocked, attack chain stopped</span>}
                      </>
                    ) : (
                      <span className="text-slate-500">Not reached</span>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </Card>

          <Card title="Outcome" icon={ShieldAlert} iconClass="text-amber-400">
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{VERDICT_TEXT[result.verdict]}</span>
                <StatusBadge status={result.verdict} />
              </div>
              <div>
                <div className="flex justify-between mb-1">
                  <span className="text-slate-500">Detection rate</span>
                  <span className="font-mono text-slate-200">{result.detection_rate}%</span>
                </div>
                <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${result.detection_rate >= 75 ? "bg-emerald-500" : result.detection_rate >= 50 ? "bg-amber-500" : "bg-red-500"}`}
                    style={{ width: `${result.detection_rate}%` }}
                  />
                </div>
              </div>
              {result.contained_at_step && <div className="text-slate-400">Contained at stage {result.contained_at_step}.</div>}
              <div>
                <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1.5">Recommendations</div>
                <ul className="space-y-1.5 text-slate-300">
                  {result.recommendations.map((r) => (
                    <li key={r} className="flex gap-2">
                      <span className="mt-1.5 w-1 h-1 rounded-full bg-indigo-500 flex-shrink-0" />
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
              {result.incident_id && (
                <div className="border-t border-slate-800 pt-3 text-slate-400">
                  An incident was opened and assigned to you.{" "}
                  <Link to="/incidents" className="text-indigo-400 hover:text-indigo-300">View incidents</Link>
                </div>
              )}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
