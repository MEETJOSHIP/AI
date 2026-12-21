import React, { useMemo, useState } from "react";
import { Boxes, Info } from "lucide-react";
import { useApiData } from "../hooks/useApiData";
import { Card, PageHeader, PageState, StatusBadge } from "../components/ui";
import { STATUS_HEX, humanize } from "../lib/format";

const WIDTH = 1000;
const HEIGHT = 520;
const NODE_W = 132;
const NODE_H = 40;

const ZONE_LABEL = { host: "API host", local: "Local services", internet: "Internet", saas: "SaaS / APIs" };
const ms = (v) => (v == null ? "—" : `${v} ms`);

/** Lay nodes out in one column per zone, spread evenly top to bottom. */
function layout(zones, nodes) {
  const colWidth = WIDTH / zones.length;
  const positions = {};
  zones.forEach((zone, zi) => {
    const inZone = nodes.filter((n) => n.zone === zone);
    const gap = HEIGHT / (inZone.length + 1);
    inZone.forEach((n, i) => {
      positions[n.id] = { x: colWidth * zi + colWidth / 2, y: 40 + gap * (i + 1) - 20 };
    });
  });
  return positions;
}

export default function DigitalTwin() {
  const twin = useApiData("/api/twin/topology", { interval: 10000 });
  const [selectedId, setSelectedId] = useState(null);
  const d = twin.data;

  const positions = useMemo(() => (d ? layout(d.zones, d.nodes) : {}), [d]);
  const selected = d?.nodes.find((n) => n.id === selectedId);
  const selectedEdges = d && selected ? d.edges.filter((e) => e.source === selected.id || e.target === selected.id) : [];
  const nodeLabel = (id) => d?.nodes.find((n) => n.id === id)?.label ?? id;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Digital Twin"
        icon={Boxes}
        simulated={false}
        description="The NOC's live checks drawn as a map: the API host linked to every monitored target. Click a node to inspect it."
      />
      <PageState {...twin}>
        {d && (
          <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
            <Card className="xl:col-span-3">
              <div className="overflow-x-auto">
                <svg viewBox={`0 0 ${WIDTH} ${HEIGHT + 40}`} className="w-full min-w-[720px]" role="img" aria-label="Infrastructure topology">
                  {d.zones.map((zone, zi) => (
                    <g key={zone}>
                      <rect
                        x={(WIDTH / d.zones.length) * zi + 6}
                        y={4}
                        width={WIDTH / d.zones.length - 12}
                        height={HEIGHT + 28}
                        rx={8}
                        fill="rgba(30,41,59,0.25)"
                        stroke="rgba(51,65,85,0.6)"
                      />
                      <text x={(WIDTH / d.zones.length) * (zi + 0.5)} y={26} textAnchor="middle" fontSize={11} fill="#64748b" style={{ textTransform: "uppercase", letterSpacing: 2 }}>
                        {ZONE_LABEL[zone] ?? zone}
                      </text>
                    </g>
                  ))}

                  {d.edges.map((e) => {
                    const a = positions[e.source];
                    const b = positions[e.target];
                    if (!a || !b) return null;
                    const highlighted = selected && (e.source === selected.id || e.target === selected.id);
                    return (
                      <line
                        key={`${e.source}-${e.target}`}
                        x1={a.x}
                        y1={a.y}
                        x2={b.x}
                        y2={b.y}
                        stroke={STATUS_HEX[e.status] ?? "#6366f1"}
                        strokeOpacity={highlighted ? 0.95 : selected ? 0.15 : 0.5}
                        strokeWidth={highlighted ? 2.5 : 1.5}
                        strokeDasharray={e.status === "down" ? "5 5" : undefined}
                      />
                    );
                  })}

                  {d.nodes.map((n) => {
                    const p = positions[n.id];
                    if (!p) return null;
                    const isSelected = n.id === selectedId;
                    return (
                      <g
                        key={n.id}
                        transform={`translate(${p.x - NODE_W / 2}, ${p.y - NODE_H / 2})`}
                        onClick={() => setSelectedId(isSelected ? null : n.id)}
                        onKeyDown={(ev) => (ev.key === "Enter" || ev.key === " ") && setSelectedId(isSelected ? null : n.id)}
                        tabIndex={0}
                        role="button"
                        aria-label={`${n.label}, ${n.status}`}
                        className="cursor-pointer outline-none"
                      >
                        <rect
                          width={NODE_W}
                          height={NODE_H}
                          rx={6}
                          fill="#0f172a"
                          stroke={isSelected ? "#a5b4fc" : STATUS_HEX[n.status] ?? "#6366f1"}
                          strokeWidth={isSelected ? 2 : 1.2}
                        />
                        <circle cx={14} cy={NODE_H / 2} r={4} fill={STATUS_HEX[n.status] ?? "#6366f1"}>
                          {n.status === "down" && <animate attributeName="opacity" values="1;0.2;1" dur="1.2s" repeatCount="indefinite" />}
                        </circle>
                        <text x={26} y={17} fontSize={11} fill="#e2e8f0">{n.label}</text>
                        <text x={26} y={31} fontSize={9} fill="#64748b">
                          {humanize(n.type)}{n.cpu != null ? ` · CPU ${n.cpu}%` : n.latency_ms != null ? ` · ${n.latency_ms} ms` : ""}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
              <div className="flex flex-wrap gap-4 mt-2 text-[11px] text-slate-500">
                {["up", "degraded", "down"].map((s) => (
                  <span key={s} className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full" style={{ background: STATUS_HEX[s] }} /> {humanize(s)}
                  </span>
                ))}
                <span className="flex items-center gap-1.5">
                  <span className="w-4 border-t border-dashed border-red-500" /> Link down
                </span>
              </div>
            </Card>

            <Card title={selected ? selected.label : "Node details"} icon={Info}>
              {selected ? (
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-2 gap-y-2">
                    <span className="text-slate-500">Status</span>
                    <span><StatusBadge status={selected.status} /></span>
                    <span className="text-slate-500">Type</span>
                    <span className="text-slate-300">{humanize(selected.type)}</span>
                    <span className="text-slate-500">Address</span>
                    <span className="font-mono text-slate-300 break-all">{selected.address}</span>
                    <span className="text-slate-500">Zone</span>
                    <span className="text-slate-300">{ZONE_LABEL[selected.zone] ?? selected.zone}</span>
                    {selected.cpu != null ? (
                      <>
                        <span className="text-slate-500">CPU</span>
                        <span className="font-mono text-slate-300">{selected.cpu}%</span>
                      </>
                    ) : (
                      <>
                        <span className="text-slate-500">Latency</span>
                        <span className="font-mono text-slate-300">{ms(selected.latency_ms)}</span>
                      </>
                    )}
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1.5">Connections</div>
                    <div className="space-y-1.5">
                      {selectedEdges.map((e) => (
                        <div key={`${e.source}-${e.target}`} className="flex items-center justify-between gap-2">
                          <span className="text-slate-300 truncate">
                            {nodeLabel(e.source === selected.id ? e.target : e.source)}
                          </span>
                          <span className="flex items-center gap-2 flex-shrink-0">
                            <span className="font-mono text-slate-500">{ms(e.latency_ms)}</span>
                            <StatusBadge status={e.status} />
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500 space-y-2">
                  <p>Select a node on the map to see its status, address and latency.</p>
                  <p>
                    {d.nodes.filter((n) => n.status !== "up").length} of {d.nodes.length} nodes need attention.
                  </p>
                </div>
              )}
            </Card>
          </div>
        )}
      </PageState>
    </div>
  );
}
