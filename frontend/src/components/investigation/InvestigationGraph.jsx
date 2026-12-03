import React, { useRef, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw } from 'lucide-react';

const NODE_COLORS = {
  investigation: '#00F5FF',
  url: '#A855F7',
  domain: '#38BDF8',
  ip: '#FF2E93',
  file: '#00FF9C',
  indicator: '#F59E0B',
  intelligence_source: '#10B981',
  mitre_technique: '#FF3355',
};

const EDGE_COLORS = {
  directly_observed: '#00F5FF',
  intelligence_source: '#00FF9C',
  inferred: '#A855F7',
};

export default function InvestigationGraph({ graph, selectedNode, onSelectNode }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const [categoryFilter, setCategoryFilter] = useState('all');
  const activePointers = useRef(new Map());
  const pinchStart = useRef(null);

  const nodes = graph?.nodes || [];
  const edges = (graph?.edges || []).filter(
    (e) => categoryFilter === 'all' || e.relationship_category === categoryFilter
  );

  const nodeById = Object.fromEntries(nodes.map((n) => [n.id, n]));

  const handlePointerDown = (e) => {
    if (e.target.tagName === 'svg' || e.target.dataset.canvas) {
      e.currentTarget.setPointerCapture(e.pointerId);
      activePointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (activePointers.current.size === 2) {
        const [first, second] = [...activePointers.current.values()];
        pinchStart.current = {
          distance: Math.hypot(first.x - second.x, first.y - second.y),
          zoom,
        };
        setDragging(false);
        return;
      }
      setDragging(true);
      setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
    }
  };

  const handlePointerMove = (e) => {
    if (!activePointers.current.has(e.pointerId)) return;
    activePointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (activePointers.current.size > 1 && pinchStart.current) {
      const [first, second] = [...activePointers.current.values()];
      const distance = Math.hypot(first.x - second.x, first.y - second.y);
      const nextZoom = pinchStart.current.zoom * (distance / Math.max(pinchStart.current.distance, 1));
      setZoom(Math.max(0.5, Math.min(2.2, nextZoom)));
      return;
    }
    if (dragging) setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
  };

  const handlePointerUp = (e) => {
    activePointers.current.delete(e.pointerId);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    pinchStart.current = null;
    if (activePointers.current.size === 1) {
      const [remaining] = activePointers.current.values();
      setDragging(true);
      setDragStart({ x: remaining.x - pan.x, y: remaining.y - pan.y });
    } else {
      setDragging(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <button
            type="button"
            onClick={() => setCategoryFilter('all')}
            className={`min-h-11 px-3 rounded-lg border ${
              categoryFilter === 'all' ? 'border-[#00F5FF] text-[#00F5FF] bg-[#00F5FF]/10' : 'border-white/10 text-slate-400'
            }`}
          >
            All Edges ({graph?.edges?.length || 0})
          </button>
          <button
            type="button"
            onClick={() => setCategoryFilter('directly_observed')}
            className={`min-h-11 px-3 rounded-lg border ${
              categoryFilter === 'directly_observed' ? 'border-[#00F5FF] text-[#00F5FF] bg-[#00F5FF]/10' : 'border-white/10 text-slate-400'
            }`}
          >
            Directly Observed ({graph?.counts?.directly_observed || 0})
          </button>
          <button
            type="button"
            onClick={() => setCategoryFilter('intelligence_source')}
            className={`min-h-11 px-3 rounded-lg border ${
              categoryFilter === 'intelligence_source' ? 'border-[#00FF9C] text-[#00FF9C] bg-[#00FF9C]/10' : 'border-white/10 text-slate-400'
            }`}
          >
            Intel Source ({graph?.counts?.intelligence_source || 0})
          </button>
          <button
            type="button"
            onClick={() => setCategoryFilter('inferred')}
            className={`min-h-11 px-3 rounded-lg border ${
              categoryFilter === 'inferred' ? 'border-[#A855F7] text-[#D8B4FE] bg-[#A855F7]/10' : 'border-white/10 text-slate-400'
            }`}
          >
            Inferred ({graph?.counts?.inferred || 0})
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.2, +(z + 0.15).toFixed(2)))}
            className="min-h-11 min-w-11 flex items-center justify-center rounded-lg bg-[#050510] border border-white/15 hover:border-[#00F5FF]"
            aria-label="Zoom in"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.15).toFixed(2)))}
            className="min-h-11 min-w-11 flex items-center justify-center rounded-lg bg-[#050510] border border-white/15 hover:border-[#00F5FF]"
            aria-label="Zoom out"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
            className="min-h-11 min-w-11 flex items-center justify-center rounded-lg bg-[#050510] border border-white/15 hover:border-[#00F5FF]"
            aria-label="Reset view"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="investigation-canvas relative rounded-2xl bg-[#050510]/90 border border-[#00F5FF]/20 overflow-hidden select-none">
        <svg
          className="w-full h-full touch-none cursor-grab active:cursor-grabbing"
          viewBox="0 0 840 520"
          aria-label="Interactive investigation graph. Drag to pan and pinch to zoom."
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
        >
          <rect width="840" height="520" fill="transparent" data-canvas="true" />
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {edges.map((edge) => {
              const s = nodeById[edge.source];
              const t = nodeById[edge.target];
              if (!s || !t) return null;
              const stroke = EDGE_COLORS[edge.relationship_category] || '#64748b';
              const dashed = edge.relationship_category === 'inferred' ? '5 4' : undefined;
              const mx = (s.x + t.x) / 2;
              const my = (s.y + t.y) / 2;
              return (
                <g key={edge.id}>
                  <line
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke={stroke}
                    strokeOpacity={0.55}
                    strokeWidth={1.8}
                    strokeDasharray={dashed}
                  />
                  <text
                    x={mx}
                    y={my - 4}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize="8"
                    fontFamily="monospace"
                  >
                    {edge.relationship_type}
                  </text>
                </g>
              );
            })}

            {nodes.map((node) => {
              const color = NODE_COLORS[node.type] || '#EAF6FF';
              const isSelected = selectedNode?.id === node.id;
              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => onSelectNode(node)}
                  className="cursor-pointer"
                >
                  <circle
                    r={isSelected ? 22 : 17}
                    fill="#0A0B1A"
                    stroke={color}
                    strokeWidth={isSelected ? 3 : 2}
                  />
                  <circle r={6} fill={color} />
                  <text
                    y={30}
                    textAnchor="middle"
                    fill="#EAF6FF"
                    fontSize="9.5"
                    fontWeight="600"
                    className="node-label"
                  >
                    {node.label.length > 26 ? `${node.label.slice(0, 24)}…` : node.label}
                  </text>
                  <text
                    y={41}
                    textAnchor="middle"
                    fill={color}
                    fontSize="7.5"
                    fontFamily="monospace"
                    className="node-type-label"
                  >
                    {node.type.toUpperCase()}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>
    </div>
  );
}
