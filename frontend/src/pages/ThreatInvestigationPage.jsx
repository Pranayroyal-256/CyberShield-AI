import React, { useCallback, useEffect, useState } from 'react';
import { Network, Plus, Link as LinkIcon } from 'lucide-react';
import { historyService, investigationService } from '../services/api';
import { GlassPanel, StatusState } from '../components/common/GlassPanel';
import InvestigationGraph from '../components/investigation/InvestigationGraph';

export default function ThreatInvestigationPage() {
  const [investigations, setInvestigations] = useState([]);
  const [scans, setScans] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [graphPayload, setGraphPayload] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [attachScanId, setAttachScanId] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [invRes, histRes] = await Promise.all([
        investigationService.list(),
        historyService.list({ page_size: 30 }),
      ]);
      const items = invRes.items || [];
      setInvestigations(items);
      setScans(histRes.items || []);
      const activeId = selectedId || items[0]?.id;
      if (activeId) {
        setSelectedId(activeId);
        const g = await investigationService.getGraph(activeId);
        setGraphPayload(g);
      } else {
        setGraphPayload(null);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load investigations.');
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleSelectCase = async (id) => {
    setSelectedId(id);
    setSelectedNode(null);
    const g = await investigationService.getGraph(id);
    setGraphPayload(g);
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!title.trim()) return;
    try {
      const created = await investigationService.create({
        title,
        description,
        scan_ids: attachScanId ? [Number(attachScanId)] : [],
      });
      setTitle('');
      setDescription('');
      setSelectedId(created.id);
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not create investigation.');
    }
  };

  const handleAttachScan = async () => {
    if (!selectedId || !attachScanId) return;
    await investigationService.attachScan(selectedId, Number(attachScanId));
    const g = await investigationService.getGraph(selectedId);
    setGraphPayload(g);
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
          Evidence-Linked Entity Correlation
        </p>
        <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
          <Network className="w-6 h-6 text-[#00F5FF]" /> Threat Investigation Graph
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Every relationship distinguishes directly observed, intelligence-source, and inferred links with explicit evidence descriptions.
        </p>
      </div>

      {/* Create Case Bar */}
      <GlassPanel glow="cyan">
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="New investigation title..."
            className="bg-[#050510]/85 border border-[#00F5FF]/25 rounded-xl px-3.5 py-2 text-xs outline-none"
          />
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Case scope / notes..."
            className="bg-[#050510]/85 border border-white/15 rounded-xl px-3.5 py-2 text-xs outline-none"
          />
          <select
            value={attachScanId}
            onChange={(e) => setAttachScanId(e.target.value)}
            className="bg-[#050510]/85 border border-white/15 rounded-xl px-3 py-2 text-xs font-mono outline-none"
          >
            <option value="">Optional: attach scan...</option>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} [{s.scan_type.toUpperCase()}] {s.input_value.slice(0, 32)}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="px-4 py-2 rounded-xl bg-gradient-to-r from-[#00F5FF] to-[#A855F7] text-[#050510] font-semibold text-xs flex items-center justify-center gap-1.5"
          >
            <Plus className="w-4 h-4" /> Create Investigation
          </button>
        </form>
      </GlassPanel>

      <StatusState loading={loading} error={error} empty={!investigations.length} emptyMessage="Create an investigation case above and attach a scan to build an evidence-backed relationship graph.">
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
          {/* Case List */}
          <GlassPanel className="space-y-2">
            <h3 className="font-display text-xs uppercase tracking-wider text-[#00F5FF] mb-2">
              Active Cases ({investigations.length})
            </h3>
            {investigations.map((inv) => (
              <button
                key={inv.id}
                type="button"
                onClick={() => handleSelectCase(inv.id)}
                className={`w-full text-left p-3 rounded-xl border text-xs transition-colors ${
                  selectedId === inv.id
                    ? 'bg-[#00F5FF]/15 border-[#00F5FF]/50'
                    : 'bg-[#050510]/70 border-white/5 hover:border-white/20'
                }`}
              >
                <p className="font-semibold text-slate-100 truncate">{inv.title}</p>
                <p className="text-[11px] font-mono text-slate-400 mt-1">
                  {inv.relationship_count} verified edge(s)
                </p>
              </button>
            ))}

            {selectedId && scans.length > 0 && (
              <div className="pt-3 border-t border-white/10 space-y-2">
                <p className="text-[10px] font-mono uppercase text-slate-400">Attach Additional Scan</p>
                <button
                  type="button"
                  onClick={handleAttachScan}
                  disabled={!attachScanId}
                  className="w-full py-2 rounded-xl bg-[#A855F7]/20 border border-[#A855F7]/40 text-[#D8B4FE] text-xs flex items-center justify-center gap-1.5 disabled:opacity-40"
                >
                  <LinkIcon className="w-3.5 h-3.5" /> Attach Selected Scan
                </button>
              </div>
            )}
          </GlassPanel>

          {/* Interactive Graph + Node Detail */}
          <div className="lg:col-span-3 space-y-4">
            <GlassPanel>
              <InvestigationGraph
                graph={graphPayload?.graph}
                selectedNode={selectedNode}
                onSelectNode={setSelectedNode}
              />
            </GlassPanel>

            {selectedNode && (
              <GlassPanel glow="purple">
                <p className="text-xs font-mono uppercase text-[#A855F7]">
                  Selected Entity: {selectedNode.type}
                </p>
                <h4 className="text-base font-semibold mt-1 break-all">{selectedNode.label}</h4>
                <div className="mt-3 space-y-2">
                  {(graphPayload?.graph?.edges || [])
                    .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .map((edge) => (
                      <div key={edge.id} className="p-3 rounded-xl bg-[#050510]/80 border border-white/10 text-xs">
                        <span className="font-mono text-[#00F5FF]">{edge.relationship_type}</span>{' '}
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-white/5 text-slate-300">
                          {edge.relationship_category.replaceAll('_', ' ')}
                        </span>
                        <p className="text-slate-300 mt-1">{edge.evidence_description}</p>
                      </div>
                    ))}
                </div>
              </GlassPanel>
            )}
          </div>
        </div>
      </StatusState>
    </div>
  );
}
