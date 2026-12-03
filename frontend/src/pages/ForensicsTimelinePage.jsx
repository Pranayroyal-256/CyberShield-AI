import React, { useCallback, useEffect, useState } from 'react';
import { Clock, Download, Search } from 'lucide-react';
import { forensicsService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function ForensicsTimelinePage() {
  const [events, setEvents] = useState([]);
  const [category, setCategory] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchTimeline = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await forensicsService.getTimeline({
        category,
        severity,
        q: q || undefined,
      });
      setEvents(data.events || []);
      setSelected((prev) => prev || data.events?.[0] || null);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load forensic timeline.');
    } finally {
      setLoading(false);
    }
  }, [category, severity, q]);

  useEffect(() => {
    fetchTimeline();
  }, [fetchTimeline]);

  const exportTimeline = () => {
    const blob = new Blob([JSON.stringify(events, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybershield-forensics-timeline.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            Immutable UTC Provenance Ledger
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Clock className="w-6 h-6 text-[#00F5FF]" /> Digital Forensics Timeline
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Stored in UTC and rendered in your local timezone ({Intl.DateTimeFormat().resolvedOptions().timeZone}).
          </p>
        </div>

        <button
          type="button"
          onClick={exportTimeline}
          disabled={!events.length}
          className="px-4 py-2 rounded-xl bg-[#00F5FF]/15 border border-[#00F5FF]/40 text-[#00F5FF] text-xs font-medium flex items-center gap-2 disabled:opacity-40"
        >
          <Download className="w-4 h-4" /> Export Timeline
        </button>
      </div>

      <GlassPanel>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search event description..."
              className="w-full bg-[#050510]/85 border border-white/10 rounded-xl pl-9 pr-3 py-2 text-xs outline-none"
            />
          </div>
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="bg-[#050510]/85 border border-white/10 rounded-xl px-3 py-2 text-xs outline-none"
          >
            <option value="all">All Categories</option>
            <option value="scanner">Scanner</option>
            <option value="threat_intel">Threat Intel</option>
            <option value="etie">ETIE</option>
            <option value="alert">Alert</option>
            <option value="monitoring">Monitoring</option>
            <option value="investigation">Investigation</option>
            <option value="reporting">Reporting</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="bg-[#050510]/85 border border-white/10 rounded-xl px-3 py-2 text-xs outline-none"
          >
            <option value="all">All Severities</option>
            <option value="info">Info</option>
            <option value="low">Low</option>
            <option value="moderate">Moderate</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
      </GlassPanel>

      <StatusState loading={loading} error={error} empty={!events.length} emptyMessage="No forensic timeline events logged yet.">
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <GlassPanel className="lg:col-span-2 space-y-3 max-h-[540px] overflow-y-auto">
            {events.map((ev) => (
              <button
                key={ev.id}
                type="button"
                onClick={() => setSelected(ev)}
                className={`w-full text-left p-3.5 rounded-xl border transition-colors ${
                  selected?.id === ev.id
                    ? 'bg-[#00F5FF]/12 border-[#00F5FF]/45'
                    : 'bg-[#050510]/75 border-white/10 hover:border-white/25'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-[#00F5FF] uppercase">{ev.event_type}</span>
                  <SeverityBadge severity={ev.severity === 'info' ? 'low' : ev.severity} />
                </div>
                <p className="text-xs text-slate-200 mt-1">{ev.description}</p>
                <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 mt-1.5">
                  <span>{new Date(ev.created_at).toLocaleString()}</span>
                  <span>{ev.evidence_ref}</span>
                </div>
              </button>
            ))}
          </GlassPanel>

          <GlassPanel glow="purple">
            <h3 className="font-display text-sm uppercase tracking-wider text-[#A855F7] mb-3">
              Event Provenance Detail
            </h3>
            {selected ? (
              <div className="space-y-3 text-xs">
                <div>
                  <p className="text-slate-400 font-mono text-[10px]">EVENT TYPE</p>
                  <p className="font-mono text-[#00F5FF]">{selected.event_type}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-mono text-[10px]">UTC TIMESTAMP</p>
                  <p className="font-mono">{selected.created_at}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-mono text-[10px]">LOCAL TIME</p>
                  <p className="font-mono">{new Date(selected.created_at).toLocaleString()}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-mono text-[10px]">DESCRIPTION</p>
                  <p className="text-slate-200">{selected.description}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-mono text-[10px] mb-1">METADATA</p>
                  <pre className="p-3 rounded-xl bg-[#050510]/85 border border-white/10 font-mono text-[11px] overflow-x-auto">
                    {JSON.stringify(selected.metadata || {}, null, 2)}
                  </pre>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-400">Select a timeline entry.</p>
            )}
          </GlassPanel>
        </div>
      </StatusState>
    </div>
  );
}
