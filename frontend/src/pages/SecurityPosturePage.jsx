import React, { useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { Line, LineChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { postureService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function SecurityPosturePage() {
  const [posture, setPosture] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadPosture = async () => {
    setLoading(true);
    setError('');
    try {
      const [scoreData, histData] = await Promise.all([
        postureService.getScore(),
        postureService.getHistory(),
      ]);
      setPosture(scoreData);
      setHistory((histData.history || []).slice().reverse());
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to evaluate security posture.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadPosture();
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00FF9C]">
            Measurable Telemetry &amp; Configuration Health
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <ShieldCheck className="w-6 h-6 text-[#00FF9C]" /> Security Posture Score
          </h2>
        </div>

        <button
          type="button"
          onClick={loadPosture}
          className="px-4 py-2 rounded-xl bg-[#00FF9C]/15 border border-[#00FF9C]/40 text-[#00FF9C] text-xs font-medium flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Recompute Snapshot
        </button>
      </div>

      <StatusState loading={loading} error={error}>
        {posture && (
          <>
            <GlassPanel glow="green">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div>
                  <span className="text-xs font-mono uppercase text-[#00FF9C]">
                    Completeness: {posture.data_completeness.replaceAll('_', ' ')}
                  </span>
                  <h3 className="text-4xl font-display font-extrabold mt-1 text-[#00FF9C]">
                    {posture.overall_score} <span className="text-lg text-slate-400">/ 100</span>
                  </h3>
                  <p className="text-xs text-slate-300 mt-2 max-w-2xl">{posture.scope_note}</p>
                </div>
              </div>
            </GlassPanel>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
              {Object.entries(posture.categories).map(([key, cat]) => (
                <GlassPanel key={key}>
                  <p className="text-[11px] font-mono uppercase text-[#00F5FF]">
                    {key.replaceAll('_', ' ')}
                  </p>
                  <p className="text-2xl font-display font-bold mt-1">
                    {cat.score !== null ? `${cat.score}/100` : 'Insufficient Data'}
                  </p>
                  <p className="text-[11px] font-mono text-slate-400 uppercase mt-1">{cat.status}</p>
                  <p className="text-xs text-slate-300 mt-2">{cat.checks}</p>
                </GlassPanel>
              ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <GlassPanel>
                <h3 className="font-display text-sm uppercase tracking-wider text-[#00F5FF] mb-4">
                  Historical Posture Trend
                </h3>
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={history}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(234,246,255,0.06)" />
                      <XAxis
                        dataKey="created_at"
                        tickFormatter={(v) => new Date(v).toLocaleTimeString()}
                        stroke="#64748b"
                        tick={{ fontSize: 10 }}
                      />
                      <YAxis domain={[0, 100]} stroke="#64748b" tick={{ fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0A0B1A',
                          border: '1px solid rgba(0,255,156,0.35)',
                          borderRadius: '12px',
                        }}
                      />
                      <Line type="monotone" dataKey="overall_score" stroke="#00FF9C" strokeWidth={2.5} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </GlassPanel>

              <GlassPanel>
                <h3 className="font-display text-sm uppercase tracking-wider text-[#A855F7] mb-3">
                  Identified Weaknesses &amp; Remediation
                </h3>
                <div className="space-y-2.5 text-xs">
                  {posture.weaknesses.map((w, i) => (
                    <div key={i} className="p-3 rounded-xl bg-[#050510]/80 border border-white/10 flex items-center justify-between gap-2">
                      <div>
                        <p className="font-mono text-[10px] text-slate-400">{w.category}</p>
                        <p className="text-slate-200">{w.finding}</p>
                      </div>
                      <SeverityBadge severity={w.severity} />
                    </div>
                  ))}
                  {posture.recommendations.map((rec, i) => (
                    <div key={`r-${i}`} className="p-3 rounded-xl bg-[#00FF9C]/5 border border-[#00FF9C]/20">
                      <span className="font-mono text-[10px] uppercase text-[#00FF9C]">{rec.category}</span>
                      <p className="text-slate-200 mt-0.5">{rec.action}</p>
                    </div>
                  ))}
                </div>
              </GlassPanel>
            </div>
          </>
        )}
      </StatusState>
    </div>
  );
}
