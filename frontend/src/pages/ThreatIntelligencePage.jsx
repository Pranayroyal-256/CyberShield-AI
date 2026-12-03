import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, Eye, Radar, XCircle } from 'lucide-react';
import { threatService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function ThreatIntelligencePage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    threatService
      .list({ page_size: 40 })
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => {
        if (active) setError(err.response?.data?.detail || 'Failed to load threat intelligence.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#FF2E93]">
          Provider Adapters &amp; Elevated Findings
        </p>
        <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
          <Radar className="w-6 h-6 text-[#FF2E93]" /> Threat Intelligence Hub
        </h2>
      </div>

      <StatusState loading={loading} error={error}>
        {data && (
          <>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {data.providers.map((p) => (
                <GlassPanel key={p.name}>
                  <div className="flex items-center justify-between">
                    <h3 className="font-display text-sm font-bold">{p.name}</h3>
                    {p.configured ? (
                      <span className="inline-flex items-center gap-1 text-xs font-mono text-[#00FF9C]">
                        <CheckCircle2 className="w-4 h-4" /> CONFIGURED
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-mono text-amber-300">
                        <XCircle className="w-4 h-4" /> LOCAL FALLBACK
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 mt-2">
                    Capabilities: {p.capabilities.join(', ')}
                  </p>
                </GlassPanel>
              ))}
            </div>

            <GlassPanel>
              <h3 className="font-display text-sm uppercase tracking-wider text-[#00F5FF] mb-4">
                Elevated Risk Indicators ({data.total})
              </h3>
              {data.items.length ? (
                <div className="space-y-3">
                  {data.items.map((item) => (
                    <div
                      key={item.id}
                      className="p-4 rounded-xl bg-[#050510]/80 border border-white/10 flex flex-col md:flex-row md:items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono uppercase text-[#00F5FF]">
                            {item.scan_type}
                          </span>
                          <SeverityBadge severity={item.severity} />
                          <span className="text-xs font-mono text-slate-400">
                            Score {item.risk_score}/100
                          </span>
                        </div>
                        <p className="text-sm font-medium truncate mt-1">{item.input_value}</p>
                        <p className="text-xs text-slate-400 mt-1">{item.summary}</p>
                      </div>
                      <Link
                        to={`/etie?scanId=${item.id}`}
                        className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#00F5FF]/15 border border-[#00F5FF]/35 text-[#00F5FF] text-xs"
                      >
                        <Eye className="w-3.5 h-3.5" /> Inspect ETIE
                      </Link>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-400">
                  No elevated threats recorded yet (risk score &ge; 20). Run scans to populate threat telemetry.
                </p>
              )}
            </GlassPanel>
          </>
        )}
      </StatusState>
    </div>
  );
}
