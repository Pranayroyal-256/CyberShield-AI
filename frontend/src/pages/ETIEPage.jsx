import React, { useEffect, useState } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import { Brain, History } from 'lucide-react';
import { historyService, scanService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';
import ETIEAnalysisView from '../components/common/ETIEAnalysisView';

export default function ETIEPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanIdParam = searchParams.get('scanId');
  const [scans, setScans] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    historyService
      .list({ page_size: 20 })
      .then(async (res) => {
        if (!active) return;
        setScans(res.items || []);
        const targetId = scanIdParam || res.items?.[0]?.id;
        if (targetId) {
          const exp = await scanService.getExplanation(targetId);
          if (active) setSelected(exp);
        }
      })
      .catch((err) => {
        if (active) setError(err.response?.data?.detail || 'Failed to load ETIE explanation.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [scanIdParam]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            Centerpiece Innovation
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Brain className="w-6 h-6 text-[#00F5FF]" /> Explainable Threat Intelligence Engine (ETIE)
          </h2>
        </div>
        {scans.length > 0 && (
          <select
            value={selected?.scan_id || ''}
            onChange={(e) => setSearchParams({ scanId: e.target.value })}
            className="bg-[#0A0B1A] border border-[#00F5FF]/30 rounded-xl px-3.5 py-2 text-xs font-mono outline-none max-w-md"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} [{s.scan_type.toUpperCase()}] {s.input_value.slice(0, 48)} ({s.risk_score}/100)
              </option>
            ))}
          </select>
        )}
      </div>

      <StatusState
        loading={loading}
        error={error}
        empty={!selected}
        emptyMessage="No scans available yet. Run a URL, IP, or File scan to inspect ETIE score explanations and evidence provenance."
      >
        {selected && <ETIEAnalysisView result={selected} />}
      </StatusState>

      {!loading && !selected && (
        <GlassPanel className="text-center">
          <Link
            to="/scanner/url"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#00F5FF]/20 border border-[#00F5FF]/40 text-[#00F5FF] text-xs font-medium"
          >
            <History className="w-4 h-4" /> Launch URL Scanner
          </Link>
        </GlassPanel>
      )}
    </div>
  );
}
