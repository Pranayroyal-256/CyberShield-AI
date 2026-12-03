import React, { useEffect, useState } from 'react';
import { Cpu, Play } from 'lucide-react';
import {
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts';
import { anomalyService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function AnomalyDetectionPage() {
  const [result, setResult] = useState(null);
  const [contamination, setContamination] = useState(0.11);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    anomalyService
      .listResults()
      .then((res) => {
        if (active && res.items?.length) {
          const latest = res.items[0];
          setResult({
            ...latest,
            normal_count: latest.total_records - latest.anomaly_count,
          });
        }
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRun = async () => {
    setError('');
    setRunning(true);
    try {
      const res = await anomalyService.analyze({ contamination: Number(contamination) });
      setResult(res);
    } catch (err) {
      setError(err.response?.data?.detail || 'Anomaly detection failed.');
    } finally {
      setRunning(false);
    }
  };

  const normalPts = (result?.records || [])
    .filter((r) => r.classification === 'normal')
    .map((r) => ({
      x: r.features.event_frequency_per_min,
      y: r.features.bytes_transferred_kb,
      z: r.anomaly_score,
      id: r.record_id,
    }));

  const anomPts = (result?.records || [])
    .filter((r) => r.classification === 'anomalous')
    .map((r) => ({
      x: r.features.event_frequency_per_min,
      y: r.features.bytes_transferred_kb,
      z: r.anomaly_score,
      id: r.record_id,
    }));

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#A855F7]">
            scikit-learn Isolation Forest
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Cpu className="w-6 h-6 text-[#A855F7]" /> ML Anomaly Detection
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Evaluates statistical outliers on a documented synthetic SOC telemetry benchmark. Anomaly scores do not prove malicious intent.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <label className="text-xs font-mono text-slate-300">
            Contamination:
            <select
              value={contamination}
              onChange={(e) => setContamination(e.target.value)}
              className="ml-2 bg-[#0A0B1A] border border-white/15 rounded-lg px-2 py-1 text-xs"
            >
              <option value="0.08">0.08</option>
              <option value="0.11">0.11</option>
              <option value="0.15">0.15</option>
            </select>
          </label>
          <button
            type="button"
            onClick={handleRun}
            disabled={running}
            className="px-4 py-2 rounded-xl bg-gradient-to-r from-[#A855F7] to-[#00F5FF] text-[#050510] font-semibold text-xs flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> {running ? 'Running Model...' : 'Run Benchmark Analysis'}
          </button>
        </div>
      </div>

      <StatusState
        loading={loading}
        error={error}
        empty={!result}
        emptyMessage="Click 'Run Benchmark Analysis' to fit the Isolation Forest model on the documented synthetic SOC dataset."
      >
        {result && (
          <>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <GlassPanel glow="purple">
                <p className="text-[11px] font-mono text-slate-400">MODEL VERSION</p>
                <p className="text-lg font-display font-bold mt-1 text-[#D8B4FE]">{result.model_version}</p>
                <p className="text-[11px] text-slate-400 mt-1 truncate">{result.dataset_name}</p>
              </GlassPanel>
              <GlassPanel>
                <p className="text-[11px] font-mono text-slate-400">FLAGGED OUTLIERS</p>
                <p className="text-2xl font-display font-bold mt-1 text-[#FF3355]">
                  {result.anomaly_count} / {result.total_records}
                </p>
                <p className="text-[11px] text-slate-400 mt-1">Avg Score: {result.avg_anomaly_score}</p>
              </GlassPanel>
              <GlassPanel>
                <p className="text-[11px] font-mono text-slate-400">EVALUATION PRECISION / RECALL</p>
                <p className="text-2xl font-display font-bold mt-1 text-[#00FF9C]">
                  {result.evaluation?.metrics
                    ? `${result.evaluation.metrics.precision} / ${result.evaluation.metrics.recall}`
                    : 'N/A'}
                </p>
                <p className="text-[11px] text-slate-400 mt-1">
                  F1 Score: {result.evaluation?.metrics?.f1_score ?? 'unlabeled batch'}
                </p>
              </GlassPanel>
              <GlassPanel>
                <p className="text-[11px] font-mono text-slate-400">NORMAL BASELINE</p>
                <p className="text-2xl font-display font-bold mt-1 text-[#00F5FF]">
                  {result.normal_count}
                </p>
                <p className="text-[11px] text-slate-400 mt-1">Within multivariate baseline</p>
              </GlassPanel>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <GlassPanel className="lg:col-span-2">
                <h3 className="font-display text-sm uppercase tracking-wider text-[#00F5FF] mb-4">
                  Normal vs Statistical Outlier Distribution (Event Rate vs Transfer KB)
                </h3>
                <div className="h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <ScatterChart>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(234,246,255,0.06)" />
                      <XAxis type="number" dataKey="x" name="Events/min" stroke="#64748b" tick={{ fontSize: 11 }} />
                      <YAxis type="number" dataKey="y" name="Bytes KB" stroke="#64748b" tick={{ fontSize: 11 }} />
                      <ZAxis type="number" dataKey="z" range={[40, 220]} name="Anomaly Score" />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0A0B1A',
                          border: '1px solid rgba(168,85,247,0.4)',
                          borderRadius: '12px',
                        }}
                      />
                      <Scatter name="Normal Baseline" data={normalPts} fill="#00F5FF" />
                      <Scatter name="Statistical Outlier" data={anomPts} fill="#FF3355" />
                    </ScatterChart>
                  </ResponsiveContainer>
                </div>
              </GlassPanel>

              <GlassPanel>
                <h3 className="font-display text-sm uppercase tracking-wider text-amber-300 mb-3">
                  Dataset &amp; Model Limitations
                </h3>
                <p className="text-xs text-slate-300 mb-3">{result.evaluation?.dataset_documentation}</p>
                <ul className="space-y-2 text-xs text-slate-400 list-disc list-inside">
                  {(result.evaluation?.limitations || []).map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              </GlassPanel>
            </div>

            <GlassPanel>
              <h3 className="font-display text-sm uppercase tracking-wider text-[#FF3355] mb-3">
                Flagged Outlier Explanations
              </h3>
              <div className="space-y-2.5">
                {(result.records || [])
                  .filter((r) => r.classification === 'anomalous')
                  .slice(0, 12)
                  .map((r) => (
                    <div key={r.record_id} className="p-3 rounded-xl bg-[#050510]/80 border border-[#FF3355]/25 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-bold text-[#FF3355]">{r.record_id}</span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-slate-300">Score: {r.anomaly_score}/100</span>
                          <SeverityBadge severity="high" />
                        </div>
                      </div>
                      <p className="text-slate-300 mt-1">{r.explanation}</p>
                    </div>
                  ))}
              </div>
            </GlassPanel>
          </>
        )}
      </StatusState>
    </div>
  );
}
