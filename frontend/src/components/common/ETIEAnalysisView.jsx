import React from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  Brain,
  CheckCircle2,
  Database,
  FileText,
  HelpCircle,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { GlassPanel, SeverityBadge } from './GlassPanel';

const QUALITY_BADGE = {
  verified_intelligence: 'bg-[#00FF9C]/15 text-[#00FF9C] border-[#00FF9C]/40',
  structural_observation: 'bg-[#00F5FF]/15 text-[#00F5FF] border-[#00F5FF]/40',
  heuristic: 'bg-[#A855F7]/15 text-[#D8B4FE] border-[#A855F7]/40',
};

export default function ETIEAnalysisView({ result }) {
  if (!result || !result.etie) return null;

  const { etie, intelligence_sources = [], narrative, mitre_mappings = [], scan_id } = result;
  const exp = etie.structured_explanation || {};
  const chartData = (etie.indicators || [])
    .filter((i) => i.score_contribution > 0)
    .map((i) => ({
      name: i.indicator_type.replaceAll('_', ' '),
      contribution: i.score_contribution,
      severity: i.severity,
    }));

  const scoreColor =
    etie.risk_score >= 70
      ? '#FF3355'
      : etie.risk_score >= 40
      ? '#A855F7'
      : etie.risk_score >= 20
      ? '#00F5FF'
      : '#00FF9C';

  return (
    <div className="space-y-6">
      {/* Header Summary Card */}
      <GlassPanel glow="cyan">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-[#00F5FF]">
                <Brain className="w-4 h-4" /> Explainable Threat Intelligence Engine ({etie.rule_version})
              </span>
              <SeverityBadge severity={etie.severity} />
              {scan_id && (
                <Link
                  to={`/reports?scanId=${scan_id}`}
                  className="ml-auto lg:ml-2 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#00F5FF]/15 border border-[#00F5FF]/35 text-[#00F5FF] text-xs hover:bg-[#00F5FF]/25"
                >
                  <FileText className="w-3.5 h-3.5" /> Export Report
                </Link>
              )}
            </div>
            <h3 className="text-lg font-display font-bold break-all">{result.input_value}</h3>
            <p className="text-xs text-slate-300">{exp.what_was_detected}</p>
            <p className="text-[11px] font-mono text-slate-400">{etie.score_nature}</p>
          </div>

          <div className="shrink-0 flex items-center gap-4 bg-[#050510]/85 p-4 rounded-2xl border border-white/10">
            <div className="text-center">
              <p className="text-[10px] font-mono uppercase text-slate-400">Heuristic Risk</p>
              <p className="text-4xl font-display font-extrabold" style={{ color: scoreColor }}>
                {etie.risk_score}
                <span className="text-base text-slate-500">/100</span>
              </p>
            </div>
          </div>
        </div>

        {narrative?.narrative && (
          <div className="mt-4 p-3.5 rounded-xl bg-[#A855F7]/10 border border-[#A855F7]/30 flex items-start gap-3">
            <Sparkles className="w-4 h-4 text-[#D8B4FE] shrink-0 mt-0.5" />
            <div className="text-xs text-slate-200 leading-relaxed">
              <span className="font-mono text-[10px] uppercase text-[#D8B4FE] block mb-0.5">
                Narrative Mode: {narrative.mode}
              </span>
              {narrative.narrative}
            </div>
          </div>
        )}
      </GlassPanel>

      {/* Risk Contribution Chart + 7-Part Structured Explanation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GlassPanel>
          <h4 className="font-display text-sm uppercase tracking-wider text-[#00F5FF] mb-4">
            Score Contribution Breakdown
          </h4>
          {chartData.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} layout="vertical" margin={{ left: 10, right: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(234,246,255,0.06)" />
                  <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis type="category" dataKey="name" width={150} stroke="#94a3b8" tick={{ fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0A0B1A',
                      border: '1px solid rgba(0,245,255,0.35)',
                      borderRadius: '12px',
                    }}
                  />
                  <Bar dataKey="contribution" radius={[0, 6, 6, 0]}>
                    {chartData.map((entry, idx) => (
                      <Cell
                        key={idx}
                        fill={
                          entry.severity === 'critical'
                            ? '#FF3355'
                            : entry.severity === 'high'
                            ? '#A855F7'
                            : '#00F5FF'
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="text-xs text-slate-400 py-10 text-center">
              No positive risk-score contributions were triggered for this target.
            </p>
          )}
        </GlassPanel>

        <GlassPanel>
          <h4 className="font-display text-sm uppercase tracking-wider text-[#A855F7] mb-4">
            Structured Forensic Explanation
          </h4>
          <div className="space-y-3 text-xs">
            <div className="p-3 rounded-xl bg-[#050510]/70 border border-white/5">
              <p className="font-mono text-[10px] uppercase text-[#00F5FF] mb-1">Why It Is Suspicious</p>
              <p className="text-slate-300 leading-relaxed">{exp.why_it_is_suspicious}</p>
            </div>

            <div className="p-3 rounded-xl bg-[#050510]/70 border border-white/5">
              <p className="font-mono text-[10px] uppercase text-[#00FF9C] mb-1">Verified Evidence</p>
              <ul className="list-disc list-inside text-slate-300 space-y-1">
                {(exp.verified_evidence || []).map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            </div>

            <div className="p-3 rounded-xl bg-[#050510]/70 border border-amber-500/20">
              <p className="font-mono text-[10px] uppercase text-amber-300 mb-1">
                Missing / Unavailable Evidence
              </p>
              <ul className="list-disc list-inside text-slate-400 space-y-1">
                {(exp.missing_or_unavailable_evidence || []).map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
        </GlassPanel>
      </div>

      {/* Indicator Cards */}
      <GlassPanel>
        <div className="flex items-center justify-between mb-4">
          <h4 className="font-display text-sm uppercase tracking-wider text-[#00F5FF]">
            Detected Indicators ({etie.indicators?.length || 0})
          </h4>
          <span className="text-[11px] font-mono text-slate-400">
            Deduplicated duplicates removed: {etie.deduplicated_indicators_removed || 0}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {(etie.indicators || []).map((ind, idx) => (
            <div
              key={idx}
              className="p-4 rounded-xl bg-[#050510]/80 border border-white/10 space-y-2"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="text-xs font-mono text-[#00F5FF] uppercase">
                    {ind.indicator_type.replaceAll('_', ' ')}
                  </p>
                  <p className="text-sm font-semibold text-slate-100 break-all">{ind.indicator_value}</p>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <span className="px-2 py-0.5 rounded-md bg-white/5 text-xs font-mono text-[#EAF6FF]">
                    +{ind.score_contribution}
                  </span>
                  <SeverityBadge severity={ind.severity} />
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{ind.why_it_matters}</p>

              <div className="flex flex-wrap items-center gap-2 pt-1 text-[10px] font-mono">
                <span
                  className={`px-2 py-0.5 rounded-full border ${
                    QUALITY_BADGE[ind.evidence_quality] || QUALITY_BADGE.heuristic
                  }`}
                >
                  {ind.evidence_quality.replaceAll('_', ' ')}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-white/5 text-slate-400">
                  method: {ind.detection_method}
                </span>
                <span className="px-2 py-0.5 rounded-full bg-white/5 text-slate-400">
                  confidence: {ind.confidence}
                </span>
              </div>

              <p className="text-[11px] text-[#00FF9C]/90 pt-1">
                <ShieldCheck className="w-3.5 h-3.5 inline mr-1" />
                {ind.recommended_action}
              </p>
            </div>
          ))}
        </div>
      </GlassPanel>

      {/* Intelligence Sources + Recommended Defensive Actions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GlassPanel>
          <div className="flex items-center gap-2 mb-4">
            <Database className="w-4 h-4 text-[#00F5FF]" />
            <h4 className="font-display text-sm uppercase tracking-wider text-[#00F5FF]">
              Intelligence Source Provenance
            </h4>
          </div>
          <div className="space-y-3">
            {intelligence_sources.map((src, i) => (
              <div key={i} className="p-3 rounded-xl bg-[#050510]/80 border border-white/10 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-100">{src.provider}</span>
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-mono text-[10px] uppercase ${
                      src.verification_status === 'verified'
                        ? 'bg-[#00FF9C]/15 text-[#00FF9C]'
                        : 'bg-slate-700/40 text-slate-300'
                    }`}
                  >
                    {src.verification_status === 'verified' ? (
                      <CheckCircle2 className="w-3 h-3" />
                    ) : (
                      <HelpCircle className="w-3 h-3" />
                    )}
                    {src.status}
                  </span>
                </div>
                <p className="text-[11px] font-mono text-slate-400 mt-1">
                  Lookup UTC: {src.lookup_timestamp}
                </p>
                {src.response_summary?.message && (
                  <p className="text-slate-400 mt-1">{src.response_summary.message}</p>
                )}
              </div>
            ))}
          </div>
        </GlassPanel>

        <GlassPanel>
          <div className="flex items-center gap-2 mb-4">
            <AlertCircle className="w-4 h-4 text-[#00FF9C]" />
            <h4 className="font-display text-sm uppercase tracking-wider text-[#00FF9C]">
              Recommended Defensive Actions
            </h4>
          </div>
          <ul className="space-y-2 text-xs text-slate-200">
            {(exp.recommended_next_steps || []).map((step, i) => (
              <li key={i} className="p-3 rounded-xl bg-[#050510]/80 border border-[#00FF9C]/20">
                {step}
              </li>
            ))}
          </ul>

          {mitre_mappings.length > 0 && (
            <div className="mt-5 pt-4 border-t border-white/10">
              <p className="text-xs font-mono uppercase text-[#FF2E93] mb-2">
                Evidence-Supported MITRE ATT&amp;CK Techniques
              </p>
              <div className="space-y-2">
                {mitre_mappings.map((m, idx) => (
                  <div key={idx} className="p-2.5 rounded-xl bg-[#FF2E93]/10 border border-[#FF2E93]/30 text-xs">
                    <span className="font-mono font-bold text-[#FF2E93]">{m.technique_id}</span>{' '}
                    <span className="font-semibold">{m.technique_name}</span> ({m.tactic})
                    <p className="text-slate-300 text-[11px] mt-1">{m.evidence_description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </GlassPanel>
      </div>
    </div>
  );
}
