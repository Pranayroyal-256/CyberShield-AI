import React, { useEffect, useState } from 'react';
import { ShieldAlert, ExternalLink } from 'lucide-react';
import { mitreService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function MitreExplorerPage() {
  const [data, setData] = useState(null);
  const [mappings, setMappings] = useState([]);
  const [selectedTech, setSelectedTech] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    Promise.all([mitreService.listTechniques(), mitreService.listMappings()])
      .then(([techRes, mapRes]) => {
        if (!active) return;
        setData(techRes);
        setMappings(mapRes.mappings || []);
        setSelectedTech(techRes.techniques?.[0] || null);
      })
      .catch((err) => {
        if (active) setError(err.response?.data?.detail || 'Failed to load MITRE ATT&CK data.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const groupedByTactic = (data?.techniques || []).reduce((acc, tech) => {
    acc[tech.tactic] = acc[tech.tactic] || [];
    acc[tech.tactic].push(tech);
    return acc;
  }, {});

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#FF2E93]">
            Evidence-Gated Adversary Behavior Mapping
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <ShieldAlert className="w-6 h-6 text-[#FF2E93]" /> MITRE ATT&amp;CK Explorer
          </h2>
          {data?.reference && (
            <p className="text-xs font-mono text-slate-400 mt-1">
              Reference: {data.reference.framework} {data.reference.reference_version} (Curated{' '}
              {data.reference.last_curated})
            </p>
          )}
        </div>
      </div>

      <StatusState loading={loading} error={error}>
        {data && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Matrix */}
            <div className="lg:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-4">
              {Object.entries(groupedByTactic).map(([tactic, techs]) => (
                <GlassPanel key={tactic}>
                  <p className="text-xs font-mono uppercase tracking-wider text-[#00F5FF] mb-3">
                    Tactic: {tactic}
                  </p>
                  <div className="space-y-2">
                    {techs.map((tech) => {
                      const matchedCount = mappings.filter(
                        (m) => m.technique_id === tech.technique_id
                      ).length;
                      const active = selectedTech?.technique_id === tech.technique_id;
                      return (
                        <button
                          key={tech.technique_id}
                          type="button"
                          onClick={() => setSelectedTech(tech)}
                          className={`w-full text-left p-3 rounded-xl border transition-all ${
                            active
                              ? 'bg-[#FF2E93]/15 border-[#FF2E93]/60'
                              : 'bg-[#050510]/80 border-white/10 hover:border-[#00F5FF]/40'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold text-[#FF2E93]">
                              {tech.technique_id}
                            </span>
                            <span className="text-[10px] font-mono text-slate-400">
                              {matchedCount} observed scan(s)
                            </span>
                          </div>
                          <p className="text-xs font-semibold text-slate-100 mt-1">{tech.name}</p>
                        </button>
                      );
                    })}
                  </div>
                </GlassPanel>
              ))}
            </div>

            {/* Technique Detail Panel */}
            <GlassPanel glow="purple">
              {selectedTech ? (
                <div className="space-y-4">
                  <div>
                    <span className="text-xs font-mono text-[#FF2E93]">{selectedTech.technique_id}</span>
                    <h3 className="font-display text-lg font-bold mt-0.5">{selectedTech.name}</h3>
                    <p className="text-xs font-mono text-[#00F5FF] mt-1">Tactic: {selectedTech.tactic}</p>
                  </div>

                  <div className="text-xs text-slate-300 space-y-2">
                    <p className="font-mono text-[10px] uppercase text-slate-400">What It Means</p>
                    <p>{selectedTech.description}</p>
                  </div>

                  <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/10 text-xs">
                    <p className="font-mono text-[10px] uppercase text-[#00F5FF] mb-1">
                      Strict Evidence-Gated Detection Logic
                    </p>
                    <p className="text-slate-300">{selectedTech.detection_logic}</p>
                  </div>

                  <div className="text-xs">
                    <p className="font-mono text-[10px] uppercase text-[#00FF9C] mb-1.5">
                      Recommended Mitigations
                    </p>
                    <ul className="list-disc list-inside space-y-1 text-slate-300">
                      {selectedTech.mitigations.map((m, i) => (
                        <li key={i}>{m}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-3 border-t border-white/10">
                    <p className="font-mono text-[10px] uppercase text-slate-400 mb-2">
                      Your Evidence-Supported Mappings
                    </p>
                    {mappings.filter((m) => m.technique_id === selectedTech.technique_id).length ? (
                      <div className="space-y-2">
                        {mappings
                          .filter((m) => m.technique_id === selectedTech.technique_id)
                          .map((m) => (
                            <div key={m.id} className="p-2.5 rounded-xl bg-[#050510]/80 border border-white/10 text-xs">
                              <div className="flex items-center justify-between">
                                <span className="font-mono text-[#00F5FF]">Scan #{m.scan_id}</span>
                                <SeverityBadge severity={m.confidence === 'high' ? 'high' : 'moderate'} />
                              </div>
                              <p className="text-slate-300 mt-1">{m.evidence_description}</p>
                            </div>
                          ))}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400">
                        No scans currently meet the evidence threshold for {selectedTech.technique_id}.
                      </p>
                    )}
                  </div>

                  <a
                    href={`https://attack.mitre.org/techniques/${selectedTech.technique_id.replace('.', '/')}/`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs text-[#00F5FF] hover:underline"
                  >
                    Official MITRE Reference <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              ) : (
                <p className="text-xs text-slate-400">Select a technique from the matrix.</p>
              )}
            </GlassPanel>
          </div>
        )}
      </StatusState>
    </div>
  );
}
