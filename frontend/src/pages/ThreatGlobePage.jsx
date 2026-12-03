import React, { useEffect, useState } from 'react';
import { Globe, Info, MapPin } from 'lucide-react';
import { threatService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';
import ThreatGlobeCanvas from '../components/globe/ThreatGlobeCanvas';

class WebGLErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="threat-globe-canvas rounded-2xl bg-[#050510] border border-[#00F5FF]/25 flex flex-col items-center justify-center p-6 text-center">
          <Globe className="w-10 h-10 text-[#00F5FF] mb-2" />
          <p className="text-sm font-medium">3D WebGL context unavailable in this browser/environment.</p>
          <p className="text-xs text-slate-400 mt-1">Marker telemetry remains available in the right-hand provenance panel.</p>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function ThreatGlobePage() {
  const [globeData, setGlobeData] = useState(null);
  const [includeSimulated, setIncludeSimulated] = useState(true);
  const [selectedMarker, setSelectedMarker] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    setLoading(true);
    threatService
      .getGlobe(includeSimulated)
      .then((res) => {
        if (!active) return;
        setGlobeData(res);
        setSelectedMarker(res.markers?.[0] || null);
      })
      .catch((err) => {
        if (active) setError(err.response?.data?.detail || 'Failed to load 3D globe telemetry.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [includeSimulated]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            Three.js / React Three Fiber Geospatial Visualization
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Globe className="w-6 h-6 text-[#00F5FF]" /> 3D Global Threat Intelligence Map
          </h2>
        </div>

        <label className="min-h-11 inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-[#0A0B1A] border border-white/15 text-xs cursor-pointer">
          <input
            type="checkbox"
            checked={includeSimulated}
            onChange={(e) => setIncludeSimulated(e.target.checked)}
            className="accent-[#00F5FF]"
          />
          <span>Include Labeled Simulated Demo Markers</span>
        </label>
      </div>

      {globeData?.disclaimer && (
        <div className="p-3.5 rounded-xl bg-[#00F5FF]/10 border border-[#00F5FF]/30 text-xs text-slate-200 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-[#00F5FF] shrink-0 mt-0.5" />
          <span className="min-w-0 break-words">{globeData.disclaimer}</span>
        </div>
      )}

      <StatusState loading={loading} error={error}>
        {globeData && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2">
              <WebGLErrorBoundary>
                <ThreatGlobeCanvas
                  markers={globeData.markers}
                  selectedId={selectedMarker?.id}
                  onSelectMarker={setSelectedMarker}
                />
              </WebGLErrorBoundary>
            </div>

            <div className="space-y-4">
              <GlassPanel glow="cyan">
                <h3 className="font-display text-sm uppercase tracking-wider text-[#00F5FF] mb-3">
                  Selected Marker Provenance
                </h3>
                {selectedMarker ? (
                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <SeverityBadge severity={selectedMarker.severity} />
                      {selectedMarker.is_simulated ? (
                        <span className="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/40 font-mono text-[10px]">
                          SIMULATED DEMO
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full bg-[#00FF9C]/15 text-[#00FF9C] border border-[#00FF9C]/40 font-mono text-[10px]">
                          SOURCE-REPORTED
                        </span>
                      )}
                    </div>
                    <div>
                      <p className="text-slate-400 font-mono text-[10px]">INDICATOR</p>
                      <p className="font-mono font-semibold text-slate-100 break-all">{selectedMarker.indicator}</p>
                    </div>
                    <div>
                      <p className="text-slate-400 font-mono text-[10px]">LOCATION</p>
                      <p className="text-slate-200 flex items-center gap-1">
                        <MapPin className="w-3.5 h-3.5 text-[#00F5FF]" /> {selectedMarker.location}
                      </p>
                    </div>
                    <div>
                      <p className="text-slate-400 font-mono text-[10px]">SOURCE / EVIDENCE STATUS</p>
                      <p className="text-slate-300">
                        {selectedMarker.source} ({selectedMarker.evidence_status})
                      </p>
                    </div>
                    <div>
                      <p className="text-slate-400 font-mono text-[10px]">LOOKUP TIMESTAMP</p>
                      <p className="font-mono text-slate-300 break-words">{selectedMarker.lookup_timestamp}</p>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-400">
                    No georeferenced markers available. Analyze a public IP with a configured GeoIP-capable provider or enable simulated demo markers.
                  </p>
                )}
              </GlassPanel>

              <GlassPanel>
                <h4 className="font-display text-xs uppercase tracking-wider text-slate-300 mb-2">
                  Marker Index ({globeData.markers.length})
                </h4>
                <div className="text-[11px] font-mono text-slate-400 mb-3">
                  Verified source-reported: {globeData.verified_source_markers} · Simulated: {globeData.simulated_markers} · Unlocated IPs: {globeData.unlocated_ip_scans}
                </div>
                <div className="space-y-1.5 max-h-48 overflow-y-auto">
                  {globeData.markers.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setSelectedMarker(m)}
                      className={`w-full min-h-11 text-left p-2 rounded-lg text-xs border ${
                        selectedMarker?.id === m.id
                          ? 'bg-[#00F5FF]/15 border-[#00F5FF]/45'
                          : 'bg-[#050510]/70 border-white/5'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono truncate">{m.indicator}</span>
                        <SeverityBadge severity={m.severity} />
                      </div>
                    </button>
                  ))}
                </div>
              </GlassPanel>
            </div>
          </div>
        )}
      </StatusState>
    </div>
  );
}
