import React, { useState } from 'react';
import { Search, Server, ShieldAlert } from 'lucide-react';
import { scanService } from '../services/api';
import { GlassPanel } from '../components/common/GlassPanel';
import ETIEAnalysisView from '../components/common/ETIEAnalysisView';

export default function IpAnalyzerPage() {
  const [ip, setIp] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data = await scanService.scanIp(ip);
      setResult(data);
    } catch (err) {
      setError(err.response?.data?.detail || 'IP analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  const details = result?.detector_details;

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#A855F7]">
          IPv4 &amp; IPv6 Network Scope and Reputation
        </p>
        <h2 className="text-2xl font-display font-bold mt-1">IP Address Analyzer</h2>
        <p className="text-xs text-slate-400 mt-1">
          Validates IPv4/IPv6 syntax, classifies public/private scope, and queries external intel when configured without fabricating geolocation or ASN data.
        </p>
      </div>

      <GlassPanel glow="purple">
        <form onSubmit={handleAnalyze} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Server className="w-4 h-4 text-[#A855F7] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              required
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="8.8.8.8 or 2001:4860:4860::8888 or 192.168.1.10"
              className="w-full bg-[#050510]/90 border border-[#A855F7]/30 focus:border-[#00F5FF] rounded-xl pl-10 pr-4 py-3 text-sm outline-none font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-3 rounded-xl bg-gradient-to-r from-[#A855F7] to-[#00F5FF] text-[#050510] font-semibold text-sm flex items-center justify-center gap-2 hover:opacity-95 disabled:opacity-50"
          >
            <Search className="w-4 h-4" />
            <span>{loading ? 'Analyzing...' : 'Analyze IP'}</span>
          </button>
        </form>

        <div className="flex flex-wrap gap-2 mt-3 text-[11px]">
          <button
            type="button"
            onClick={() => setIp('8.8.8.8')}
            className="px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 font-mono"
          >
            Public IPv4 (8.8.8.8)
          </button>
          <button
            type="button"
            onClick={() => setIp('192.168.1.1')}
            className="px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 font-mono"
          >
            Private IPv4 (192.168.1.1)
          </button>
          <button
            type="button"
            onClick={() => setIp('2001:4860:4860::8888')}
            className="px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 font-mono"
          >
            Public IPv6
          </button>
        </div>

        {error && (
          <div className="mt-4 p-3 rounded-xl bg-[#FF3355]/10 border border-[#FF3355]/40 text-xs text-[#FF3355] flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </GlassPanel>

      {details && (
        <GlassPanel>
          <h3 className="font-display text-sm uppercase tracking-wider text-[#A855F7] mb-3">
            Network &amp; Attribution Telemetry
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 font-mono text-[10px]">VERSION</p>
              <p className="font-semibold mt-1">{details.version}</p>
            </div>
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 font-mono text-[10px]">NETWORK SCOPE</p>
              <p className="font-semibold mt-1 uppercase text-[#00F5FF]">{details.scope}</p>
            </div>
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 font-mono text-[10px]">COUNTRY / ASN</p>
              <p className="font-semibold mt-1">
                {details.geolocation?.country_code || 'Unavailable'} / {details.geolocation?.asn || 'Unavailable'}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 font-mono text-[10px]">ISP / OWNER</p>
              <p className="font-semibold mt-1 truncate">{details.geolocation?.isp || 'Unavailable'}</p>
            </div>
          </div>
          <p className="text-[11px] font-mono text-slate-400 mt-3">{details.geolocation?.availability}</p>
        </GlassPanel>
      )}

      {result && <ETIEAnalysisView result={result} />}
    </div>
  );
}
