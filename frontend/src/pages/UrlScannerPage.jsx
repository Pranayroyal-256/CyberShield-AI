import React, { useState } from 'react';
import { Link2, Search, ShieldAlert } from 'lucide-react';
import { scanService } from '../services/api';
import { GlassPanel } from '../components/common/GlassPanel';
import ETIEAnalysisView from '../components/common/ETIEAnalysisView';

export default function UrlScannerPage() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data = await scanService.scanUrl(url);
      setResult(data);
    } catch (err) {
      setError(err.response?.data?.detail || 'URL analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
          Static Phishing &amp; Lexical Inspection
        </p>
        <h2 className="text-2xl font-display font-bold mt-1">URL Phishing Detection Engine</h2>
        <p className="text-xs text-slate-400 mt-1">
          Inspects URL structure, brand impersonation, IDN homographs, and threat feeds without browsing or executing the target URL.
        </p>
      </div>

      <GlassPanel glow="cyan">
        <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Link2 className="w-4 h-4 text-[#00F5FF] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/login or http://paypal.verify-account-update.xyz/signin"
              className="w-full bg-[#050510]/90 border border-[#00F5FF]/25 focus:border-[#00F5FF] rounded-xl pl-10 pr-4 py-3 text-sm outline-none font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-3 rounded-xl bg-gradient-to-r from-[#00F5FF] to-[#A855F7] text-[#050510] font-semibold text-sm flex items-center justify-center gap-2 hover:opacity-95 disabled:opacity-50"
          >
            <Search className="w-4 h-4" />
            <span>{loading ? 'Analyzing...' : 'Analyze URL'}</span>
          </button>
        </form>

        <div className="flex flex-wrap gap-2 mt-3 text-[11px]">
          <button
            type="button"
            onClick={() => setUrl('http://paypal.com.verify-login-security.xyz/account/update?token=1')}
            className="px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 font-mono"
          >
            Test Phishing Sample
          </button>
          <button
            type="button"
            onClick={() => setUrl('https://github.com/trending')}
            className="px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 font-mono"
          >
            Test Benign Sample
          </button>
        </div>

        {error && (
          <div className="mt-4 p-3 rounded-xl bg-[#FF3355]/10 border border-[#FF3355]/40 text-xs text-[#FF3355] flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </GlassPanel>

      {result && <ETIEAnalysisView result={result} />}
    </div>
  );
}
