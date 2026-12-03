import React, { useState } from 'react';
import { FileSearch, ShieldAlert, UploadCloud } from 'lucide-react';
import { scanService } from '../services/api';
import { GlassPanel } from '../components/common/GlassPanel';
import ETIEAnalysisView from '../components/common/ETIEAnalysisView';

export default function FileScannerPage() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) return;
    setError('');
    setLoading(true);
    try {
      const data = await scanService.scanFile(file);
      setResult(data);
    } catch (err) {
      setError(err.response?.data?.detail || 'File scan failed.');
    } finally {
      setLoading(false);
    }
  };

  const details = result?.detector_details;

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00FF9C]">
          Zero-Execution Static Binary &amp; Document Inspection
        </p>
        <h2 className="text-2xl font-display font-bold mt-1">Safe File Scanner</h2>
        <p className="text-xs text-slate-400 mt-1">
          Computes SHA-256/SHA-1/MD5 hashes, checks magic bytes &amp; Shannon entropy inside an isolated private directory, never executes files, and deletes temp storage immediately.
        </p>
      </div>

      <GlassPanel glow="green">
        <form onSubmit={handleUpload} className="space-y-4">
          <label className="block border-2 border-dashed border-[#00FF9C]/35 hover:border-[#00FF9C]/70 rounded-2xl p-8 text-center cursor-pointer bg-[#050510]/60 transition-colors">
            <UploadCloud className="w-10 h-10 text-[#00FF9C] mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-200">
              {file ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)` : 'Select a file to analyze (Max 10 MB)'}
            </p>
            <p className="text-xs text-slate-400 mt-1">
              Supported: PDF, Office, TXT, JSON, LOG, CSV, ZIP, PNG/JPG, EML, EXE/DLL/Scripts (static hash &amp; header check only)
            </p>
            <input
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="hidden"
            />
          </label>

          <button
            type="submit"
            disabled={!file || loading}
            className="px-6 py-3 rounded-xl bg-gradient-to-r from-[#00FF9C] to-[#00F5FF] text-[#050510] font-semibold text-sm flex items-center gap-2 hover:opacity-95 disabled:opacity-40"
          >
            <FileSearch className="w-4 h-4" />
            <span>{loading ? 'Scanning Safely...' : 'Compute Hash & Analyze File'}</span>
          </button>
        </form>

        {error && (
          <div className="mt-4 p-3 rounded-xl bg-[#FF3355]/10 border border-[#FF3355]/40 text-xs text-[#FF3355] flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </GlassPanel>

      {details && (
        <GlassPanel>
          <h3 className="font-display text-sm uppercase tracking-wider text-[#00FF9C] mb-3">
            Static File Fingerprint
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 text-[10px]">SHA-256</p>
              <p className="break-all mt-1 text-[#00F5FF]">{details.sha256}</p>
            </div>
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 text-[10px]">MAGIC SIGNATURE</p>
              <p className="mt-1 text-slate-100">{details.detected_magic_type}</p>
            </div>
            <div className="p-3 rounded-xl bg-[#050510]/80 border border-white/5">
              <p className="text-slate-400 text-[10px]">ENTROPY / SIZE</p>
              <p className="mt-1 text-slate-100">
                {details.shannon_entropy} bits/byte · {details.size_bytes} bytes
              </p>
            </div>
          </div>
        </GlassPanel>
      )}

      {result && <ETIEAnalysisView result={result} />}
    </div>
  );
}
