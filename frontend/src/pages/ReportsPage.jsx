import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, FileSpreadsheet, FileText } from 'lucide-react';
import { historyService, reportService } from '../services/api';
import { GlassPanel, StatusState } from '../components/common/GlassPanel';

export default function ReportsPage() {
  const [searchParams] = useSearchParams();
  const [scans, setScans] = useState([]);
  const [reports, setReports] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(searchParams.get('scanId') || '');
  const [format, setFormat] = useState('pdf');
  const [generating, setGenerating] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [histRes, repRes] = await Promise.all([
        historyService.list({ page_size: 40 }),
        reportService.list(),
      ]);
      const scanList = histRes.items || [];
      setScans(scanList);
      setReports(repRes.items || []);
      setSelectedScanId((prev) => prev || (scanList[0]?.id ? String(scanList[0].id) : ''));
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!selectedScanId) return;
    setGenerating(true);
    setError('');
    try {
      await reportService.generate(Number(selectedScanId), format);
      await loadAll();
    } catch (err) {
      setError(err.response?.data?.detail || 'Report generation failed.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (report) => {
    try {
      const blob = await reportService.downloadBlob(report.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = report.filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError('Failed to download report.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
          Audit-Ready Security Deliverables
        </p>
        <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
          <FileText className="w-6 h-6 text-[#00F5FF]" /> PDF &amp; CSV Report Center
        </h2>
      </div>

      <GlassPanel glow="cyan">
        <form onSubmit={handleGenerate} className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <select
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="md:col-span-2 bg-[#050510]/85 border border-[#00F5FF]/25 rounded-xl px-3 py-2.5 text-xs font-mono outline-none"
          >
            <option value="">Select a scan to export...</option>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} [{s.scan_type.toUpperCase()}] {s.input_value.slice(0, 48)} ({s.risk_score}/100)
              </option>
            ))}
          </select>

          <select
            value={format}
            onChange={(e) => setFormat(e.target.value)}
            className="bg-[#050510]/85 border border-white/15 rounded-xl px-3 py-2.5 text-xs font-mono outline-none"
          >
            <option value="pdf">PDF Forensic Report</option>
            <option value="csv">CSV Structured Export</option>
          </select>

          <button
            type="submit"
            disabled={!selectedScanId || generating}
            className="min-h-11 px-4 py-2.5 rounded-xl bg-gradient-to-r from-[#00F5FF] to-[#A855F7] text-[#050510] font-semibold text-xs disabled:opacity-40"
          >
            {generating ? 'Generating...' : 'Generate Report'}
          </button>
        </form>
      </GlassPanel>

      <StatusState loading={loading} error={error} empty={!reports.length} emptyMessage="No generated reports yet. Select a scan above to export a PDF or CSV report.">
        <GlassPanel className="overflow-hidden p-0">
          <div className="table-scroll" tabIndex={0} aria-label="Generated reports table">
          <table className="min-w-[760px] w-full text-left text-xs">
            <thead className="border-b border-white/10 text-slate-400 font-mono uppercase">
              <tr>
                <th className="p-4">Report ID</th>
                <th className="p-4">Scan ID</th>
                <th className="p-4">Format</th>
                <th className="p-4">Filename</th>
                <th className="p-4">Generated</th>
                <th className="p-4 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {reports.map((r) => (
                <tr key={r.id} className="hover:bg-white/[0.02]">
                  <td className="p-4 font-mono">#{r.id}</td>
                  <td className="p-4 font-mono text-[#00F5FF]">Scan #{r.scan_id}</td>
                  <td className="p-4 font-mono uppercase">
                    <span className="inline-flex items-center gap-1">
                      {r.report_format === 'pdf' ? (
                        <FileText className="w-3.5 h-3.5 text-[#FF2E93]" />
                      ) : (
                        <FileSpreadsheet className="w-3.5 h-3.5 text-[#00FF9C]" />
                      )}
                      {r.report_format}
                    </span>
                  </td>
                  <td className="p-4 font-mono text-slate-300">{r.filename}</td>
                  <td className="p-4 font-mono text-slate-400">
                    {new Date(r.created_at).toLocaleString()}
                  </td>
                  <td className="p-4 text-right">
                    <button
                      type="button"
                      onClick={() => handleDownload(r)}
                      className="min-h-11 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#00F5FF]/15 border border-[#00F5FF]/40 text-[#00F5FF] hover:bg-[#00F5FF]/25"
                    >
                      <Download className="w-3.5 h-3.5" /> Download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </GlassPanel>
      </StatusState>
    </div>
  );
}
