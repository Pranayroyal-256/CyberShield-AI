import React, { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Download, Eye, History, Search, Trash2 } from 'lucide-react';
import { historyService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function ScanHistoryPage() {
  const [searchParams] = useSearchParams();
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState(searchParams.get('q') || '');
  const [scanType, setScanType] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [sort, setSort] = useState('desc');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await historyService.list({
        q: q || undefined,
        scan_type: scanType,
        severity,
        sort,
        page_size: 50,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load scan history.');
    } finally {
      setLoading(false);
    }
  }, [q, scanType, severity, sort]);

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  const handleDelete = async (id) => {
    if (!window.confirm(`Delete scan record #${id}? This cannot be undone.`)) return;
    try {
      await historyService.delete(id);
      fetchHistory();
    } catch (err) {
      setError(err.response?.data?.detail || 'Delete failed.');
    }
  };

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(items, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybershield-scan-history.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            Authenticated Analyst Ledger
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <History className="w-6 h-6 text-[#00F5FF]" /> Scan History ({total})
          </h2>
        </div>
        <button
          type="button"
          onClick={exportJson}
          disabled={!items.length}
          className="min-h-11 px-4 py-2 rounded-xl bg-[#00F5FF]/15 border border-[#00F5FF]/40 text-[#00F5FF] text-xs font-medium flex items-center gap-2 disabled:opacity-40"
        >
          <Download className="w-4 h-4" /> Export JSON
        </button>
      </div>

      <GlassPanel>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Filter indicator..."
              className="w-full min-h-11 bg-[#050510]/85 border border-white/10 focus:border-[#00F5FF] rounded-xl pl-9 pr-3 py-2 text-sm sm:text-xs outline-none"
            />
          </div>
          <select
            value={scanType}
            onChange={(e) => setScanType(e.target.value)}
            className="min-h-11 bg-[#050510]/85 border border-white/10 rounded-xl px-3 py-2 text-xs outline-none"
          >
            <option value="all">All Types</option>
            <option value="url">URL</option>
            <option value="ip">IP</option>
            <option value="file">File</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="min-h-11 bg-[#050510]/85 border border-white/10 rounded-xl px-3 py-2 text-xs outline-none"
          >
            <option value="all">All Severities</option>
            <option value="low">Low</option>
            <option value="moderate">Moderate</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="min-h-11 bg-[#050510]/85 border border-white/10 rounded-xl px-3 py-2 text-xs outline-none"
          >
            <option value="desc">Newest First</option>
            <option value="asc">Oldest First</option>
          </select>
        </div>
      </GlassPanel>

      <StatusState loading={loading} error={error} empty={!items.length} emptyMessage="No matching scan records found.">
        <GlassPanel className="overflow-hidden p-0">
          <div className="table-scroll" tabIndex={0} aria-label="Scan history table">
          <table className="min-w-[860px] w-full text-left text-xs">
            <thead className="border-b border-white/10 text-slate-400 font-mono uppercase">
              <tr>
                <th className="p-4">ID</th>
                <th className="p-4">Type</th>
                <th className="p-4">Target</th>
                <th className="p-4">Risk Score</th>
                <th className="p-4">Severity</th>
                <th className="p-4">Timestamp (Local)</th>
                <th className="p-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {items.map((row) => (
                <tr key={row.id} className="hover:bg-white/[0.02]">
                  <td className="p-4 font-mono text-slate-400">#{row.id}</td>
                  <td className="p-4 font-mono uppercase text-[#00F5FF]">{row.scan_type}</td>
                  <td className="p-4 max-w-xs truncate text-slate-100">{row.input_value}</td>
                  <td className="p-4 font-mono font-semibold">{row.risk_score}/100</td>
                  <td className="p-4">
                    <SeverityBadge severity={row.severity} />
                  </td>
                  <td className="p-4 text-slate-400 font-mono">
                    {new Date(row.created_at).toLocaleString()}
                  </td>
                  <td className="p-4 text-right space-x-2 whitespace-nowrap">
                    <Link
                      to={`/etie?scanId=${row.id}`}
                      className="min-h-11 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#00F5FF]/15 text-[#00F5FF] hover:bg-[#00F5FF]/25"
                    >
                      <Eye className="w-3.5 h-3.5" /> ETIE
                    </Link>
                    <button
                      type="button"
                      onClick={() => handleDelete(row.id)}
                      className="min-h-11 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#FF3355]/15 text-[#FF3355] hover:bg-[#FF3355]/25"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Delete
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
