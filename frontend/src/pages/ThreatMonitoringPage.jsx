import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Check, Radio, RefreshCw, Zap } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { monitoringService } from '../services/api';
import { GlassPanel, SeverityBadge, StatusState } from '../components/common/GlassPanel';

export default function ThreatMonitoringPage() {
  const { token } = useAuth();
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState(null);
  const [severity, setSeverity] = useState('all');
  const [wsStatus, setWsStatus] = useState('connecting');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const wsRef = useRef(null);
  const reconnectTimer = useRef(null);

  const fetchEvents = useCallback(async () => {
    try {
      const data = await monitoringService.listEvents({ severity });
      setEvents(data.events || []);
      setStats(data.stats);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load threat monitoring events.');
    } finally {
      setLoading(false);
    }
  }, [severity]);

  useEffect(() => {
    fetchEvents();
  }, [fetchEvents]);

  useEffect(() => {
    if (!token) return;
    let unmounted = false;

    const connectWs = () => {
      const wsBase =
        import.meta.env.VITE_WS_BASE_URL ||
        `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`;
      const ws = new WebSocket(`${wsBase}/ws/threats?token=${encodeURIComponent(token)}`);
      wsRef.current = ws;
      setWsStatus('connecting');

      ws.onopen = () => {
        if (!unmounted) setWsStatus('connected');
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'new_threat_event' || msg.type === 'event_acknowledged') {
            fetchEvents();
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (unmounted) return;
        setWsStatus('reconnecting');
        reconnectTimer.current = setTimeout(connectWs, 3000);
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connectWs();
    return () => {
      unmounted = true;
      clearTimeout(reconnectTimer.current);
      if (wsRef.current) wsRef.current.close();
    };
  }, [token, fetchEvents]);

  const handleAcknowledge = async (id) => {
    await monitoringService.acknowledge(id);
    fetchEvents();
  };

  const handleSimulate = async () => {
    await monitoringService.simulate();
    fetchEvents();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            FastAPI WebSocket Event Pipeline
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Activity className="w-6 h-6 text-[#00F5FF]" /> Real-Time Threat Monitoring
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-[#0A0B1A] border border-white/10 text-xs font-mono">
            <Radio
              className={`w-3.5 h-3.5 ${
                wsStatus === 'connected' ? 'text-[#00FF9C]' : 'text-amber-400 animate-pulse'
              }`}
            />
            <span>WS: {wsStatus.toUpperCase()}</span>
          </div>

          <button
            type="button"
            onClick={handleSimulate}
            className="px-3.5 py-2 rounded-xl bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-medium flex items-center gap-1.5 hover:bg-amber-500/25"
          >
            <Zap className="w-3.5 h-3.5" /> Emit Simulated Test Event
          </button>

          <button
            type="button"
            onClick={fetchEvents}
            className="p-2 rounded-xl bg-[#0A0B1A] border border-white/15 text-slate-300 hover:border-[#00F5FF]"
            aria-label="Refresh events"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <GlassPanel>
            <p className="text-[11px] font-mono text-slate-400">TOTAL EVENTS</p>
            <p className="text-2xl font-display font-bold mt-1">{stats.total}</p>
          </GlassPanel>
          <GlassPanel glow="red">
            <p className="text-[11px] font-mono text-slate-400">UNACKNOWLEDGED</p>
            <p className="text-2xl font-display font-bold mt-1 text-[#FF3355]">{stats.unacknowledged}</p>
          </GlassPanel>
          <GlassPanel>
            <p className="text-[11px] font-mono text-slate-400">CRITICAL</p>
            <p className="text-2xl font-display font-bold mt-1 text-[#FF2E93]">{stats.critical}</p>
          </GlassPanel>
          <GlassPanel>
            <p className="text-[11px] font-mono text-slate-400">SIMULATED / TEST</p>
            <p className="text-2xl font-display font-bold mt-1 text-amber-300">{stats.simulated_count}</p>
          </GlassPanel>
        </div>
      )}

      <GlassPanel className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs text-slate-400">
          Live scanner findings and authorized simulated test alerts appear here. Simulated events are explicitly tagged.
        </span>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="bg-[#050510] border border-white/15 rounded-xl px-3 py-1.5 text-xs outline-none"
        >
          <option value="all">All Severities</option>
          <option value="low">Low</option>
          <option value="moderate">Moderate</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
      </GlassPanel>

      <StatusState loading={loading} error={error} empty={!events.length} emptyMessage="No threat events recorded yet. Run a high-risk scan or emit a simulated test event.">
        <div className="space-y-3">
          {events.map((ev) => (
            <GlassPanel key={ev.id} className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={ev.severity} />
                  <span className="text-sm font-semibold">{ev.title}</span>
                  {ev.is_simulated ? (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/40">
                      SIMULATED DEMO EVENT
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-[#00F5FF]/15 text-[#00F5FF] border border-[#00F5FF]/40">
                      SCANNER TELEMETRY
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-300">{ev.description}</p>
                <p className="text-[11px] font-mono text-slate-400">
                  Indicator: {ev.indicator || 'n/a'} · {new Date(ev.created_at).toLocaleString()}
                </p>
              </div>

              <div className="shrink-0">
                {ev.acknowledged ? (
                  <span className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl bg-[#00FF9C]/10 border border-[#00FF9C]/30 text-[#00FF9C] text-xs font-mono">
                    <Check className="w-3.5 h-3.5" /> ACKNOWLEDGED
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleAcknowledge(ev.id)}
                    className="px-3.5 py-2 rounded-xl bg-[#00F5FF]/15 border border-[#00F5FF]/40 text-[#00F5FF] text-xs font-medium hover:bg-[#00F5FF]/25"
                  >
                    Acknowledge Alert
                  </button>
                )}
              </div>
            </GlassPanel>
          ))}
        </div>
      </StatusState>
    </div>
  );
}
