import React, { Suspense, lazy, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileText,
  Radar,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAuth } from '../contexts/AuthContext';
import { dashboardService, monitoringService, threatService } from '../services/api';
import { SeverityBadge, StatusState } from '../components/common/GlassPanel';
import WelcomeBanner from '../components/dashboard/WelcomeBanner';
import StatCardsGrid from '../components/dashboard/StatCardsGrid';
import SecurityPostureGauge from '../components/dashboard/SecurityPostureGauge';

const InfernoDashboardGlobe = lazy(() => import('../components/dashboard/InfernoDashboardGlobe'));

const DONUT_COLORS = {
  Critical: '#FF1744',
  High: '#FF5722',
  Medium: '#FFB020',
  Low: '#00FF9C',
};

export default function DashboardPage() {
  const { user } = useAuth();
  const [stats, setStats] = useState(null);
  const [activity, setActivity] = useState(null);
  const [globeData, setGlobeData] = useState(null);
  const [liveEvents, setLiveEvents] = useState([]);
  const [showTimelineDetails, setShowTimelineDetails] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    Promise.all([dashboardService.getStats(), dashboardService.getActivity(10)])
      .then(([s, a]) => {
        if (!active) return;
        setStats(s);
        setActivity(a);
        if (s?.live_alerts) setLiveEvents(s.live_alerts);
      })
      .catch((err) => {
        if (active) setError(err.response?.data?.detail || 'Failed to load dashboard telemetry.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    threatService
      .getGlobe(true)
      .then((g) => {
        if (active && g) setGlobeData(g);
      })
      .catch(() => {});

    monitoringService
      .listEvents({ limit: 6 })
      .then((m) => {
        if (active && m?.events) setLiveEvents(m.events);
      })
      .catch(() => {});

    return () => {
      active = false;
    };
  }, []);

  const donutData = (stats?.severity_distribution || []).map((item) => {
    const label = item.name === 'Moderate' ? 'Medium' : item.name;
    return {
      name: label,
      value: item.value,
      color: DONUT_COLORS[label] || item.color || '#FF1744',
    };
  });
  const totalSeverityCount = donutData.reduce((acc, d) => acc + (d.value || 0), 0);

  const displayedAlerts = liveEvents.length ? liveEvents : stats?.live_alerts || [];
  const urgentAlert = displayedAlerts.find((e) => e.severity === 'critical' || e.severity === 'high');

  return (
    <div className="space-y-4 sm:space-y-6 max-w-[1600px] mx-auto">
      <WelcomeBanner username={user?.username} />

      {/* Mobile priority threat banner near top when urgent alerts exist */}
      {!loading && !error && urgentAlert && (
        <div className="md:hidden p-3.5 rounded-2xl bg-[#FF1744]/15 border border-[#FF1744]/50 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <p className="text-[10px] font-mono uppercase text-[#FF1744]">Priority Alert</p>
            <p className="text-xs font-semibold text-[#F5F5F5] truncate">{urgentAlert.title}</p>
          </div>
          <Link
            to="/monitoring"
            className="shrink-0 min-h-[44px] px-3 rounded-xl bg-[#FF1744] text-white text-xs font-semibold flex items-center"
          >
            Triage
          </Link>
        </div>
      )}

      <StatusState loading={loading} error={error}>
        {stats && (
          <>
            {/* 4 Semantic KPI Statistics Cards */}
            <StatCardsGrid stats={stats} />

            {/* Security Posture Gauge + 3D Inferno Global Threat Intelligence */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 sm:gap-6">
              <div className="lg:col-span-4">
                <SecurityPostureGauge
                  score={stats.security_posture_score}
                  status={stats.security_posture_status}
                />
              </div>
              <div className="lg:col-span-8">
                <Suspense
                  fallback={
                    <div className="inferno-glass rounded-2xl p-6 h-full min-h-[300px] flex items-center justify-center text-xs font-mono text-[#FF5722]">
                      LOADING 3D THREAT GLOBE...
                    </div>
                  }
                >
                  <InfernoDashboardGlobe globeData={globeData} />
                </Suspense>
              </div>
            </div>

            {/* Threat Analytics: Donut Chart + Activity Line Trend */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 sm:gap-6">
              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                className="lg:col-span-5 inferno-glass rounded-2xl p-4 sm:p-5"
              >
                <div className="flex items-center justify-between gap-2 mb-4">
                  <div className="flex items-center gap-2">
                    <Radar className="w-4 h-4 text-[#FF1744]" />
                    <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
                      Threat Severity Distribution
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-[#A8A8B3]">
                    {totalSeverityCount} scan(s)
                  </span>
                </div>

                {totalSeverityCount > 0 ? (
                  <div className="flex flex-col sm:flex-row items-center gap-4">
                    <div className="w-full sm:w-52 h-52 shrink-0">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={donutData}
                            dataKey="value"
                            nameKey="name"
                            cx="50%"
                            cy="50%"
                            innerRadius={54}
                            outerRadius={82}
                            paddingAngle={3}
                            stroke="none"
                          >
                            {donutData.map((entry, idx) => (
                              <Cell key={idx} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#120707',
                              border: '1px solid rgba(255,23,68,0.45)',
                              borderRadius: '12px',
                              color: '#F5F5F5',
                            }}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>

                    <div className="w-full grid grid-cols-2 sm:grid-cols-1 gap-2">
                      {donutData.map((d) => (
                        <div
                          key={d.name}
                          className="flex items-center justify-between px-3 py-2 rounded-xl bg-[#080303]/80 border border-white/5 text-xs"
                        >
                          <span className="flex items-center gap-2 text-[#F5F5F5]">
                            <span
                              className="w-2.5 h-2.5 rounded-full shrink-0"
                              style={{ backgroundColor: d.color }}
                            />
                            {d.name}
                          </span>
                          <span className="font-mono font-semibold text-[#A8A8B3]">{d.value}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="h-52 flex items-center justify-center text-center text-xs text-[#A8A8B3]">
                    No scan severity telemetry yet. Run a scan to populate distribution.
                  </div>
                )}
              </motion.div>

              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.05 }}
                className="lg:col-span-7 inferno-glass rounded-2xl p-4 sm:p-5"
              >
                <div className="flex items-center justify-between gap-2 mb-4">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-[#FF5722]" />
                    <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
                      Threat Activity Trend (7 Days)
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-[#FFB020]">REAL TELEMETRY</span>
                </div>

                <div className="h-56 sm:h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={stats.threat_trends}>
                      <defs>
                        <linearGradient id="infernoOrangeGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#FF5722" stopOpacity={0.38} />
                          <stop offset="95%" stopColor="#FF5722" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="infernoRedGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#FF1744" stopOpacity={0.45} />
                          <stop offset="95%" stopColor="#FF1744" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="date" stroke="#A8A8B3" tick={{ fontSize: 11 }} />
                      <YAxis stroke="#A8A8B3" allowDecimals={false} tick={{ fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#120707',
                          border: '1px solid rgba(255,87,34,0.45)',
                          borderRadius: '12px',
                          color: '#F5F5F5',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="total"
                        name="Total Scans"
                        stroke="#FFB020"
                        strokeWidth={2}
                        fill="url(#infernoOrangeGrad)"
                      />
                      <Area
                        type="monotone"
                        dataKey="threats"
                        name="Elevated Risk"
                        stroke="#FF1744"
                        strokeWidth={2.5}
                        fill="url(#infernoRedGrad)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </motion.div>
            </div>

            {/* Bottom 3 Major Panels */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 sm:gap-6">
              {/* A. Recent Security Activity */}
              <div className="inferno-glass rounded-2xl p-4 sm:p-5 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
                      Recent Security Activity
                    </h3>
                    <Link to="/history" className="text-xs text-[#FF5722] hover:underline font-medium">
                      History
                    </Link>
                  </div>

                  {activity?.recent_scans?.length ? (
                    <div className="space-y-2.5">
                      {activity.recent_scans.slice(0, 5).map((scan) => (
                        <Link
                          key={scan.id}
                          to={`/etie?scanId=${scan.id}`}
                          className="block p-3 rounded-xl bg-[#080303]/85 border border-white/5 hover:border-[#FF1744]/45 transition-colors"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-mono uppercase text-[#FF5722]">
                              {scan.scan_type}
                            </span>
                            <SeverityBadge severity={scan.severity} />
                          </div>
                          <p className="text-xs text-[#F5F5F5] truncate mt-1">{scan.input_value}</p>
                          <div className="flex items-center justify-between text-[11px] font-mono text-[#A8A8B3] mt-1">
                            <span>Risk: {scan.risk_score}/100</span>
                            <span>{new Date(scan.created_at).toLocaleDateString()}</span>
                          </div>
                        </Link>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#A8A8B3] py-6">
                      No scans executed yet. Start with the URL, IP, or File Scanner.
                    </p>
                  )}

                  {/* Collapsible secondary timeline events for mobile cleanliness */}
                  {activity?.recent_timeline_events?.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-white/10">
                      <button
                        type="button"
                        onClick={() => setShowTimelineDetails((v) => !v)}
                        className="w-full min-h-[40px] flex items-center justify-between text-xs font-mono text-[#A8A8B3] hover:text-[#F5F5F5]"
                      >
                        <span>Forensic Events ({activity.recent_timeline_events.length})</span>
                        {showTimelineDetails ? (
                          <ChevronUp className="w-4 h-4" />
                        ) : (
                          <ChevronDown className="w-4 h-4" />
                        )}
                      </button>
                      {showTimelineDetails && (
                        <div className="mt-2 space-y-1.5">
                          {activity.recent_timeline_events.slice(0, 4).map((ev) => (
                            <div
                              key={ev.id}
                              className="p-2 rounded-lg bg-[#080303]/70 text-[11px] text-[#A8A8B3]"
                            >
                              <span className="font-mono text-[#FFB020]">{ev.event_type}:</span>{' '}
                              {ev.description}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* B. Live Threat Alerts */}
              <div className="inferno-glass rounded-2xl p-4 sm:p-5 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-[#FF1744]" />
                      <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
                        Live Threat Alerts
                      </h3>
                    </div>
                    <Link
                      to="/monitoring"
                      className="text-xs text-[#FF1744] hover:underline font-medium"
                    >
                      View All
                    </Link>
                  </div>

                  {displayedAlerts.length ? (
                    <div className="space-y-2.5">
                      {displayedAlerts.slice(0, 5).map((ev) => (
                        <div
                          key={ev.id}
                          className="p-3 rounded-xl bg-[#080303]/85 border border-[#FF1744]/25"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-[#F5F5F5] truncate">
                              {ev.title}
                            </span>
                            <SeverityBadge severity={ev.severity} />
                          </div>
                          <div className="flex items-center justify-between gap-2 mt-1.5 text-[11px] font-mono text-[#A8A8B3]">
                            <span className="truncate">{ev.indicator || 'system-telemetry'}</span>
                            {ev.is_simulated ? (
                              <span className="shrink-0 px-1.5 py-0.5 rounded bg-[#FFB020]/15 text-[#FFB020] border border-[#FFB020]/35 text-[10px]">
                                SIMULATED
                              </span>
                            ) : (
                              <span className="shrink-0 text-[10px]">
                                {new Date(ev.created_at).toLocaleTimeString()}
                              </span>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[#A8A8B3] py-6">
                      No active threat alerts. Open Real-Time Monitoring to inspect the WebSocket event stream.
                    </p>
                  )}
                </div>

                <Link
                  to="/monitoring"
                  className="mt-4 min-h-[44px] w-full rounded-xl bg-[#FF1744]/12 border border-[#FF1744]/35 hover:bg-[#FF1744]/22 text-xs font-medium text-[#F5F5F5] flex items-center justify-center gap-1.5 transition-colors"
                >
                  <span>Open Live Stream</span>
                  <ArrowRight className="w-3.5 h-3.5 text-[#FF1744]" />
                </Link>
              </div>

              {/* C. AI Security Recommendations */}
              <div className="inferno-glass rounded-2xl p-4 sm:p-5 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <div className="flex items-center gap-2">
                      <Bot className="w-4 h-4 text-[#FFB020]" />
                      <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
                        AI Security Recommendations
                      </h3>
                    </div>
                    <Sparkles className="w-4 h-4 text-[#FF5722]" />
                  </div>

                  {/* AI Assistant holographic banner */}
                  <div className="mb-3 p-3 rounded-xl bg-gradient-to-r from-[#FF1744]/15 via-[#FF5722]/10 to-transparent border border-[#FF1744]/30 flex items-center gap-3">
                    <div className="w-10 h-10 shrink-0 rounded-xl bg-[#180A0C] border border-[#FF5722]/50 flex items-center justify-center shadow-[0_0_16px_rgba(255,87,34,0.3)]">
                      <Bot className="w-5 h-5 text-[#FFB020]" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-[#F5F5F5]">ETIE Advisory Guidance</p>
                      <p className="text-[11px] text-[#A8A8B3]">
                        Derived directly from your verified scan &amp; posture telemetry.
                      </p>
                    </div>
                  </div>

                  <ul className="space-y-2 text-xs text-[#F5F5F5]">
                    {stats.ai_recommendations.map((rec, i) => (
                      <li
                        key={i}
                        className="p-3 rounded-xl bg-[#080303]/85 border border-[#FF5722]/20 flex items-start gap-2.5"
                      >
                        <CheckCircle2 className="w-4 h-4 text-[#00FF9C] shrink-0 mt-0.5" />
                        <span className="leading-relaxed">{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-4 grid grid-cols-2 gap-2">
                  <Link
                    to="/reports"
                    className="min-h-[44px] rounded-xl bg-gradient-to-r from-[#FF1744] to-[#FF5722] text-white text-xs font-semibold flex items-center justify-center gap-1.5 hover:opacity-95 transition-opacity"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    <span>View Full Report</span>
                  </Link>
                  <Link
                    to="/copilot"
                    className="min-h-[44px] rounded-xl bg-[#180A0C] border border-[#FF5722]/40 text-[#FFB020] text-xs font-medium flex items-center justify-center gap-1.5 hover:bg-[#FF5722]/15 transition-colors"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    <span>Ask Copilot</span>
                  </Link>
                </div>
              </div>
            </div>
          </>
        )}
      </StatusState>
    </div>
  );
}
