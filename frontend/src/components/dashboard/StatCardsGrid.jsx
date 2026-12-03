import React from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, Radar, ShieldAlert, ShieldCheck, TrendingUp } from 'lucide-react';
import { Line, LineChart, ResponsiveContainer } from 'recharts';

function computeTrendLabel(trends, key) {
  if (!Array.isArray(trends) || trends.length < 2) return null;
  const recent = trends[trends.length - 1]?.[key] ?? 0;
  const previous = trends.slice(0, -1).reduce((sum, d) => sum + (d[key] ?? 0), 0);
  if (previous === 0) return null;
  const avgPrev = previous / (trends.length - 1);
  if (avgPrev <= 0) return null;
  const pct = Math.round(((recent - avgPrev) / avgPrev) * 100);
  return `${pct >= 0 ? '+' : ''}${pct}% vs 6d avg`;
}

export default function StatCardsGrid({ stats }) {
  const trends = stats?.threat_trends || [];

  const cards = [
    {
      title: 'Total Scans',
      value: stats.total_scans,
      subtitle: 'URL, IP & File analyses',
      icon: Radar,
      accent: '#00F5FF',
      borderClass: 'border-[#00F5FF]/35 hover:border-[#00F5FF]/70 shadow-[0_0_24px_rgba(0,245,255,0.1)]',
      dataKey: 'total',
      trendLabel: computeTrendLabel(trends, 'total'),
    },
    {
      title: 'Threats Detected',
      value: stats.threats_detected,
      subtitle: 'Risk score ≥ 20 findings',
      icon: AlertTriangle,
      accent: '#FF1744',
      borderClass: 'border-[#FF1744]/40 hover:border-[#FF1744]/75 shadow-[0_0_24px_rgba(255,23,68,0.14)]',
      dataKey: 'threats',
      trendLabel: computeTrendLabel(trends, 'threats'),
    },
    {
      title: 'Critical Alerts',
      value: stats.critical_alerts,
      subtitle: 'Score 70–100 priority',
      icon: ShieldAlert,
      accent: '#FF5722',
      borderClass: 'border-[#FF5722]/40 hover:border-[#FF5722]/75 shadow-[0_0_24px_rgba(255,87,34,0.14)]',
      dataKey: 'threats',
      trendLabel: stats.critical_alerts > 0 ? 'Requires triage' : null,
    },
    {
      title: 'Safe Scans',
      value: stats.safe_scans,
      subtitle: 'Low heuristic risk',
      icon: ShieldCheck,
      accent: '#00FF9C',
      borderClass: 'border-[#00FF9C]/35 hover:border-[#00FF9C]/70 shadow-[0_0_24px_rgba(0,255,156,0.1)]',
      dataKey: 'safe',
      trendLabel: computeTrendLabel(trends, 'safe'),
    },
  ];

  return (
    <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
      {cards.map((card, idx) => {
        const Icon = card.icon;
        return (
          <motion.div
            key={card.title}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: idx * 0.05, duration: 0.28 }}
            whileHover={{ y: -2 }}
            className={`inferno-glass rounded-2xl p-4 sm:p-5 border transition-all ${card.borderClass}`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono uppercase tracking-wider text-[#A8A8B3]">
                {card.title}
              </span>
              <div
                className="w-8 h-8 rounded-xl flex items-center justify-center border"
                style={{
                  borderColor: `${card.accent}55`,
                  backgroundColor: `${card.accent}15`,
                }}
              >
                <Icon className="w-4 h-4" style={{ color: card.accent }} />
              </div>
            </div>

            <div className="mt-3 flex items-end justify-between gap-3">
              <div>
                <p className="text-3xl font-display font-extrabold tracking-tight text-[#F5F5F5]">
                  {card.value}
                </p>
                <p className="text-[11px] text-[#A8A8B3] mt-1">{card.subtitle}</p>
              </div>

              <div className="w-24 h-12 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={trends}>
                    <Line
                      type="monotone"
                      dataKey={card.dataKey}
                      stroke={card.accent}
                      strokeWidth={2}
                      dot={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="mt-3 pt-2.5 border-t border-white/10 flex items-center justify-between text-[11px] font-mono">
              {card.trendLabel ? (
                <span className="inline-flex items-center gap-1" style={{ color: card.accent }}>
                  <TrendingUp className="w-3 h-3" /> {card.trendLabel}
                </span>
              ) : (
                <span className="text-[#A8A8B3]/80">No prior baseline</span>
              )}
              <span className="text-[#A8A8B3]/70">7D</span>
            </div>
          </motion.div>
        );
      })}
    </section>
  );
}
