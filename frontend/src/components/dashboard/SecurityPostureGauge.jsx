import React from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { ArrowRight, ShieldCheck } from 'lucide-react';

export default function SecurityPostureGauge({ score, status }) {
  const hasScore = score !== null && score !== undefined;
  const clamped = hasScore ? Math.max(0, Math.min(100, Number(score))) : 0;
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const targetOffset = circumference - (clamped / 100) * circumference;

  const statusLabel = String(status || 'insufficient_data').replaceAll('_', ' ');

  return (
    <div className="inferno-glass rounded-2xl p-5 flex flex-col justify-between h-full">
      <div className="flex items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#FF5722]" />
          <h3 className="font-display text-sm uppercase tracking-wider text-[#F5F5F5]">
            Security Posture
          </h3>
        </div>
        <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono uppercase bg-[#FF1744]/15 border border-[#FF1744]/40 text-[#FFB020]">
          {statusLabel}
        </span>
      </div>

      <div className="flex flex-col items-center justify-center py-3">
        <div className="relative w-40 h-40 flex items-center justify-center">
          <svg className="w-full h-full -rotate-90" viewBox="0 0 140 140">
            <defs>
              <linearGradient id="infernoPostureGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#FF1744" />
                <stop offset="55%" stopColor="#FF5722" />
                <stop offset="100%" stopColor="#FFB020" />
              </linearGradient>
            </defs>
            <circle
              cx="70"
              cy="70"
              r={radius}
              fill="transparent"
              stroke="rgba(255, 23, 68, 0.14)"
              strokeWidth="12"
            />
            <motion.circle
              cx="70"
              cy="70"
              r={radius}
              fill="transparent"
              stroke="url(#infernoPostureGrad)"
              strokeWidth="12"
              strokeLinecap="round"
              strokeDasharray={circumference}
              initial={{ strokeDashoffset: circumference }}
              animate={{ strokeDashoffset: targetOffset }}
              transition={{ duration: 0.9, ease: 'easeOut' }}
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="text-2xl font-display font-extrabold text-[#F5F5F5]">
              {hasScore ? `${clamped}/100` : 'N/A'}
            </span>
            <span className="text-[10px] font-mono uppercase tracking-wider text-[#A8A8B3] mt-0.5">
              Posture Index
            </span>
          </div>
        </div>

        <p className="text-xs text-center text-[#A8A8B3] mt-2 max-w-xs">
          {hasScore
            ? 'Measured from backend authentication, configuration, and scan telemetry.'
            : 'Run URL, IP, or File scans to compute a measurable Security Posture Score.'}
        </p>
      </div>

      <Link
        to="/posture"
        className="mt-3 min-h-[44px] w-full rounded-xl bg-[#FF1744]/12 border border-[#FF1744]/35 hover:bg-[#FF1744]/22 text-xs font-medium text-[#F5F5F5] flex items-center justify-center gap-1.5 transition-colors"
      >
        <span>Inspect Posture Breakdown</span>
        <ArrowRight className="w-3.5 h-3.5 text-[#FF5722]" />
      </Link>
    </div>
  );
}
