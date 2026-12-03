import React from 'react';

export function GlassPanel({ children, className = '', glow = 'none', ...props }) {
  const glowClasses = {
    none: '',
    cyan: 'border-[#00F5FF]/35 shadow-neon-cyan',
    purple: 'border-[#A855F7]/35 shadow-neon-purple',
    red: 'border-[#FF3355]/40 shadow-neon-red',
    green: 'border-[#00FF9C]/35 shadow-neon-green',
  };

  return (
    <div
      className={`cyber-glass rounded-2xl p-5 ${glowClasses[glow] || ''} ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}

export function SeverityBadge({ severity = 'low' }) {
  const normalized = String(severity).toLowerCase();
  const styles = {
    low: 'bg-[#00FF9C]/10 text-[#00FF9C] border-[#00FF9C]/40',
    moderate: 'bg-[#00F5FF]/10 text-[#00F5FF] border-[#00F5FF]/40',
    medium: 'bg-[#00F5FF]/10 text-[#00F5FF] border-[#00F5FF]/40',
    high: 'bg-[#A855F7]/15 text-[#D8B4FE] border-[#A855F7]/50',
    critical: 'bg-[#FF3355]/15 text-[#FF3355] border-[#FF3355]/50',
    unknown: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  };

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-mono uppercase tracking-wider border ${styles[normalized] || styles.unknown}`}
    >
      {normalized}
    </span>
  );
}

export function StatusState({ loading, error, empty, emptyMessage = 'No records available.', children }) {
  if (loading) {
    return (
      <div className="cyber-glass rounded-2xl p-8 flex flex-col items-center justify-center gap-3 min-h-[200px]">
        <div className="w-10 h-10 rounded-full border-2 border-[#00F5FF]/20 border-t-[#00F5FF] animate-spin" />
        <p className="text-sm font-mono text-[#00F5FF]/80 tracking-wider">ANALYZING TELEMETRY...</p>
      </div>
    );
  }
  if (error) {
    return (
      <div className="cyber-glass rounded-2xl p-6 border-[#FF3355]/40 text-[#EAF6FF]">
        <p className="text-sm font-mono uppercase text-[#FF3355] mb-1">System Error</p>
        <p className="text-sm text-slate-300">{error}</p>
      </div>
    );
  }
  if (empty) {
    return (
      <div className="cyber-glass rounded-2xl p-8 text-center text-slate-400">
        <p className="text-sm">{emptyMessage}</p>
      </div>
    );
  }
  return children;
}
