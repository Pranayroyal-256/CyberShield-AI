import React from 'react';
import { motion } from 'framer-motion';
import { Activity, Brain, Database, Shield, Terminal } from 'lucide-react';
import { GlassPanel, SeverityBadge } from '../components/common/GlassPanel';

export default function FoundationStatusPage({ systemHealth }) {
  return (
    <div className="space-y-6">
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="flex flex-col md:flex-row md:items-center justify-between gap-4"
      >
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.25em] text-[#00F5FF]">
            CyberShield AI // Phase 1 Foundation
          </p>
          <h2 className="text-2xl lg:text-3xl font-display font-bold mt-1">
            SOC Command Center Initialized
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            See Threats. Understand Risks. Stay Protected.
          </p>
        </div>
        <SeverityBadge severity={systemHealth?.status === 'healthy' ? 'low' : 'critical'} />
      </motion.div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <GlassPanel glow="cyan">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Backend API</span>
            <Activity className="w-4 h-4 text-[#00F5FF]" />
          </div>
          <p className="text-xl font-display font-bold mt-2 text-[#00F5FF]">
            {systemHealth?.status ? systemHealth.status.toUpperCase() : 'CONNECTING...'}
          </p>
          <p className="text-xs text-slate-400 mt-1">FastAPI + Pydantic v2</p>
        </GlassPanel>

        <GlassPanel glow="purple">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Database Engine</span>
            <Database className="w-4 h-4 text-[#A855F7]" />
          </div>
          <p className="text-xl font-display font-bold mt-2 text-[#EAF6FF]">
            {systemHealth?.database?.dialect?.toUpperCase() || 'PENDING'}
          </p>
          <p className="text-xs text-slate-400 mt-1">
            Status: {systemHealth?.database?.status || 'checking'}
          </p>
        </GlassPanel>

        <GlassPanel>
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">ETIE Core</span>
            <Brain className="w-4 h-4 text-[#00FF9C]" />
          </div>
          <p className="text-xl font-display font-bold mt-2 text-[#00FF9C]">READY</p>
          <p className="text-xs text-slate-400 mt-1">Deterministic explainability pipeline</p>
        </GlassPanel>

        <GlassPanel>
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Intel Providers</span>
            <Shield className="w-4 h-4 text-[#FF2E93]" />
          </div>
          <p className="text-xl font-display font-bold mt-2 text-[#EAF6FF]">
            {systemHealth?.integrations
              ? Object.values(systemHealth.integrations).filter(Boolean).length
              : 0}{' '}
            / 4 Active
          </p>
          <p className="text-xs text-slate-400 mt-1">Local fallback always enabled</p>
        </GlassPanel>
      </div>

      <GlassPanel>
        <div className="flex items-center gap-2 text-[#00F5FF] mb-3">
          <Terminal className="w-4 h-4" />
          <h3 className="font-display text-sm uppercase tracking-wider">Live /api/health Telemetry</h3>
        </div>
        <pre className="text-xs font-mono text-slate-300 bg-[#050510]/80 p-4 rounded-xl border border-[#00F5FF]/15 overflow-x-auto">
          {JSON.stringify(systemHealth || { status: 'waiting_for_backend' }, null, 2)}
        </pre>
      </GlassPanel>
    </div>
  );
}
