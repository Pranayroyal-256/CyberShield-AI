import React from 'react';
import { Database, Shield, User } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { GlassPanel } from '../components/common/GlassPanel';

export default function SettingsPage({ systemHealth }) {
  const { user } = useAuth();

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
          Operator Profile &amp; Backend Diagnostics
        </p>
        <h2 className="text-2xl font-display font-bold mt-1">Platform Settings</h2>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <GlassPanel glow="cyan">
          <div className="flex items-center gap-2 text-[#00F5FF] mb-4">
            <User className="w-4 h-4" />
            <h3 className="font-display text-sm uppercase tracking-wider">Authenticated Profile</h3>
          </div>
          <div className="space-y-2 text-xs">
            <p><span className="text-slate-400 font-mono">USERNAME:</span> {user?.username}</p>
            <p><span className="text-slate-400 font-mono">EMAIL:</span> {user?.email}</p>
            <p><span className="text-slate-400 font-mono">ROLE:</span> <span className="uppercase text-[#00F5FF] font-mono">{user?.role}</span></p>
            <p><span className="text-slate-400 font-mono">CREATED:</span> {user?.created_at ? new Date(user.created_at).toLocaleString() : 'N/A'}</p>
          </div>
        </GlassPanel>

        <GlassPanel glow="purple">
          <div className="flex items-center gap-2 text-[#A855F7] mb-4">
            <Shield className="w-4 h-4" />
            <h3 className="font-display text-sm uppercase tracking-wider">Backend Integrations</h3>
          </div>
          <p className="text-xs text-slate-400 mb-3">
            API keys are stored exclusively in backend environment variables and never exposed to the browser.
          </p>
          <div className="space-y-1.5 text-xs font-mono">
            {systemHealth?.integrations &&
              Object.entries(systemHealth.integrations).map(([k, enabled]) => (
                <div key={k} className="flex items-center justify-between p-2 rounded-lg bg-[#050510]/80">
                  <span className="uppercase">{k}</span>
                  <span className={enabled ? 'text-[#00FF9C]' : 'text-amber-300'}>
                    {enabled ? 'CONFIGURED' : 'LOCAL FALLBACK'}
                  </span>
                </div>
              ))}
          </div>
        </GlassPanel>
      </div>

      <GlassPanel>
        <div className="flex items-center gap-2 text-[#00FF9C] mb-2">
          <Database className="w-4 h-4" />
          <h3 className="font-display text-sm uppercase tracking-wider">Database &amp; Health</h3>
        </div>
        <pre className="text-xs font-mono text-slate-300 bg-[#050510]/85 p-4 rounded-xl border border-white/10 overflow-x-auto">
          {JSON.stringify(systemHealth || { status: 'checking' }, null, 2)}
        </pre>
      </GlassPanel>
    </div>
  );
}
