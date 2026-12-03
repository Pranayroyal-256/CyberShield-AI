import React from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { GlassPanel } from '../components/common/GlassPanel';

export default function NotFoundPage() {
  return (
    <div className="min-h-[60vh] flex items-center justify-center p-4">
      <GlassPanel glow="red" className="max-w-md w-full text-center p-8">
        <ShieldAlert className="w-12 h-12 text-[#FF3355] mx-auto mb-3" />
        <h2 className="font-display text-2xl font-bold">404 // Route Not Found</h2>
        <p className="text-sm text-slate-400 mt-2 mb-5">
          The requested SOC module does not exist or has been relocated.
        </p>
        <Link
          to="/dashboard"
          className="inline-flex px-4 py-2 rounded-xl bg-[#00F5FF]/20 border border-[#00F5FF]/50 text-[#00F5FF] text-sm font-medium"
        >
          Return to Dashboard
        </Link>
      </GlassPanel>
    </div>
  );
}
