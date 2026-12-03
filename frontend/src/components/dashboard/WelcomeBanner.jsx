import React from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Bot, FileSearch, Link2, Server, Shield } from 'lucide-react';

export default function WelcomeBanner({ username }) {
  return (
    <motion.section
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35 }}
      className="relative overflow-hidden rounded-2xl border border-[#FF1744]/35 bg-gradient-to-br from-[#180A0C]/95 via-[#120707]/95 to-[#080303]/95 p-5 sm:p-6 lg:p-7 shadow-[0_18px_48px_rgba(0,0,0,0.7),0_0_35px_rgba(255,23,68,0.14)]"
    >
      {/* Red holographic command-center background lighting & subtle particles */}
      <div className="absolute -right-16 -top-16 w-64 h-64 rounded-full bg-[#FF1744]/20 blur-[90px] pointer-events-none" />
      <div className="absolute right-12 bottom-0 w-44 h-44 rounded-full bg-[#FF5722]/15 blur-[80px] pointer-events-none" />
      <div className="hidden sm:block absolute right-8 top-6 w-2 h-2 rounded-full bg-[#FF1744] animate-pulse opacity-80 pointer-events-none" />
      <div className="hidden sm:block absolute right-28 bottom-8 w-1.5 h-1.5 rounded-full bg-[#FFB020] animate-ping opacity-60 pointer-events-none" />
      <div className="hidden md:block absolute right-44 top-10 w-1.5 h-1.5 rounded-full bg-[#FF5722] animate-pulse opacity-75 pointer-events-none" />

      <div className="relative z-10 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="flex items-start sm:items-center gap-4">
          {/* Futuristic glowing cybersecurity shield */}
          <div className="relative shrink-0 w-14 h-14 sm:w-16 sm:h-16 rounded-2xl bg-gradient-to-br from-[#FF1744]/30 via-[#FF5722]/20 to-[#180A0C] border border-[#FF1744]/60 flex items-center justify-center shadow-[0_0_28px_rgba(255,23,68,0.4)]">
            <div className="absolute inset-1 rounded-xl border border-[#FF5722]/30 pointer-events-none" />
            <Shield className="w-7 h-7 sm:w-8 sm:h-8 text-[#FF1744] drop-shadow-[0_0_10px_rgba(255,23,68,0.85)]" />
          </div>

          <div className="min-w-0">
            <p className="text-[11px] font-mono uppercase tracking-[0.24em] text-[#FF5722]">
              Inferno Red SOC Command // {username || 'Analyst'}
            </p>
            <h2 className="text-2xl sm:text-3xl font-display font-bold text-[#F5F5F5] mt-1 tracking-wide">
              Welcome back!
            </h2>
            <p className="text-xs sm:text-sm text-[#A8A8B3] mt-1">
              See Threats. Understand Risks. Stay Protected.
            </p>
          </div>
        </div>

        {/* Touch-friendly quick actions */}
        <div className="grid grid-cols-2 sm:flex sm:flex-wrap gap-2.5">
          <Link
            to="/scanner/url"
            className="min-h-[44px] px-4 py-2 rounded-xl bg-[#00F5FF]/12 border border-[#00F5FF]/40 text-[#00F5FF] text-xs font-medium flex items-center justify-center gap-2 hover:bg-[#00F5FF]/22 transition-colors"
          >
            <Link2 className="w-4 h-4 shrink-0" />
            <span>Scan URL</span>
          </Link>
          <Link
            to="/scanner/ip"
            className="min-h-[44px] px-4 py-2 rounded-xl bg-[#FF5722]/15 border border-[#FF5722]/45 text-[#FFB020] text-xs font-medium flex items-center justify-center gap-2 hover:bg-[#FF5722]/25 transition-colors"
          >
            <Server className="w-4 h-4 shrink-0" />
            <span>Analyze IP</span>
          </Link>
          <Link
            to="/scanner/file"
            className="min-h-[44px] px-4 py-2 rounded-xl bg-[#00FF9C]/12 border border-[#00FF9C]/40 text-[#00FF9C] text-xs font-medium flex items-center justify-center gap-2 hover:bg-[#00FF9C]/22 transition-colors"
          >
            <FileSearch className="w-4 h-4 shrink-0" />
            <span>Scan File</span>
          </Link>
          <Link
            to="/copilot"
            className="min-h-[44px] px-4 py-2 rounded-xl bg-gradient-to-r from-[#FF1744] to-[#FF5722] text-white text-xs font-semibold flex items-center justify-center gap-2 shadow-[0_0_18px_rgba(255,23,68,0.4)] hover:opacity-95 transition-opacity"
          >
            <Bot className="w-4 h-4 shrink-0" />
            <span>AI Copilot</span>
          </Link>
        </div>
      </div>
    </motion.section>
  );
}
