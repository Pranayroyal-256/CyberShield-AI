import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Lock, Mail, Shield, User, ArrowRight } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { GlassPanel } from '../components/common/GlassPanel';

export default function RegisterPage() {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const { register } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await register(username, email, password);
      navigate('/dashboard', { replace: true });
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(Array.isArray(detail) ? detail[0]?.msg : detail || 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#050510] text-[#EAF6FF] cyber-grid-bg flex items-center justify-center p-4 relative overflow-hidden">
      <div className="fixed -top-40 -left-40 w-96 h-96 bg-[#00F5FF]/15 rounded-full blur-[140px] pointer-events-none" />
      <div className="fixed -bottom-40 -right-40 w-96 h-96 bg-[#A855F7]/15 rounded-full blur-[140px] pointer-events-none" />

      <motion.div
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        className="w-full max-w-md relative z-10"
      >
        <div className="text-center mb-6">
          <div className="w-14 h-14 mx-auto rounded-2xl bg-gradient-to-br from-[#00F5FF]/25 to-[#A855F7]/25 border border-[#A855F7]/50 flex items-center justify-center shadow-neon-purple mb-4">
            <Shield className="w-7 h-7 text-[#00F5FF]" />
          </div>
          <h1 className="font-display text-2xl font-bold tracking-wider">
            CYBERSHIELD <span className="text-[#00F5FF]">AI</span>
          </h1>
          <p className="text-xs font-mono text-slate-400 mt-1">Register Analyst Workspace</p>
        </div>

        <GlassPanel glow="purple" className="p-7">
          <h2 className="font-display text-lg font-semibold mb-1">Create Account</h2>
          <p className="text-xs text-slate-400 mb-5">
            Password requires at least 8 characters, one letter, and one digit.
          </p>

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-[#FF3355]/10 border border-[#FF3355]/40 text-xs text-[#FF3355]">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-mono text-slate-300 mb-1.5">Username</label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  required
                  minLength={3}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="soc_analyst"
                  className="w-full bg-[#050510]/90 border border-[#00F5FF]/25 focus:border-[#00F5FF] rounded-xl pl-10 pr-4 py-2.5 text-sm outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-300 mb-1.5">Email Address</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@cybershield.io"
                  className="w-full bg-[#050510]/90 border border-[#00F5FF]/25 focus:border-[#00F5FF] rounded-xl pl-10 pr-4 py-2.5 text-sm outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono text-slate-300 mb-1.5">Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 8 chars, letters + digits"
                  className="w-full bg-[#050510]/90 border border-[#00F5FF]/25 focus:border-[#00F5FF] rounded-xl pl-10 pr-4 py-2.5 text-sm outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-[#00F5FF] to-[#A855F7] text-[#050510] font-semibold text-sm flex items-center justify-center gap-2 hover:opacity-95 transition-opacity disabled:opacity-50"
            >
              <span>{submitting ? 'Provisioning...' : 'Register & Launch'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          <p className="text-xs text-slate-400 text-center mt-5">
            Already registered?{' '}
            <Link to="/login" className="text-[#00F5FF] hover:underline font-medium">
              Sign in
            </Link>
          </p>
        </GlassPanel>
      </motion.div>
    </div>
  );
}
