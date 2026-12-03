import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../../contexts/AuthContext';

export default function ProtectedRoute({ children }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#050510] flex flex-col items-center justify-center gap-3">
        <div className="w-12 h-12 rounded-full border-2 border-[#00F5FF]/20 border-t-[#00F5FF] animate-spin" />
        <p className="text-xs font-mono tracking-widest text-[#00F5FF]">VERIFYING CREDENTIALS...</p>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return children;
}
