import React, { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  Bot,
  Brain,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  Globe,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Network,
  Radar,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
  X,
} from 'lucide-react';
import { monitoringService } from '../../services/api';

export const NAV_ITEMS = [
  { label: 'Dashboard', to: '/dashboard', icon: LayoutDashboard },
  { label: 'URL Scanner', to: '/scanner/url', icon: Link2 },
  { label: 'IP Analyzer', to: '/scanner/ip', icon: Server },
  { label: 'File Scanner', to: '/scanner/file', icon: FileSearch },
  { label: 'Explainable Threat Intelligence', to: '/etie', icon: Brain },
  { label: 'Threat Investigation', to: '/investigations', icon: Network },
  { label: 'Real-Time Monitoring', to: '/monitoring', icon: Activity },
  { label: 'MITRE ATT&CK', to: '/mitre', icon: ShieldAlert },
  { label: 'Digital Forensics Timeline', to: '/forensics', icon: Clock },
  { label: 'ML Anomaly Detection', to: '/anomaly', icon: Cpu },
  { label: 'Security Posture', to: '/posture', icon: ShieldCheck },
  { label: 'Threat Intelligence', to: '/threats', icon: Radar },
  { label: '3D Threat Globe', to: '/globe', icon: Globe },
  { label: 'Scan History', to: '/history', icon: History },
  { label: 'Reports', to: '/reports', icon: FileText },
  { label: 'AI Security Copilot', to: '/copilot', icon: Bot },
  { label: 'Settings', to: '/settings', icon: Settings },
];

export default function AppLayout({ systemHealth, user, onLogout }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [tabletExpanded, setTabletExpanded] = useState(false);
  const [mobileSearchOpen, setMobileSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [ambientGlow, setAmbientGlow] = useState(true);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);

  const navigate = useNavigate();
  const notifRef = useRef(null);
  const profileRef = useRef(null);

  useEffect(() => {
    let active = true;
    monitoringService
      .listEvents({ acknowledged: false, limit: 6 })
      .then((res) => {
        if (!active) return;
        setNotifications(res.events || []);
        setUnreadCount(res.stats?.unacknowledged ?? (res.events?.length || 0));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const handleOutside = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) {
        setNotifOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(e.target)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  const handleGlobalSearch = (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    setMobileSearchOpen(false);
    navigate(`/history?q=${encodeURIComponent(searchQuery.trim())}`);
  };

  const sidebarWidthClass = tabletExpanded
    ? 'w-72 md:w-72 lg:w-72'
    : 'w-72 md:w-20 lg:w-72';

  const showLabelsClass = tabletExpanded ? 'inline' : 'inline md:hidden lg:inline';

  return (
    <div className="min-h-screen w-full max-w-full bg-[#080303] text-[#F5F5F5] relative flex overflow-x-hidden">
      {/* Subtle Inferno Red ambient backdrop */}
      <div className="fixed inset-0 inferno-grid-bg pointer-events-none opacity-85" />
      {ambientGlow && (
        <>
          <div className="hidden sm:block fixed -top-40 -left-40 w-[26rem] h-[26rem] bg-[#FF1744]/14 rounded-full blur-[140px] pointer-events-none" />
          <div className="hidden sm:block fixed -bottom-44 -right-40 w-[28rem] h-[28rem] bg-[#FF5722]/12 rounded-full blur-[150px] pointer-events-none" />
        </>
      )}

      {/* Mobile slide-out overlay */}
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-black/75 z-40 md:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Sidebar: Mobile drawer (<768px), Tablet compact rail (768-1023px), Desktop full fixed (1024px+) */}
      <aside
        className={`fixed md:static inset-y-0 left-0 z-50 md:z-20 shrink-0 bg-gradient-to-b from-[#080303]/95 via-[#120707]/95 to-[#080303]/95 backdrop-blur-xl border-r border-[#FF1744]/25 flex flex-col transition-all duration-200 ${sidebarWidthClass} ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'
        }`}
      >
        <div className="p-4 lg:p-5 border-b border-[#FF1744]/20 flex items-center justify-between gap-2">
          <Link
            to="/dashboard"
            onClick={() => setMobileOpen(false)}
            className="flex items-center gap-3 min-w-0"
          >
            <div className="w-10 h-10 shrink-0 rounded-xl bg-gradient-to-br from-[#FF1744]/30 to-[#FF5722]/20 border border-[#FF1744]/60 flex items-center justify-center shadow-[0_0_18px_rgba(255,23,68,0.35)]">
              <Shield className="w-5 h-5 text-[#FF1744]" />
            </div>
            <div className={`min-w-0 ${showLabelsClass}`}>
              <h1 className="font-display text-sm lg:text-base font-bold tracking-wider text-[#F5F5F5] truncate">
                CYBERSHIELD <span className="text-[#FF1744]">AI</span>
              </h1>
              <p className="text-[10px] font-mono text-[#A8A8B3] tracking-wider uppercase truncate">
                Inferno SOC Command
              </p>
            </div>
          </Link>

          {/* Tablet collapse/expand button */}
          <button
            type="button"
            onClick={() => setTabletExpanded((v) => !v)}
            className="hidden md:flex lg:hidden items-center justify-center w-8 h-8 rounded-lg border border-[#FF1744]/30 text-[#F5F5F5] hover:bg-[#FF1744]/15"
            aria-label={tabletExpanded ? 'Collapse sidebar' : 'Expand sidebar'}
          >
            {tabletExpanded ? <ChevronLeft className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </button>

          {/* Mobile close button */}
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="md:hidden flex items-center justify-center min-w-[44px] min-h-[44px] rounded-xl text-[#A8A8B3] hover:text-[#FF1744]"
            aria-label="Close sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-2.5 lg:px-3 py-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                title={item.label}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 min-h-[44px] rounded-xl text-sm transition-all ${
                    !tabletExpanded ? 'md:justify-center lg:justify-start' : ''
                  } ${
                    isActive
                      ? 'bg-gradient-to-r from-[#FF1744]/22 to-[#FF5722]/12 text-[#F5F5F5] border border-[#FF1744]/65 shadow-[0_0_20px_rgba(255,23,68,0.25)] font-medium'
                      : 'text-[#A8A8B3] hover:text-[#F5F5F5] hover:bg-[#FF1744]/10 border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0 text-white" />
                <span className={`truncate ${showLabelsClass}`}>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-2.5 lg:p-3 border-t border-[#FF1744]/20">
          <button
            type="button"
            onClick={onLogout}
            title="Logout"
            className={`w-full flex items-center gap-3 px-3 min-h-[44px] rounded-xl text-sm text-[#FF1744] hover:bg-[#FF1744]/15 border border-transparent hover:border-[#FF1744]/40 transition-all ${
              !tabletExpanded ? 'md:justify-center lg:justify-start' : ''
            }`}
          >
            <LogOut className="w-4 h-4 shrink-0" />
            <span className={showLabelsClass}>Logout</span>
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Navigation */}
        <header className="sticky top-0 z-30 bg-[#120707]/90 backdrop-blur-xl border-b border-[#FF1744]/20 px-3 sm:px-4 lg:px-6 py-2.5">
          <div className="flex items-center justify-between gap-2 sm:gap-4 min-h-[44px]">
            <div className="flex items-center gap-2 sm:gap-3 flex-1 min-w-0">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                className="md:hidden flex items-center justify-center min-w-[44px] min-h-[44px] rounded-xl border border-[#FF1744]/35 bg-[#180A0C] text-[#FF1744]"
                aria-label="Open menu"
              >
                <Menu className="w-5 h-5" />
              </button>

              {/* Brand badge on mobile when sidebar is collapsed */}
              <span className="md:hidden font-display text-xs font-bold tracking-wider truncate">
                CYBERSHIELD <span className="text-[#FF1744]">AI</span>
              </span>

              {/* Desktop & Tablet Global Search */}
              <form onSubmit={handleGlobalSearch} className="relative max-w-md w-full hidden sm:block">
                <Search className="w-4 h-4 text-[#A8A8B3] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search threats, IPs, URLs..."
                  className="w-full min-h-[42px] bg-[#080303]/90 border border-[#FF1744]/25 focus:border-[#FF1744] rounded-xl pl-10 pr-4 py-2 text-xs text-[#F5F5F5] placeholder-[#A8A8B3]/70 outline-none transition-colors"
                />
              </form>
            </div>

            <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
              {/* Mobile Search Toggle */}
              <button
                type="button"
                onClick={() => setMobileSearchOpen((v) => !v)}
                className="sm:hidden flex items-center justify-center min-w-[44px] min-h-[44px] rounded-xl bg-[#180A0C] border border-[#FF1744]/25 text-[#F5F5F5]"
                aria-label="Toggle search"
              >
                <Search className="w-4 h-4" />
              </button>

              {/* System Status */}
              <div className="hidden md:flex items-center gap-2 px-3 py-2 rounded-full bg-[#080303]/85 border border-[#FF1744]/25 text-xs font-mono">
                <span
                  className={`w-2 h-2 rounded-full ${
                    systemHealth?.status === 'healthy'
                      ? 'bg-[#00FF9C] shadow-[0_0_8px_#00FF9C]'
                      : 'bg-[#FF1744] shadow-[0_0_8px_#FF1744]'
                  }`}
                />
                <span className="text-[#F5F5F5]">
                  {systemHealth?.status === 'healthy' ? 'ONLINE' : 'OFFLINE'}
                </span>
              </div>

              {/* Ambient glow toggle */}
              <button
                type="button"
                onClick={() => setAmbientGlow((v) => !v)}
                title="Toggle ambient glow"
                className="hidden sm:flex items-center justify-center min-w-[40px] min-h-[40px] rounded-xl bg-[#180A0C] border border-[#FF5722]/30 text-[#FF5722] hover:border-[#FF5722]"
                aria-label="Toggle ambient glow"
              >
                <Sparkles className="w-4 h-4" />
              </button>

              {/* Notification Center */}
              <div className="relative" ref={notifRef}>
                <button
                  type="button"
                  onClick={() => {
                    setNotifOpen((v) => !v);
                    setProfileOpen(false);
                  }}
                  aria-label="Notifications"
                  className="relative flex items-center justify-center min-w-[44px] min-h-[44px] sm:min-w-[40px] sm:min-h-[40px] rounded-xl bg-[#180A0C] border border-[#FF1744]/30 text-[#F5F5F5] hover:border-[#FF1744] transition-colors"
                >
                  <Bell className="w-4 h-4" />
                  {unreadCount > 0 && (
                    <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-[#FF003C] text-[10px] font-mono font-bold text-white flex items-center justify-center shadow-[0_0_10px_#FF003C]">
                      {unreadCount > 99 ? '99+' : unreadCount}
                    </span>
                  )}
                </button>

                {notifOpen && (
                  <div className="absolute right-0 mt-2 w-72 sm:w-80 rounded-2xl bg-[#180A0C] border border-[#FF1744]/40 shadow-[0_20px_50px_rgba(0,0,0,0.85)] p-3 z-50">
                    <div className="flex items-center justify-between pb-2 mb-2 border-b border-white/10">
                      <span className="font-display text-xs uppercase tracking-wider text-[#FF1744]">
                        Threat Notifications ({unreadCount})
                      </span>
                      <Link
                        to="/monitoring"
                        onClick={() => setNotifOpen(false)}
                        className="text-[11px] text-[#FF5722] hover:underline"
                      >
                        View All
                      </Link>
                    </div>
                    {notifications.length ? (
                      <div className="space-y-2 max-h-60 overflow-y-auto">
                        {notifications.map((n) => (
                          <Link
                            key={n.id}
                            to="/monitoring"
                            onClick={() => setNotifOpen(false)}
                            className="block p-2.5 rounded-xl bg-[#080303]/80 border border-white/5 hover:border-[#FF1744]/40 text-xs"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-[#F5F5F5] truncate">{n.title}</span>
                              <span className="text-[10px] font-mono uppercase text-[#FF1744]">
                                {n.severity}
                              </span>
                            </div>
                            <p className="text-[11px] text-[#A8A8B3] truncate mt-0.5">{n.indicator}</p>
                          </Link>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-[#A8A8B3] py-3 text-center">
                        No unacknowledged alerts.
                      </p>
                    )}
                  </div>
                )}
              </div>

              {/* User Profile + Dropdown */}
              <div className="relative" ref={profileRef}>
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen((v) => !v);
                    setNotifOpen(false);
                  }}
                  aria-label="User profile menu"
                  className="flex items-center gap-2 px-2 sm:px-3 min-h-[44px] sm:min-h-[40px] rounded-xl bg-[#180A0C] border border-[#FF1744]/30 hover:border-[#FF1744] transition-colors"
                >
                  <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-[#FF1744] to-[#FF5722] flex items-center justify-center text-xs font-bold text-white shadow-[0_0_12px_rgba(255,23,68,0.4)]">
                    {(user?.username || 'A')[0].toUpperCase()}
                  </div>
                  <div className="hidden sm:block text-left">
                    <p className="text-xs font-medium leading-none text-[#F5F5F5]">
                      {user?.username || 'Analyst'}
                    </p>
                    <p className="text-[10px] font-mono text-[#FFB020] uppercase mt-0.5">
                      {user?.role || 'analyst'}
                    </p>
                  </div>
                  <ChevronDown className="w-3.5 h-3.5 text-[#A8A8B3] hidden sm:block" />
                </button>

                {profileOpen && (
                  <div className="absolute right-0 mt-2 w-52 rounded-2xl bg-[#180A0C] border border-[#FF1744]/40 shadow-[0_20px_50px_rgba(0,0,0,0.85)] p-2 z-50 text-xs">
                    <div className="px-3 py-2 border-b border-white/10 mb-1">
                      <p className="font-semibold text-[#F5F5F5] truncate">{user?.username || 'Analyst'}</p>
                      <p className="text-[11px] text-[#A8A8B3] truncate">{user?.email || ''}</p>
                    </div>
                    <Link
                      to="/settings"
                      onClick={() => setProfileOpen(false)}
                      className="flex items-center gap-2 px-3 min-h-[40px] rounded-xl hover:bg-[#FF1744]/15 text-[#F5F5F5]"
                    >
                      <User className="w-3.5 h-3.5 text-[#FF5722]" /> Profile &amp; Settings
                    </Link>
                    <Link
                      to="/history"
                      onClick={() => setProfileOpen(false)}
                      className="flex items-center gap-2 px-3 min-h-[40px] rounded-xl hover:bg-[#FF1744]/15 text-[#F5F5F5]"
                    >
                      <History className="w-3.5 h-3.5 text-[#FFB020]" /> Scan History
                    </Link>
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        onLogout();
                      }}
                      className="w-full flex items-center gap-2 px-3 min-h-[40px] rounded-xl hover:bg-[#FF1744]/20 text-[#FF1744] mt-1"
                    >
                      <LogOut className="w-3.5 h-3.5" /> Logout
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Mobile Expandable Search Row */}
          {mobileSearchOpen && (
            <form onSubmit={handleGlobalSearch} className="sm:hidden mt-2.5 relative">
              <Search className="w-4 h-4 text-[#A8A8B3] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search threats, IPs, URLs..."
                className="w-full min-h-[44px] bg-[#080303] border border-[#FF1744]/35 focus:border-[#FF1744] rounded-xl pl-10 pr-4 py-2 text-xs text-[#F5F5F5] placeholder-[#A8A8B3] outline-none"
              />
            </form>
          )}
        </header>

        <main className="relative z-10 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-4 lg:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
