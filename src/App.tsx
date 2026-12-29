import { useCallback, useEffect, useRef, useState } from 'react';
import {
  LayoutDashboard,
  Shield,
  Radar,
  History,
  Layers,
  Globe,
  Route,
  Network,
  FolderSearch,
  AlertOctagon,
  Microscope,
  FileText,
  Settings,
  LogOut,
  Play,
  Menu,
  X,
  Search,
  Bell,
  PanelLeftClose,
  PanelLeftOpen,
  Loader2,
  ChevronDown,
  Activity,
  BookOpen,
} from 'lucide-react';
import { ApiError, apiRequest, clearAuthTokens, setCsrfToken, setUnauthorizedHandler } from './api';
import { AiDeepAnalysisView } from './components/AiDeepAnalysisView';
import { AuthView } from './components/AuthView';
import { DiscoveredAssetsView } from './components/DiscoveredAssetsView';
import { FindingsView } from './components/FindingsView';
import { KnowledgeBaseView } from './components/KnowledgeBaseView';
import { OverviewView, type DashboardFilterState } from './components/OverviewView';
import { ReportsView } from './components/ReportsView';
import { ScanHistoryView } from './components/ScanHistoryView';
import { ScannerView } from './components/ScannerView';
import { SettingsView } from './components/SettingsView';
import { SystemHealthView } from './components/SystemHealthView';
import type {
  DashboardData,
  GlobalSearchResult,
  NotificationItem,
  ProjectRecord,
  Scan,
  Severity,
  Target,
  User,
  ValidationStatus,
} from './types';

type TabId =
  | 'overview'
  | 'new_assessment'
  | 'history'
  | 'asset_discovery'
  | 'subdomains'
  | 'endpoints'
  | 'network'
  | 'directories'
  | 'findings'
  | 'ai_analysis'
  | 'knowledge'
  | 'reports'
  | 'health'
  | 'settings';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'new_assessment', label: 'New Scan', icon: Radar },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'asset_discovery', label: 'Asset Discovery', icon: Layers },
  { id: 'subdomains', label: 'Subdomains', icon: Globe },
  { id: 'endpoints', label: 'Endpoints', icon: Route },
  { id: 'network', label: 'Network Analysis', icon: Network },
  { id: 'directories', label: 'Directory Discovery', icon: FolderSearch },
  { id: 'findings', label: 'Vulnerability Findings', icon: AlertOctagon },
  { id: 'ai_analysis', label: 'AI Deep Analysis', icon: Microscope },
  { id: 'knowledge', label: 'Vulnerability Knowledge', icon: BookOpen },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'health', label: 'System Health', icon: Activity },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [dashboardFilters, setDashboardFilters] = useState<DashboardFilterState>({
    scanScope: 'ALL',
    targetId: 'ALL',
    validationStatus: 'ALL',
    dateFrom: '',
    dateTo: '',
  });
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loadingData, setLoadingData] = useState(false);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);

  const [preselectedTargetId, setPreselectedTargetId] = useState<number | null>(null);
  const [monitorScanId, setMonitorScanId] = useState<number | null>(null);
  const [findingsSeverityFilter, setFindingsSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [findingsScanFilter, setFindingsScanFilter] = useState<number | 'ALL'>('ALL');
  const [findingsValidationFilter, setFindingsValidationFilter] = useState<ValidationStatus | 'ALL'>('ALL');

  // Header Global Search, Real Notifications, Profile Menu
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<GlobalSearchResult | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searching, setSearching] = useState(false);

  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [loadingNotifications, setLoadingNotifications] = useState(false);

  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const headerRef = useRef<HTMLElement | null>(null);
  const dashboardFiltersRef = useRef(dashboardFilters);
  useEffect(() => {
    dashboardFiltersRef.current = dashboardFilters;
  }, [dashboardFilters]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setDashboard(null);
      setWorkspaceError(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const buildDashboardUrl = (f: DashboardFilterState) => {
    const params = new URLSearchParams();
    if (f.scanScope === 'CURRENT') params.set('scan_id', 'CURRENT');
    if (f.targetId !== 'ALL') params.set('target_id', String(f.targetId));
    if (f.validationStatus !== 'ALL') params.set('status', f.validationStatus);
    if (f.dateFrom) params.set('date_from', f.dateFrom);
    if (f.dateTo) params.set('date_to', f.dateTo);
    const qs = params.toString();
    return qs ? `/api/dashboard?${qs}` : '/api/dashboard';
  };

  const refreshWorkspace = useCallback(
    async (overrideFilters?: DashboardFilterState) => {
      setLoadingData(true);
      setWorkspaceError(null);
      const effectiveFilters = overrideFilters || dashboardFiltersRef.current;
      try {
        const [dashRes, targetRes, scanRes, projRes] = await Promise.all([
          apiRequest<DashboardData>(buildDashboardUrl(effectiveFilters)),
          apiRequest<{ targets: Target[] }>('/api/targets'),
          apiRequest<{ scans: Scan[] }>('/api/scans?limit=50'),
          apiRequest<{ projects: ProjectRecord[] }>('/api/projects').catch(() => ({ projects: [] })),
        ]);
        setDashboard(dashRes);
        setTargets(targetRes.targets);
        setScans(scanRes.scans);
        setProjects(projRes.projects || []);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearAuthTokens();
          setUser(null);
          setDashboard(null);
        } else {
          setWorkspaceError(err instanceof Error ? err.message : 'Failed to load workspace data.');
        }
      } finally {
        setLoadingData(false);
      }
    },
    []
  );

  const handleScanFinished = useCallback(async () => {
    await refreshWorkspace();
  }, [refreshWorkspace]);

  useEffect(() => {
    apiRequest<{ user: User | null; csrfToken: string | null }>('/api/auth/me')
      .then((res) => {
        if (res.user) {
          setCsrfToken(res.csrfToken);
          setUser(res.user);
        } else {
          clearAuthTokens();
          setUser(null);
        }
      })
      .catch(() => {
        clearAuthTokens();
        setUser(null);
      })
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (user) {
      void refreshWorkspace();
    }
  }, [user, refreshWorkspace]);

  // Close popovers on outside click
  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (headerRef.current && !headerRef.current.contains(e.target as Node)) {
        setSearchOpen(false);
        setNotificationsOpen(false);
        setProfileMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  // Debounced Global Search
  useEffect(() => {
    const trimmed = searchQuery.trim();
    if (!user || !trimmed) {
      setSearchResults(null);
      setSearchOpen(false);
      return;
    }
    const timer = setTimeout(async () => {
      setSearching(true);
      try {
        const res = await apiRequest<GlobalSearchResult>(`/api/search?q=${encodeURIComponent(trimmed)}`);
        setSearchResults(res);
        setSearchOpen(true);
      } catch {
        setSearchResults(null);
      } finally {
        setSearching(false);
      }
    }, 260);
    return () => clearTimeout(timer);
  }, [searchQuery, user]);

  const handleToggleNotifications = async () => {
    const nextOpen = !notificationsOpen;
    setNotificationsOpen(nextOpen);
    setProfileMenuOpen(false);
    setSearchOpen(false);
    if (nextOpen) {
      setLoadingNotifications(true);
      try {
        const res = await apiRequest<{ notifications: NotificationItem[] }>('/api/notifications');
        setNotifications(res.notifications || []);
      } catch {
        setNotifications([]);
      } finally {
        setLoadingNotifications(false);
      }
    }
  };

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // Ignore logout network error
    } finally {
      clearAuthTokens();
      setUser(null);
      setDashboard(null);
    }
  };

  const handleQuickLabScan = () => {
    const labTarget = targets.find((t) => t.environment === 'lab') || targets[0];
    if (labTarget) {
      setPreselectedTargetId(labTarget.id);
    }
    setActiveTab('new_assessment');
  };

  const handleNavigate = (
    tab: string,
    opts?: { severity?: Severity; scanId?: number; validationStatus?: ValidationStatus }
  ) => {
    if (opts?.severity) {
      setFindingsSeverityFilter(opts.severity);
      setFindingsScanFilter('ALL');
      setFindingsValidationFilter('ALL');
    } else if (opts?.scanId) {
      setFindingsScanFilter(opts.scanId);
      setFindingsSeverityFilter('ALL');
      setFindingsValidationFilter('ALL');
    } else if (opts?.validationStatus) {
      setFindingsValidationFilter(opts.validationStatus);
      setFindingsSeverityFilter('ALL');
      setFindingsScanFilter('ALL');
    } else if (tab === 'findings') {
      setFindingsSeverityFilter('ALL');
      setFindingsScanFilter('ALL');
      setFindingsValidationFilter('ALL');
    }
    setActiveTab(tab as TabId);
    setMobileMenuOpen(false);
    setSearchOpen(false);
    setNotificationsOpen(false);
    setProfileMenuOpen(false);
  };

  const handleDashboardFiltersChange = (next: DashboardFilterState) => {
    setDashboardFilters(next);
    void refreshWorkspace(next);
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#070B14] flex items-center justify-center text-xs font-mono text-slate-400">
        Initializing security console...
      </div>
    );
  }

  if (!user) {
    return <AuthView onAuthenticated={(u) => setUser(u)} />;
  }

  const canEdit = user.role === 'admin' || user.role === 'analyst';
  const currentTitle = NAV_ITEMS.find((n) => n.id === activeTab)?.label || 'Overview';
  const runningScan = scans.find((s) => s.status === 'running' || s.status === 'queued') || null;
  const totalSearchHits = searchResults
    ? searchResults.targets.length +
      searchResults.findings.length +
      searchResults.assets.length +
      searchResults.scans.length
    : 0;

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex">
      {/* Desktop Collapsible Sidebar */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:shrink-0 bg-[#0B1120] border-r border-slate-800/90 transition-[width] duration-200 ${
          sidebarCollapsed ? 'lg:w-16' : 'lg:w-64'
        }`}
      >
        <div className="h-14 px-4 flex items-center gap-2.5 border-b border-slate-800/90">
          <Shield className="w-5 h-5 text-cyan-400 shrink-0" />
          {!sidebarCollapsed && (
            <span className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap truncate">
              AegisVAPT
            </span>
          )}
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => handleNavigate(item.id)}
                className={`w-full flex items-center ${
                  sidebarCollapsed ? 'justify-center px-2' : 'gap-3 px-3'
                } py-2.5 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#111A2E] border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/90">
          {!sidebarCollapsed && (
            <div className="text-xs mb-2.5 px-1">
              <div className="font-medium text-slate-200 truncate">{user.name}</div>
              <div className="text-[11px] font-mono text-slate-400 truncate">
                {user.email} · {user.role}
              </div>
            </div>
          )}
          <button
            type="button"
            title={sidebarCollapsed ? 'Sign Out' : undefined}
            onClick={() => void handleLogout()}
            className="w-full px-3 py-2 bg-[#070B14] hover:bg-slate-800 border border-slate-800 rounded text-xs text-slate-300 flex items-center justify-center gap-2 cursor-pointer transition-colors"
          >
            <LogOut className="w-3.5 h-3.5 shrink-0" />
            {!sidebarCollapsed && <span>Sign Out</span>}
          </button>
        </div>
      </aside>

      {/* Mobile Slide-Out Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 bg-[#0B1120] border-r border-slate-800 flex flex-col z-10">
            <div className="h-14 px-5 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-cyan-400" />
                <span className="font-display text-lg font-bold text-slate-100">AegisVAPT</span>
              </div>
              <button type="button" onClick={() => setMobileMenuOpen(false)} className="text-slate-400">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded text-xs font-medium ${
                      active ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => void handleLogout()}
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-300 flex items-center justify-center gap-2"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header
          ref={headerRef}
          className="h-14 px-4 lg:px-8 border-b border-slate-800/90 bg-[#0B1120]/95 flex items-center justify-between gap-4 shrink-0 relative z-30"
        >
          {/* Left: Collapse Toggle + Breadcrumb */}
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 text-slate-300 hover:text-white cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <button
              type="button"
              onClick={() => setSidebarCollapsed((c) => !c)}
              className="hidden lg:inline-flex p-1.5 text-slate-400 hover:text-slate-100 rounded hover:bg-[#111A2E] cursor-pointer"
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {sidebarCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
            </button>
            <div className="text-sm font-medium text-slate-200 truncate whitespace-nowrap">
              <span className="text-slate-500">AegisVAPT / </span>
              <span>{currentTitle}</span>
            </div>
          </div>

          {/* Center/Right: Global Search, Live Scan Status, Notifications, Primary CTA, Profile */}
          <div className="flex items-center gap-2.5 shrink-0">
            {/* Global Search */}
            <div className="relative hidden md:block w-64 xl:w-72">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onFocus={() => {
                  if (searchResults) setSearchOpen(true);
                }}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search findings, hosts, scans..."
                className="w-full pl-8 pr-3 py-1.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
              />
              {searching && (
                <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin absolute right-2.5 top-1/2 -translate-y-1/2" />
              )}

              {searchOpen && searchResults && (
                <div className="absolute right-0 mt-1.5 w-96 max-h-96 overflow-y-auto bg-[#0D1424] border border-slate-700 rounded-md shadow-xl p-2 space-y-2 z-40">
                  {totalSearchHits === 0 ? (
                    <div className="p-3 text-xs text-slate-400 text-center">No matching security records found.</div>
                  ) : (
                    <>
                      {searchResults.findings.length > 0 && (
                        <div>
                          <div className="px-2 py-1 text-[11px] font-mono text-slate-400 uppercase">Findings</div>
                          {searchResults.findings.map((f) => (
                            <button
                              key={`sf-${f.id}`}
                              type="button"
                              onClick={() => handleNavigate('findings', { scanId: f.scan_id })}
                              className="w-full text-left px-2 py-1.5 hover:bg-[#131F38] rounded text-xs flex items-center justify-between gap-2 cursor-pointer"
                            >
                              <span className="truncate text-slate-100">{f.title}</span>
                              <span className="font-mono text-[11px] text-cyan-300 shrink-0">{f.severity}</span>
                            </button>
                          ))}
                        </div>
                      )}
                      {searchResults.targets.length > 0 && (
                        <div>
                          <div className="px-2 py-1 text-[11px] font-mono text-slate-400 uppercase">Targets</div>
                          {searchResults.targets.map((t) => (
                            <button
                              key={`st-${t.id}`}
                              type="button"
                              onClick={() => handleNavigate('settings')}
                              className="w-full text-left px-2 py-1.5 hover:bg-[#131F38] rounded text-xs cursor-pointer"
                            >
                              <div className="text-slate-100 truncate">{t.name}</div>
                              <div className="text-[11px] font-mono text-slate-400 truncate">{t.base_url}</div>
                            </button>
                          ))}
                        </div>
                      )}
                      {searchResults.assets.length > 0 && (
                        <div>
                          <div className="px-2 py-1 text-[11px] font-mono text-slate-400 uppercase">Discovered Surface</div>
                          {searchResults.assets.map((a, idx) => (
                            <button
                              key={`sa-${idx}`}
                              type="button"
                              onClick={() => handleNavigate('asset_discovery')}
                              className="w-full text-left px-2 py-1.5 hover:bg-[#131F38] rounded text-xs flex items-center justify-between gap-2 cursor-pointer"
                            >
                              <span className="font-mono text-slate-200 truncate">{a.identifier}</span>
                              <span className="font-mono text-[11px] text-slate-400 shrink-0">{a.asset_type}</span>
                            </button>
                          ))}
                        </div>
                      )}
                      {searchResults.scans.length > 0 && (
                        <div>
                          <div className="px-2 py-1 text-[11px] font-mono text-slate-400 uppercase">Scans</div>
                          {searchResults.scans.map((s) => (
                            <button
                              key={`ss-${s.id}`}
                              type="button"
                              onClick={() => handleNavigate('history')}
                              className="w-full text-left px-2 py-1.5 hover:bg-[#131F38] rounded text-xs flex items-center justify-between gap-2 cursor-pointer"
                            >
                              <span className="font-mono text-slate-200">
                                Scan #{s.id} · {s.target_name}
                              </span>
                              <span className="font-mono text-[11px] text-cyan-300">{s.status}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>

            {/* Real Scan Execution Status */}
            <button
              type="button"
              onClick={() => handleNavigate(runningScan ? 'new_assessment' : 'history')}
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-[#070B14] border border-slate-800 hover:border-slate-700 rounded text-xs font-mono text-slate-300 whitespace-nowrap cursor-pointer"
            >
              {runningScan ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                  <span className="text-cyan-300">Running #{runningScan.id}</span>
                </>
              ) : (
                <span>Idle · {scans.length} scans</span>
              )}
            </button>

            {/* Real Notifications Popover */}
            <div className="relative">
              <button
                type="button"
                aria-label="Notifications"
                onClick={() => void handleToggleNotifications()}
                className="p-2 bg-[#070B14] hover:bg-slate-800 border border-slate-800 rounded text-slate-300 hover:text-white cursor-pointer"
              >
                <Bell className="w-4 h-4" />
              </button>

              {notificationsOpen && (
                <div className="absolute right-0 mt-1.5 w-80 sm:w-96 max-h-96 overflow-y-auto bg-[#0D1424] border border-slate-700 rounded-md shadow-xl p-2 space-y-1.5 z-40">
                  <div className="px-2 py-1.5 border-b border-slate-800 text-xs font-semibold text-slate-200">
                    Recent Assessment Alerts &amp; Activity
                  </div>
                  {loadingNotifications ? (
                    <div className="p-4 text-xs text-slate-400 text-center">Loading events...</div>
                  ) : notifications.length === 0 ? (
                    <div className="p-4 text-xs text-slate-500 text-center">No recent security events logged.</div>
                  ) : (
                    notifications.map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() =>
                          handleNavigate(
                            n.targetTab === 'findings' ? 'findings' : 'history',
                            n.targetTab === 'findings' && n.scanId ? { scanId: n.scanId } : undefined
                          )
                        }
                        className="w-full text-left p-2.5 hover:bg-[#131F38] rounded space-y-0.5 cursor-pointer"
                      >
                        <div
                          className={`text-xs font-medium ${
                            n.type === 'error'
                              ? 'text-red-300'
                              : n.type === 'alert'
                                ? 'text-amber-300'
                                : 'text-slate-100'
                          }`}
                        >
                          {n.title}
                        </div>
                        <div className="text-[11px] text-slate-400 truncate">
                          {n.detail} · {new Date(n.timestamp).toLocaleString()}
                        </div>
                      </button>
                    ))
                  )}
                </div>
              )}
            </div>

            {canEdit && (
              <button
                type="button"
                onClick={() => {
                  setMonitorScanId(null);
                  handleNavigate('new_assessment');
                }}
                className="px-3.5 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5" />
                <span>New Scan</span>
              </button>
            )}

            {/* Operator Profile Dropdown */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileMenuOpen((v) => !v);
                  setNotificationsOpen(false);
                  setSearchOpen(false);
                }}
                className="px-2.5 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-800 rounded text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <span className="max-w-[110px] truncate">{user.name}</span>
                <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
              </button>

              {profileMenuOpen && (
                <div className="absolute right-0 mt-1.5 w-56 bg-[#0D1424] border border-slate-700 rounded-md shadow-xl p-1.5 z-40 text-xs">
                  <div className="px-2.5 py-2 border-b border-slate-800">
                    <div className="font-medium text-slate-100 truncate">{user.name}</div>
                    <div className="font-mono text-[11px] text-slate-400 truncate">
                      {user.email} · {user.role}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleNavigate('settings')}
                    className="w-full text-left px-2.5 py-2 hover:bg-[#131F38] rounded text-slate-200 cursor-pointer"
                  >
                    Settings &amp; Allowlist
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleLogout()}
                    className="w-full text-left px-2.5 py-2 hover:bg-red-950/50 rounded text-red-300 cursor-pointer"
                  >
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-8 max-w-[1440px] w-full mx-auto">
          {workspaceError && (
            <div className="mb-5 px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200 flex items-center justify-between gap-4">
              <span>{workspaceError}</span>
              <button
                type="button"
                onClick={() => void refreshWorkspace()}
                className="px-2.5 py-1 bg-red-900/60 hover:bg-red-800/60 rounded text-xs text-red-100 cursor-pointer whitespace-nowrap"
              >
                Retry
              </button>
            </div>
          )}

          {activeTab === 'overview' && (
            <OverviewView
              data={dashboard}
              targets={targets}
              filters={dashboardFilters}
              onFiltersChange={handleDashboardFiltersChange}
              loading={loadingData}
              onNavigate={handleNavigate}
              onQuickLabScan={handleQuickLabScan}
              canEdit={canEdit}
            />
          )}

          {activeTab === 'new_assessment' && (
            <ScannerView
              targets={targets}
              projects={projects}
              recentScans={scans}
              preselectedTargetId={preselectedTargetId}
              initialScanId={monitorScanId}
              canEdit={canEdit}
              onScanFinished={handleScanFinished}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'history' && (
            <ScanHistoryView
              targets={targets}
              canEdit={canEdit}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
              onOpenScanMonitor={(scanId) => {
                setMonitorScanId(scanId);
                handleNavigate('new_assessment');
              }}
              onStartNewAssessment={() => {
                setMonitorScanId(null);
                handleNavigate('new_assessment');
              }}
            />
          )}

          {activeTab === 'asset_discovery' && (
            <DiscoveredAssetsView
              mode="all"
              targets={targets}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'subdomains' && (
            <DiscoveredAssetsView
              mode="subdomains"
              targets={targets}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'endpoints' && (
            <DiscoveredAssetsView
              mode="endpoints"
              targets={targets}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'network' && (
            <DiscoveredAssetsView
              mode="network"
              targets={targets}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'directories' && (
            <DiscoveredAssetsView
              mode="directories"
              targets={targets}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'findings' && (
            <FindingsView
              targets={targets}
              initialSeverityFilter={findingsSeverityFilter}
              initialScanIdFilter={findingsScanFilter}
              initialValidationFilter={findingsValidationFilter}
              canEdit={canEdit}
              onChanged={() => refreshWorkspace()}
            />
          )}

          {activeTab === 'ai_analysis' && (
            <AiDeepAnalysisView targets={targets} scans={scans} canEdit={canEdit} />
          )}

          {activeTab === 'knowledge' && (
            <KnowledgeBaseView isAdmin={user.role === 'admin'} />
          )}

          {activeTab === 'reports' && (
            <ReportsView
              scans={scans}
              onRefresh={handleScanFinished}
              onOpenFindingsForScan={(scanId) => handleNavigate('findings', { scanId })}
            />
          )}

          {activeTab === 'health' && (
            <SystemHealthView
              canEdit={canEdit}
              onOpenScanMonitor={(scanId) => {
                setMonitorScanId(scanId);
                handleNavigate('new_assessment');
              }}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              user={user}
              targets={targets}
              canEdit={canEdit}
              onRefresh={handleScanFinished}
              onLaunchScan={(targetId) => {
                setPreselectedTargetId(targetId);
                setActiveTab('new_assessment');
              }}
              onLogout={handleLogout}
            />
          )}
        </main>
      </div>
    </div>
  );
}
