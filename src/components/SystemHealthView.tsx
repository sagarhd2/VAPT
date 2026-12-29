import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { fetchErrorLogs, fetchSystemHealth, resolveErrorLogEntry } from '../api';
import type { ServerErrorLog, SystemHealthResponse } from '../types';

interface SystemHealthViewProps {
  canEdit: boolean;
  onOpenScanMonitor?: (scanId: number) => void;
}

function formatUptime(seconds: number): string {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function statusColorClass(status: string): string {
  switch (status) {
    case 'healthy':
      return 'text-emerald-400';
    case 'recovered':
    case 'busy':
    case 'rate_limited':
    case 'unconfigured':
      return 'text-amber-300';
    case 'degraded':
    case 'quota_exhausted':
    case 'auth_error':
    case 'error':
      return 'text-red-400';
    default:
      return 'text-slate-300';
  }
}

export function SystemHealthView({ canEdit, onOpenScanMonitor }: SystemHealthViewProps) {
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [errors, setErrors] = useState<ServerErrorLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [moduleFilter, setModuleFilter] = useState('ALL');
  const [resolvedFilter, setResolvedFilter] = useState<'ALL' | 'false' | 'true'>('ALL');
  const [resolvingId, setResolvingId] = useState<number | null>(null);

  const loadHealthAndErrors = useCallback(
    async (isManualRefresh = false) => {
      if (isManualRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setLoadError(null);
      try {
        const [healthRes, errRes] = await Promise.all([
          fetchSystemHealth(),
          fetchErrorLogs({
            category: categoryFilter,
            moduleName: moduleFilter,
            resolved: resolvedFilter,
            limit: 100,
          }),
        ]);
        setHealth(healthRes);
        setErrors(Array.isArray(errRes.errors) ? errRes.errors : []);
      } catch (err) {
        setLoadError(err instanceof Error ? err.message : 'Unable to load system health telemetry.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [categoryFilter, moduleFilter, resolvedFilter]
  );

  useEffect(() => {
    void loadHealthAndErrors(false);
  }, [loadHealthAndErrors]);

  const handleResolveError = async (id: number) => {
    setResolvingId(id);
    setLoadError(null);
    try {
      await resolveErrorLogEntry(id);
      await loadHealthAndErrors(true);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : `Failed to mark error #${id} resolved.`);
    } finally {
      setResolvingId(null);
    }
  };

  const uniqueCategories = useMemo(() => {
    const set = new Set<string>();
    for (const e of errors) set.add(e.error_category);
    if (health?.recentErrors) {
      for (const e of health.recentErrors) set.add(e.error_category);
    }
    return Array.from(set).sort();
  }, [errors, health?.recentErrors]);

  const uniqueModules = useMemo(() => {
    const set = new Set<string>();
    for (const e of errors) set.add(e.module_name);
    if (health?.recentErrors) {
      for (const e of health.recentErrors) set.add(e.module_name);
    }
    return Array.from(set).sort();
  }, [errors, health?.recentErrors]);

  if (loading && !health) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-20 bg-[#0D1424] border border-slate-800 rounded-md" />
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
          {Array.from({ length: 5 }).map((_, idx) => (
            <div key={idx} className="h-32 bg-[#0D1424] border border-slate-800 rounded-md" />
          ))}
        </div>
        <div className="h-72 bg-[#0D1424] border border-slate-800 rounded-md" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Status Banner */}
      <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <Activity className={`w-5 h-5 mt-0.5 shrink-0 ${statusColorClass(health?.status || 'healthy')}`} />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-base font-semibold text-slate-100">
                System Health &amp; Error Diagnostics
              </h2>
              <span className={`font-mono text-xs uppercase ${statusColorClass(health?.status || 'healthy')}`}>
                · {(health?.status || 'unknown').toUpperCase()}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5 font-mono tabular-nums">
              Uptime {health ? formatUptime(health.uptimeSeconds) : '—'} · Checked{' '}
              {health?.checkedAt ? new Date(health.checkedAt).toLocaleTimeString() : '—'} · Node{' '}
              {health?.backend.nodeVersion || '—'}
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={refreshing}
          onClick={() => void loadHealthAndErrors(true)}
          className="px-3.5 py-2 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 inline-flex items-center gap-2 cursor-pointer whitespace-nowrap disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          <span>{refreshing ? 'Refreshing...' : 'Refresh Diagnostics'}</span>
        </button>
      </div>

      {loadError && (
        <div className="px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200 flex items-center justify-between gap-3">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => void loadHealthAndErrors(true)}
            className="px-2.5 py-1 bg-red-900/60 hover:bg-red-800/70 rounded text-xs text-red-100 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {health?.database.recoveryInfo.recoveredFromCorruption && (
        <div className="p-4 bg-amber-950/30 border border-amber-800/60 rounded-md flex items-start gap-3 text-xs">
          <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-semibold text-amber-200">
              SQLite Database Auto-Recovery Executed on Startup
            </div>
            <p className="text-slate-300 font-mono">
              Reason: {health.database.recoveryInfo.corruptionReason || 'Malformed database schema'} · Backup
              quarantined cleanly and healthy schema rebuilt.
            </p>
          </div>
        </div>
      )}

      {/* Subsystem Health Grid */}
      {health && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
          <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Backend API</span>
              <Server className="w-4 h-4 text-cyan-400" />
            </div>
            <div className={`font-mono text-sm font-semibold uppercase ${statusColorClass(health.backend.status)}`}>
              {health.backend.status}
            </div>
            <div className="text-[11px] font-mono text-slate-400 tabular-nums">
              PID {health.backend.pid} · {health.backend.nodeVersion}
            </div>
          </div>

          <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>SQLite Database</span>
              <Database className="w-4 h-4 text-cyan-400" />
            </div>
            <div className={`font-mono text-sm font-semibold uppercase ${statusColorClass(health.database.status)}`}>
              {health.database.status}
            </div>
            <div className="text-[11px] font-mono text-slate-400 tabular-nums">
              {health.database.latencyMs} ms · integrity: {health.database.integrityCheck}
            </div>
          </div>

          <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Gemini AI Engine</span>
              <Sparkles className="w-4 h-4 text-cyan-400" />
            </div>
            <div className={`font-mono text-sm font-semibold uppercase ${statusColorClass(health.gemini.status)}`}>
              {health.gemini.status.replace(/_/g, ' ')}
            </div>
            <div className="text-[11px] font-mono text-slate-400 truncate" title={health.gemini.lastErrorMessage || health.gemini.model}>
              {health.gemini.configured ? health.gemini.model : 'API key missing'}
            </div>
          </div>

          <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Scanner Engine</span>
              <Wrench className="w-4 h-4 text-cyan-400" />
            </div>
            <div className={`font-mono text-sm font-semibold uppercase ${statusColorClass(health.scannerEngine.status)}`}>
              {health.scannerEngine.status}
            </div>
            <div className="text-[11px] font-mono text-slate-400 truncate">
              TLS/HTTP active · Nmap {health.scannerEngine.tools.nmap ? 'native' : 'JS probe'}
            </div>
          </div>

          <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Worker Queue</span>
              <Cpu className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="font-mono text-sm font-semibold tabular-nums text-cyan-300">
              {health.backgroundWorker.activeScans} / {health.backgroundWorker.maxConcurrentScans} active
            </div>
            <div className="text-[11px] font-mono text-slate-400 tabular-nums">
              {health.backgroundWorker.activeScanIds.length > 0
                ? `Running #${health.backgroundWorker.activeScanIds.join(', #')}`
                : 'Queue idle'}
            </div>
          </div>
        </div>
      )}

      {/* Operational Reliability Counters */}
      {health && (
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: 'Total Scans', value: health.counters.totalScans, cls: 'text-slate-100' },
            { label: 'Active Scans', value: health.counters.activeScans, cls: 'text-cyan-300' },
            { label: 'Interrupted Scans', value: health.counters.interruptedScans, cls: health.counters.interruptedScans > 0 ? 'text-amber-300' : 'text-slate-200' },
            { label: 'Failed Scans', value: health.counters.failedScans, cls: health.counters.failedScans > 0 ? 'text-red-400' : 'text-slate-200' },
            { label: 'Timed-Out Modules', value: health.counters.timedOutModules, cls: health.counters.timedOutModules > 0 ? 'text-orange-400' : 'text-slate-200' },
            { label: 'Unresolved Errors', value: health.counters.unresolvedErrors, cls: health.counters.unresolvedErrors > 0 ? 'text-red-400' : 'text-emerald-400' },
          ].map((item) => (
            <div key={item.label} className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-xs text-slate-400 font-medium">{item.label}</div>
              <div className={`text-2xl font-mono font-semibold tabular-nums mt-1 ${item.cls}`}>
                {item.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Gemini & Tool Details */}
      {health?.gemini.lastErrorMessage && (
        <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md text-xs space-y-1">
          <div className="font-semibold text-slate-200">Last Recorded AI Engine Diagnostic</div>
          <div className="font-mono text-amber-300">
            Category: {health.gemini.lastErrorCategory || 'unknown'} · Consecutive failures:{' '}
            {health.gemini.consecutiveFailures}
          </div>
          <div className="font-mono text-slate-400">{health.gemini.lastErrorMessage}</div>
        </div>
      )}

      {/* Filterable Centralized Error Logs Table */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>Centralized Error &amp; Recovery Audit Log ({errors.length})</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Sanitized diagnostics captured across database, scanner engines, orchestrator, and AI calls.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter errors by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              <option value="ALL">All Categories</option>
              {uniqueCategories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter errors by module"
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value)}
              className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              <option value="ALL">All Modules</option>
              {uniqueModules.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter errors by resolution state"
              value={resolvedFilter}
              onChange={(e) => setResolvedFilter(e.target.value as 'ALL' | 'false' | 'true')}
              className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              <option value="ALL">All States</option>
              <option value="false">Unresolved Only</option>
              <option value="true">Resolved Only</option>
            </select>
          </div>
        </div>

        {errors.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-400">
            No error records match the active filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0A101D] text-[11px] font-medium text-slate-400">
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">Scan</th>
                  <th className="py-2.5 px-4">Module / Function</th>
                  <th className="py-2.5 px-4">Category</th>
                  <th className="py-2.5 px-4">Message</th>
                  <th className="py-2.5 px-4 text-right">Retries</th>
                  <th className="py-2.5 px-4">Recovery</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {errors.map((err) => (
                  <tr key={err.id} className="hover:bg-[#111A2E]">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(err.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap">
                      {err.scan_id ? (
                        onOpenScanMonitor ? (
                          <button
                            type="button"
                            onClick={() => onOpenScanMonitor(err.scan_id!)}
                            className="text-cyan-300 hover:underline cursor-pointer"
                          >
                            #{err.scan_id}
                          </button>
                        ) : (
                          <span className="text-cyan-300">#{err.scan_id}</span>
                        )
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap">
                      {err.module_name}.{err.function_name}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-amber-300 whitespace-nowrap">
                      {err.error_category}
                    </td>
                    <td className="py-2.5 px-4 text-slate-300 max-w-md break-words">
                      {err.error_message}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                      {err.retry_count}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {err.recovery_status}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {err.resolved ? (
                        <span className="inline-flex items-center gap-1 font-mono text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Resolved</span>
                        </span>
                      ) : canEdit ? (
                        <button
                          type="button"
                          disabled={resolvingId === err.id}
                          onClick={() => void handleResolveError(err.id)}
                          className="px-2.5 py-1 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 cursor-pointer disabled:opacity-50"
                        >
                          {resolvingId === err.id ? 'Saving...' : 'Resolve'}
                        </button>
                      ) : (
                        <span className="text-slate-500 font-mono">Open</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
