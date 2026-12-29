import { useCallback, useEffect, useState } from 'react';
import {
  Search,
  FileDown,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  ChevronUp,
  ArrowRight,
  ShieldCheck,
  Activity,
  XCircle,
  RefreshCw,
} from 'lucide-react';
import { apiRequest, downloadAuthorizedFile, recoverScan } from '../api';
import type {
  Scan,
  ScanCoverageRecord,
  ScanStageRecord,
  ScannerExecutionLog,
  Target,
} from '../types';
import { ConfirmDialog } from './ConfirmDialog';

interface ScanHistoryViewProps {
  targets: Target[];
  canEdit: boolean;
  onOpenFindingsForScan: (scanId: number) => void;
  onOpenScanMonitor: (scanId: number) => void;
  onStartNewAssessment: () => void;
}

function extractStagesFromSummary(summaryJson: string | null): ScanStageRecord[] {
  if (!summaryJson) return [];
  try {
    const parsed = JSON.parse(summaryJson) as { stages?: ScanStageRecord[] };
    return Array.isArray(parsed.stages) ? parsed.stages : [];
  } catch {
    return [];
  }
}

export function ScanHistoryView({
  targets,
  canEdit,
  onOpenFindingsForScan,
  onOpenScanMonitor,
  onStartNewAssessment,
}: ScanHistoryViewProps) {
  const [scans, setScans] = useState<Scan[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState('ALL');
  const [targetFilter, setTargetFilter] = useState('ALL');
  const [profileFilter, setProfileFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const [expandedScanId, setExpandedScanId] = useState<number | null>(null);
  const [coverageDetail, setCoverageDetail] = useState<{
    coverage: ScanCoverageRecord | null;
    executionLogs: ScannerExecutionLog[];
    stages: ScanStageRecord[];
  } | null>(null);
  const [loadingCoverage, setLoadingCoverage] = useState(false);

  const [cancelTargetScan, setCancelTargetScan] = useState<Scan | null>(null);
  const [cancellingScan, setCancellingScan] = useState(false);
  const [recoveringScanId, setRecoveringScanId] = useState<number | null>(null);

  const loadScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      params.set('page', String(page));
      params.set('limit', '20');
      if (statusFilter !== 'ALL') params.set('status', statusFilter);
      if (targetFilter !== 'ALL') params.set('target_id', targetFilter);
      if (profileFilter !== 'ALL') params.set('profile', profileFilter);
      if (search.trim()) params.set('search', search.trim());

      const res = await apiRequest<{
        scans: Scan[];
        total: number;
        page: number;
        totalPages: number;
      }>(`/api/scans?${params.toString()}`);

      setScans(res.scans);
      setTotal(res.total);
      setTotalPages(res.totalPages);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan history');
    } finally {
      setLoading(false);
    }
  }, [page, statusFilter, targetFilter, profileFilter, search]);

  useEffect(() => {
    void loadScans();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, statusFilter, targetFilter, profileFilter]);

  const toggleExpandCoverage = async (scan: Scan) => {
    if (expandedScanId === scan.id) {
      setExpandedScanId(null);
      setCoverageDetail(null);
      return;
    }
    setExpandedScanId(scan.id);
    setLoadingCoverage(true);
    setError(null);
    try {
      const [covRes, statusRes] = await Promise.all([
        apiRequest<{
          coverage: ScanCoverageRecord | null;
          executionLogs: ScannerExecutionLog[];
        }>(`/api/scans/${scan.id}/coverage`),
        apiRequest<{ stages?: ScanStageRecord[] }>(`/api/scans/${scan.id}/status`).catch(() => ({
          stages: extractStagesFromSummary(scan.summary_json),
        })),
      ]);
      const stages =
        Array.isArray(statusRes.stages) && statusRes.stages.length > 0
          ? statusRes.stages
          : extractStagesFromSummary(scan.summary_json);
      setCoverageDetail({
        coverage: covRes.coverage,
        executionLogs: covRes.executionLogs || [],
        stages,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load coverage details for scan #${scan.id}`);
      setCoverageDetail(null);
    } finally {
      setLoadingCoverage(false);
    }
  };

  const handleConfirmCancelScan = async () => {
    if (!cancelTargetScan) return;
    setCancellingScan(true);
    setError(null);
    try {
      await apiRequest(`/api/scans/${cancelTargetScan.id}/cancel`, { method: 'POST' });
      setCancelTargetScan(null);
      await loadScans();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel scan.');
    } finally {
      setCancellingScan(false);
    }
  };

  const handleRecoverScan = async (scanId: number) => {
    setRecoveringScanId(scanId);
    setError(null);
    try {
      await recoverScan(scanId);
      await loadScans();
      onOpenScanMonitor(scanId);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to recover scan #${scanId}`);
    } finally {
      setRecoveringScanId(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Filter Header */}
      <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                setPage(1);
                void loadScans();
              }
            }}
            placeholder="Search by project name, scan name, scan ID, target, or profile..."
            className="w-full pl-9 pr-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
          />
        </div>

        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
        >
          <option value="ALL">All Statuses</option>
          <option value="completed">Completed</option>
          <option value="running">Running</option>
          <option value="queued">Queued</option>
          <option value="cancelled">Cancelled</option>
          <option value="failed">Failed</option>
        </select>

        <select
          value={targetFilter}
          onChange={(e) => {
            setTargetFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
        >
          <option value="ALL">All Targets</option>
          {targets.map((t) => (
            <option key={t.id} value={String(t.id)}>
              {t.name}
            </option>
          ))}
        </select>

        <select
          value={profileFilter}
          onChange={(e) => {
            setProfileFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
        >
          <option value="ALL">All Scan Types</option>
          <option value="full">Full Multi-Engine</option>
          <option value="web">Web Security</option>
          <option value="owasp">OWASP Top 10</option>
          <option value="recon">Reconnaissance</option>
          <option value="network">Network & Ports</option>
          <option value="config">Config Audit</option>
          <option value="custom">Custom</option>
        </select>

        <button
          type="button"
          onClick={() => {
            setPage(1);
            void loadScans();
          }}
          className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap"
        >
          Apply
        </button>
      </div>

      {error && (
        <div className="p-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">{error}</div>
      )}

      {/* History Table */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-3 flex-wrap">
          <h2 className="font-display text-sm font-semibold text-slate-100">
            Scan Execution History ({total})
          </h2>
          <span className="text-xs font-mono text-slate-400">
            Select a scan row to inspect Stages, Coverage &amp; Engine Logs
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading scan history...</div>
        ) : scans.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <div className="text-xs text-slate-400">No scans match the selected criteria.</div>
            <button
              type="button"
              onClick={onStartNewAssessment}
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded cursor-pointer"
            >
              Start New Scan
            </button>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                    <th className="py-2.5 px-4">Project / Scan Name</th>
                    <th className="py-2.5 px-4">Target</th>
                    <th className="py-2.5 px-4">Scan Date</th>
                    <th className="py-2.5 px-4">Scan Type</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-4 text-right">Coverage</th>
                    <th className="py-2.5 px-4 text-right">Total Findings</th>
                    <th className="py-2.5 px-4 text-right">Duration</th>
                    <th className="py-2.5 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {scans.map((s) => {
                    const expanded = expandedScanId === s.id;
                    const isActive = s.status === 'running' || s.status === 'queued';
                    const pdfUrl = s.report_reference || `/api/reports/scan/${s.id}/pdf`;
                    const statusCls =
                      s.status === 'completed'
                        ? 'text-emerald-400'
                        : s.status === 'failed'
                          ? 'text-red-400'
                          : s.status === 'cancelled'
                            ? 'text-amber-300'
                            : 'text-cyan-400';

                    return (
                      <tr key={s.id} className="hover:bg-[#111A2E]">
                        <td className="py-3 px-4">
                          <div className="flex items-start gap-2">
                            <button
                              type="button"
                              onClick={() => void toggleExpandCoverage(s)}
                              aria-label={`Inspect scan ${s.id} details`}
                              className="mt-0.5 inline-flex items-center gap-1 font-mono tabular-nums text-cyan-300 hover:text-cyan-200 cursor-pointer shrink-0"
                            >
                              {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                              <span>#{s.id}</span>
                            </button>
                            <div className="min-w-0">
                              <div className="font-medium text-slate-100 truncate max-w-[220px]">
                                {s.scan_name || `${s.scan_profile.toUpperCase()} Assessment`}
                              </div>
                              <div className="text-[11px] font-mono text-slate-400 truncate max-w-[220px]">
                                {s.project_name || 'Standalone Assessment'}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-100 truncate max-w-[220px]">{s.target_name}</div>
                          <div className="text-[11px] font-mono text-slate-400 truncate max-w-[220px]">
                            {s.target_url || s.target_input_raw}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-[11px] text-slate-300 whitespace-nowrap">
                          {new Date(s.started_at).toLocaleString()}
                        </td>
                        <td className="py-3 px-4 font-mono uppercase text-slate-300 whitespace-nowrap">
                          {s.scan_profile}
                        </td>
                        <td className="py-3 px-4 font-mono whitespace-nowrap">
                          <span className={statusCls}>{s.status.toUpperCase()}</span>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-cyan-300 whitespace-nowrap">
                          {typeof s.coverage_percentage === 'number' ? `${s.coverage_percentage.toFixed(0)}%` : '—'}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                          {s.finding_count ?? 0}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                          {s.duration_ms !== null ? `${s.duration_ms} ms` : '—'}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-3">
                          <button
                            type="button"
                            onClick={() => onOpenScanMonitor(s.id)}
                            className="inline-flex items-center gap-1 text-slate-200 hover:text-cyan-300 cursor-pointer"
                          >
                            <Activity className="w-3 h-3" />
                            <span>Monitor</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onOpenFindingsForScan(s.id)}
                            className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
                          >
                            <span>Findings</span>
                            <ArrowRight className="w-3 h-3" />
                          </button>
                          {isActive && canEdit && (
                            <button
                              type="button"
                              onClick={() => setCancelTargetScan(s)}
                              className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200 cursor-pointer"
                            >
                              <XCircle className="w-3.5 h-3.5" />
                              <span>Cancel</span>
                            </button>
                          )}
                          {s.status === 'failed' && canEdit && (
                            <button
                              type="button"
                              disabled={recoveringScanId === s.id}
                              onClick={() => void handleRecoverScan(s.id)}
                              className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200 cursor-pointer disabled:opacity-50"
                            >
                              <RefreshCw className="w-3.5 h-3.5" />
                              <span>{recoveringScanId === s.id ? 'Recovering...' : 'Recover'}</span>
                            </button>
                          )}
                          {s.status === 'completed' && (
                            <button
                              type="button"
                              onClick={() =>
                                void downloadAuthorizedFile(pdfUrl, `aegisvapt-scan-${s.id}.pdf`).catch((err) =>
                                  setError(err instanceof Error ? err.message : 'Report download failed.')
                                )
                              }
                              className="inline-flex items-center gap-1 text-slate-300 hover:text-white cursor-pointer"
                            >
                              <FileDown className="w-3.5 h-3.5" />
                              <span>View Report</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
              <span className="font-mono tabular-nums">
                Page {page} of {totalPages} ({total} total scans)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="px-2.5 py-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 inline-flex items-center gap-1 cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="px-2.5 py-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 inline-flex items-center gap-1 cursor-pointer"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Expanded Coverage, Stages & Engine Audit Panel */}
      {expandedScanId && (
        <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Scan #{expandedScanId} Lifecycle Stages, Coverage Breakdown &amp; Engine Logs
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setExpandedScanId(null)}
              className="text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Close
            </button>
          </div>

          {loadingCoverage ? (
            <div className="text-xs text-slate-400">Loading scan telemetry details...</div>
          ) : (
            <>
              {coverageDetail?.stages && coverageDetail.stages.length > 0 && (
                <div className="overflow-x-auto border border-slate-800 rounded">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-[#0A101D] text-[11px] text-slate-400">
                        <th className="py-2 px-3">Lifecycle Stage</th>
                        <th className="py-2 px-3">Engine</th>
                        <th className="py-2 px-3">Status</th>
                        <th className="py-2 px-3 text-right">Items</th>
                        <th className="py-2 px-3 text-right">Duration</th>
                        <th className="py-2 px-3">Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {coverageDetail.stages.map((st) => (
                        <tr key={st.stage_key}>
                          <td className="py-2 px-3 text-slate-100 font-medium">{st.label}</td>
                          <td className="py-2 px-3 font-mono text-slate-400">{st.engine_name}</td>
                          <td className="py-2 px-3 font-mono">
                            <span
                              className={
                                st.status === 'completed'
                                  ? 'text-emerald-400'
                                  : st.status === 'failed'
                                    ? 'text-red-400'
                                    : st.status === 'cancelled'
                                      ? 'text-amber-300'
                                      : st.status === 'running'
                                        ? 'text-cyan-400'
                                        : 'text-slate-400'
                              }
                            >
                              {st.status.toUpperCase()}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-cyan-300">
                            {st.items_discovered}
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">
                            {st.duration_ms} ms
                          </td>
                          <td className="py-2 px-3 font-mono text-slate-400 truncate max-w-xs">
                            {st.error_message || (st.status === 'skipped' ? 'Not selected / skipped' : '—')}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {coverageDetail?.coverage ? (
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Coverage</div>
                    <div className="font-mono text-base text-cyan-300 tabular-nums mt-0.5">
                      {coverageDetail.coverage.coverage_percentage.toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Hosts Assessed</div>
                    <div className="font-mono text-base text-slate-100 tabular-nums mt-0.5">
                      {coverageDetail.coverage.hosts_assessed} / {coverageDetail.coverage.total_in_scope_hosts}
                    </div>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Endpoints Tested</div>
                    <div className="font-mono text-base text-slate-100 tabular-nums mt-0.5">
                      {coverageDetail.coverage.endpoints_tested} / {coverageDetail.coverage.endpoints_discovered}
                    </div>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Params Probed</div>
                    <div className="font-mono text-base text-slate-100 tabular-nums mt-0.5">
                      {coverageDetail.coverage.parameters_assessed} / {coverageDetail.coverage.parameters_discovered}
                    </div>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Checks Run</div>
                    <div className="font-mono text-base text-emerald-400 tabular-nums mt-0.5">
                      {coverageDetail.coverage.checks_completed} ok
                    </div>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-slate-400">Failed / Skipped</div>
                    <div className="font-mono text-base text-amber-300 tabular-nums mt-0.5">
                      {coverageDetail.coverage.checks_failed} / {coverageDetail.coverage.checks_skipped}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-400">
                  No structured coverage record recorded for this scan yet.
                </div>
              )}

              {coverageDetail?.executionLogs && coverageDetail.executionLogs.length > 0 && (
                <div className="overflow-x-auto border border-slate-800 rounded">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-[#0A101D] text-[11px] text-slate-400">
                        <th className="py-2 px-3">Engine</th>
                        <th className="py-2 px-3">Stage</th>
                        <th className="py-2 px-3">Status</th>
                        <th className="py-2 px-3 text-right">Items</th>
                        <th className="py-2 px-3 text-right">Duration</th>
                        <th className="py-2 px-3">Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {coverageDetail.executionLogs.map((l) => (
                        <tr key={l.id}>
                          <td className="py-2 px-3 font-mono text-slate-100">{l.engine_name}</td>
                          <td className="py-2 px-3 text-slate-300">{l.stage}</td>
                          <td className="py-2 px-3 font-mono">{l.status.toUpperCase()}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-cyan-300">{l.items_discovered}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">{l.duration_ms} ms</td>
                          <td className="py-2 px-3 font-mono text-slate-400 truncate max-w-xs">
                            {l.error_message || 'Completed'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(cancelTargetScan)}
        title={`Cancel Scan #${cancelTargetScan?.id ?? ''}`}
        message="This sends a cooperative stop signal to the active assessment pipeline. Completed stages and findings collected so far will be preserved."
        confirmLabel="Confirm Cancellation"
        destructive
        busy={cancellingScan}
        onConfirm={() => void handleConfirmCancelScan()}
        onCancel={() => setCancelTargetScan(null)}
      />
    </div>
  );
}

