import { useState } from 'react';
import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Legend,
  LinearScale,
  Tooltip,
} from 'chart.js';
import { Bar, Doughnut } from 'react-chartjs-2';
import { Play, FileDown, ArrowUpRight, Filter, RotateCcw, ShieldCheck } from 'lucide-react';
import { downloadAuthorizedFile } from '../api';
import type { DashboardData, Severity, Target, ValidationStatus } from '../types';

ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, BarElement);

export interface DashboardFilterState {
  scanScope: 'ALL' | 'CURRENT';
  targetId: number | 'ALL';
  validationStatus: ValidationStatus | 'ALL';
  dateFrom: string;
  dateTo: string;
}

interface OverviewViewProps {
  data: DashboardData | null;
  targets: Target[];
  filters: DashboardFilterState;
  onFiltersChange: (next: DashboardFilterState) => void;
  loading: boolean;
  onNavigate: (tab: string, opts?: { severity?: Severity; scanId?: number; validationStatus?: ValidationStatus }) => void;
  onQuickLabScan: () => void;
  canEdit: boolean;
}

const OUTCOME_LABEL: Record<string, { label: string; cls: string }> = {
  VULNERABILITIES_OBSERVED: { label: 'Vulnerabilities Observed', cls: 'text-amber-300' },
  NO_VULNERABILITY_DETECTED: { label: 'No Vulnerability Detected in Scope', cls: 'text-emerald-400' },
  NOT_TESTED: { label: 'Not Tested / Incomplete', cls: 'text-slate-300' },
  SCAN_FAILED: { label: 'Scan Failed', cls: 'text-red-400' },
  TARGET_UNAVAILABLE: { label: 'Target Unavailable', cls: 'text-red-400' },
};

export function OverviewView({
  data,
  targets,
  filters,
  onFiltersChange,
  loading,
  onNavigate,
  onQuickLabScan,
  canEdit,
}: OverviewViewProps) {
  const [exportError, setExportError] = useState<string | null>(null);
  const hasActiveFilters =
    filters.scanScope !== 'ALL' ||
    filters.targetId !== 'ALL' ||
    filters.validationStatus !== 'ALL' ||
    filters.dateFrom !== '' ||
    filters.dateTo !== '';

  if (loading || !data) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="h-14 bg-[#0D1424] border border-slate-800 rounded-md" />
        <div className="grid grid-cols-2 lg:grid-cols-8 gap-3">
          {Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="h-24 bg-[#0D1424] border border-slate-800 rounded-md" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 h-72 bg-[#0D1424] border border-slate-800 rounded-md" />
          <div className="lg:col-span-7 h-72 bg-[#0D1424] border border-slate-800 rounded-md" />
        </div>
      </div>
    );
  }

  const coveragePct = data.scanCoverage?.latestCoverage?.coverage_percentage ?? data.scanCoverage?.averageCoveragePct ?? 0;
  const latestCov = data.scanCoverage?.latestCoverage ?? null;
  const outcomeInfo = latestCov ? OUTCOME_LABEL[latestCov.assessment_outcome] || { label: latestCov.assessment_outcome, cls: 'text-slate-300' } : null;

  const kpis: Array<{
    label: string;
    value: string | number;
    accent: string;
    onClick: () => void;
  }> = [
    {
      label: 'Targets',
      value: data.totalAssets,
      accent: 'text-slate-100',
      onClick: () => onNavigate('settings'),
    },
    {
      label: 'Live Hosts',
      value: data.liveHosts ?? 0,
      accent: 'text-cyan-300',
      onClick: () => onNavigate('asset_discovery'),
    },
    {
      label: 'Endpoints',
      value: data.discoveredEndpoints ?? 0,
      accent: 'text-cyan-300',
      onClick: () => onNavigate('endpoints'),
    },
    {
      label: 'Total Findings',
      value: data.totalFindings,
      accent: 'text-slate-100',
      onClick: () => onNavigate('findings'),
    },
    {
      label: 'Confirmed',
      value: data.validationCounts?.CONFIRMED ?? data.confirmedFindings ?? data.verificationCounts.CONFIRMED,
      accent: 'text-emerald-400',
      onClick: () => onNavigate('findings', { validationStatus: 'CONFIRMED' }),
    },
    {
      label: 'Critical',
      value: data.severityCounts.CRITICAL,
      accent: 'text-red-400',
      onClick: () => onNavigate('findings', { severity: 'CRITICAL' }),
    },
    {
      label: 'High',
      value: data.severityCounts.HIGH,
      accent: 'text-orange-400',
      onClick: () => onNavigate('findings', { severity: 'HIGH' }),
    },
    {
      label: 'Scan Coverage',
      value: `${coveragePct.toFixed(0)}%`,
      accent: coveragePct >= 75 ? 'text-emerald-400' : coveragePct >= 40 ? 'text-amber-300' : 'text-slate-300',
      onClick: () => onNavigate('history'),
    },
  ];

  const surfaceInventory: Array<{ label: string; value: number; tab: string }> = [
    { label: 'Subdomains', value: data.discoveredSubdomains ?? 0, tab: 'subdomains' },
    { label: 'Live Hosts', value: data.liveHosts ?? 0, tab: 'asset_discovery' },
    { label: 'Open Ports', value: data.openPorts ?? 0, tab: 'network' },
    { label: 'Services', value: data.identifiedServices ?? 0, tab: 'network' },
    { label: 'Endpoints', value: data.discoveredEndpoints ?? 0, tab: 'endpoints' },
    { label: 'Directories', value: data.discoveredDirectories ?? 0, tab: 'directories' },
    { label: 'Technologies', value: data.technologiesDetected ?? 0, tab: 'asset_discovery' },
    { label: 'Correlations', value: data.correlationsCount ?? 0, tab: 'findings' },
  ];

  const hasChartData = data.totalFindings > 0;

  const doughnutData = {
    labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
    datasets: [
      {
        data: [
          data.severityCounts.CRITICAL,
          data.severityCounts.HIGH,
          data.severityCounts.MEDIUM,
          data.severityCounts.LOW,
          data.severityCounts.INFO,
        ],
        backgroundColor: ['#EF4444', '#F97316', '#F59E0B', '#38BDF8', '#475569'],
        borderColor: '#0D1424',
        borderWidth: 2,
      },
    ],
  };

  const trendLabels = data.trendScans.map((s) => `#${s.id} ${s.target_name.slice(0, 14)}`);
  const trendData = {
    labels: trendLabels,
    datasets: [
      { label: 'Critical', data: data.trendScans.map((s) => s.critical), backgroundColor: '#EF4444' },
      { label: 'High', data: data.trendScans.map((s) => s.high), backgroundColor: '#F97316' },
      { label: 'Medium', data: data.trendScans.map((s) => s.medium), backgroundColor: '#F59E0B' },
      { label: 'Low', data: data.trendScans.map((s) => s.low), backgroundColor: '#38BDF8' },
    ],
  };

  return (
    <div className="space-y-6">
      {exportError && (
        <div className="px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200 flex items-center justify-between gap-3">
          <span>{exportError}</span>
          <button
            type="button"
            onClick={() => setExportError(null)}
            className="text-red-300 hover:text-red-100 text-xs cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}
      {/* Interactive Global Dashboard Filter Bar */}
      <div className="p-3.5 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 text-xs text-slate-400 mr-1">
          <Filter className="w-3.5 h-3.5 text-cyan-400" />
          <span className="font-medium text-slate-300">Scope Filters</span>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#070B14] border border-slate-800 rounded">
          <button
            type="button"
            onClick={() => onFiltersChange({ ...filters, scanScope: 'ALL' })}
            className={`px-2.5 py-1 text-xs rounded transition-colors cursor-pointer whitespace-nowrap ${
              filters.scanScope === 'ALL'
                ? 'bg-[#131F38] text-cyan-300 font-medium'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All Scans
          </button>
          <button
            type="button"
            onClick={() => onFiltersChange({ ...filters, scanScope: 'CURRENT' })}
            className={`px-2.5 py-1 text-xs rounded transition-colors cursor-pointer whitespace-nowrap ${
              filters.scanScope === 'CURRENT'
                ? 'bg-[#131F38] text-cyan-300 font-medium'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Latest Scan
          </button>
        </div>

        <select
          aria-label="Filter by target"
          value={filters.targetId}
          onChange={(e) =>
            onFiltersChange({
              ...filters,
              targetId: e.target.value === 'ALL' ? 'ALL' : Number(e.target.value),
            })
          }
          className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
        >
          <option value="ALL">All Authorized Targets</option>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by validation status"
          value={filters.validationStatus}
          onChange={(e) =>
            onFiltersChange({
              ...filters,
              validationStatus: e.target.value as ValidationStatus | 'ALL',
            })
          }
          className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
        >
          <option value="ALL">All Validation States</option>
          <option value="CONFIRMED">Confirmed Only</option>
          <option value="POTENTIAL">Potential</option>
          <option value="NEEDS_MANUAL_REVIEW">Needs Manual Review</option>
          <option value="NOT_TESTED">Not Tested</option>
          <option value="ERROR">Error</option>
        </select>

        <div className="flex items-center gap-1.5 text-xs">
          <input
            type="date"
            aria-label="Date from"
            value={filters.dateFrom}
            onChange={(e) => onFiltersChange({ ...filters, dateFrom: e.target.value })}
            className="px-2 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-slate-200"
          />
          <span className="text-slate-500">to</span>
          <input
            type="date"
            aria-label="Date to"
            value={filters.dateTo}
            onChange={(e) => onFiltersChange({ ...filters, dateTo: e.target.value })}
            className="px-2 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-slate-200"
          />
        </div>

        {hasActiveFilters && (
          <button
            type="button"
            onClick={() =>
              onFiltersChange({
                scanScope: 'ALL',
                targetId: 'ALL',
                validationStatus: 'ALL',
                dateFrom: '',
                dateTo: '',
              })
            }
            className="ml-auto px-2.5 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3 h-3" />
            <span>Reset Filters</span>
          </button>
        )}
      </div>

      {/* Vulnerability & Coverage KPIs */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
        {kpis.map((kpi) => (
          <button
            key={kpi.label}
            type="button"
            onClick={kpi.onClick}
            className="text-left p-4 bg-[#0D1424] hover:bg-[#111A2E] border border-slate-800 rounded-md transition-colors cursor-pointer"
          >
            <div className="text-xs text-slate-400 font-medium mb-1.5 whitespace-nowrap truncate">{kpi.label}</div>
            <div className={`text-2xl font-mono font-semibold tabular-nums ${kpi.accent}`}>{kpi.value}</div>
          </button>
        ))}
      </div>

      {/* Scan Coverage & Verification Health (Separated from Severity Risk) */}
      <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Scan Coverage &amp; Independent Verification Telemetry
            </h3>
          </div>
          {latestCov && outcomeInfo && (
            <div className="text-xs font-mono tabular-nums text-slate-400">
              Latest Scan #{latestCov.scan_id} Outcome:{' '}
              <span className={outcomeInfo.cls}>{outcomeInfo.label}</span>
            </div>
          )}
        </div>

        {latestCov ? (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 pt-1 border-t border-slate-800/80 text-xs">
            <div>
              <div className="text-slate-400 mb-0.5">Hosts Assessed</div>
              <div className="font-mono text-sm text-slate-100 tabular-nums">
                {latestCov.hosts_assessed} / {latestCov.total_in_scope_hosts}
              </div>
              <div className="text-[11px] text-slate-500 tabular-nums">
                {latestCov.hosts_unavailable} unavailable
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-0.5">Endpoints Tested</div>
              <div className="font-mono text-sm text-cyan-300 tabular-nums">
                {latestCov.endpoints_tested} / {latestCov.endpoints_discovered}
              </div>
              <div className="text-[11px] text-slate-500 tabular-nums">
                {latestCov.endpoints_not_tested} untested
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-0.5">Parameters Probed</div>
              <div className="font-mono text-sm text-slate-100 tabular-nums">
                {latestCov.parameters_assessed} / {latestCov.parameters_discovered}
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-0.5">Engine Checks</div>
              <div className="font-mono text-sm text-emerald-400 tabular-nums">
                {latestCov.checks_completed} completed
              </div>
              <div className="text-[11px] text-slate-500 font-mono tabular-nums">
                {latestCov.checks_failed} failed · {latestCov.checks_skipped} skipped
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-0.5">Verification States</div>
              <div className="font-mono text-[11px] text-slate-200 tabular-nums leading-relaxed">
                {data.validationCounts?.CONFIRMED ?? 0} Confirmed · {data.validationCounts?.POTENTIAL ?? 0} Potential ·{' '}
                {data.validationCounts?.NEEDS_MANUAL_REVIEW ?? 0} Review
              </div>
            </div>
            <div>
              <div className="text-slate-400 mb-0.5">Mean Scan Coverage</div>
              <div className="font-mono text-sm text-cyan-300 tabular-nums">
                {data.scanCoverage?.averageCoveragePct.toFixed(1) ?? '0.0'}%
              </div>
              <div className="text-[11px] text-slate-500">Measures scope executed, not absence of risk</div>
            </div>
          </div>
        ) : (
          <div className="text-xs text-slate-400">
            Scan coverage telemetry will populate automatically once an assessment completes. Coverage metrics track what proportion of discovered assets and checks executed without certifying security posture.
          </div>
        )}
      </div>

      {/* Attack Surface & Asset Correlation Inventory Strip */}
      <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="font-display text-xs font-semibold uppercase tracking-wider text-slate-300">
            Discovered Attack Surface Inventory
          </h3>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            LLM Multi-Agent: {data.llmStats?.completed ?? 0} completed · {data.llmStats?.skipped ?? 0} skipped · {data.llmStats?.failed ?? 0} failed
          </div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
          {surfaceInventory.map((item) => (
            <button
              key={item.label}
              type="button"
              onClick={() => onNavigate(item.tab)}
              className="text-left p-3 bg-[#070B14] hover:border-slate-700 border border-slate-800/80 rounded transition-colors cursor-pointer"
            >
              <div className="text-[11px] text-slate-400 whitespace-nowrap truncate">{item.label}</div>
              <div className="text-lg font-mono font-semibold tabular-nums text-cyan-300 mt-0.5">{item.value}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Empty State Banner if zero scans have been run yet */}
      {data.totalScans === 0 && (
        <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100 mb-1">
              No Assessments Executed Yet
            </h2>
            <p className="text-sm text-slate-400 max-w-2xl">
              An isolated Local Practice Lab target is pre-registered in your allowlist. Run a full multi-engine assessment to populate verified port, HTTP header, cookie, TLS, recon, correlation, and OWASP findings.
            </p>
          </div>
          {canEdit && (
            <button
              type="button"
              onClick={onQuickLabScan}
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Run Practice Lab Scan</span>
            </button>
          )}
        </div>
      )}

      {/* Interactive Analytics Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 p-5 bg-[#0D1424] border border-slate-800 rounded-md">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-display text-sm font-semibold text-slate-100">Risk Distribution</h3>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {data.totalFindings} active
            </span>
          </div>
          {hasChartData ? (
            <div className="h-60 flex items-center justify-center">
              <Doughnut
                data={doughnutData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  cutout: '64%',
                  plugins: {
                    legend: {
                      position: 'right',
                      labels: { color: '#CBD5E1', boxWidth: 12, font: { family: 'Public Sans', size: 12 } },
                    },
                  },
                }}
              />
            </div>
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-500">
              Run a scan to visualize active severity distribution.
            </div>
          )}
        </div>

        <div className="lg:col-span-7 p-5 bg-[#0D1424] border border-slate-800 rounded-md">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-display text-sm font-semibold text-slate-100">Vulnerability Trends Across Scans</h3>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              Last {data.trendScans.length} completed
            </span>
          </div>
          {data.trendScans.length > 0 ? (
            <div className="h-60">
              <Bar
                data={trendData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  scales: {
                    x: {
                      stacked: true,
                      ticks: { color: '#94A3B8', font: { size: 11 } },
                      grid: { color: 'rgba(30,41,59,0.5)' },
                    },
                    y: {
                      stacked: true,
                      beginAtZero: true,
                      ticks: { color: '#94A3B8', precision: 0, font: { size: 11 } },
                      grid: { color: 'rgba(30,41,59,0.5)' },
                    },
                  },
                  plugins: {
                    legend: {
                      labels: { color: '#CBD5E1', boxWidth: 12, font: { size: 11 } },
                    },
                  },
                }}
              />
            </div>
          ) : (
            <div className="h-60 flex items-center justify-center text-xs text-slate-500">
              Completed scan history will render vulnerability trends here.
            </div>
          )}
        </div>
      </div>

      {/* Recent Scanner Execution Logs */}
      {data.recentScannerLogs && data.recentScannerLogs.length > 0 && (
        <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-100">Recent Engine Execution Timeline</h3>
            <span className="text-xs font-mono text-slate-400">Latest engine runs</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                  <th className="py-2 px-4">Scan</th>
                  <th className="py-2 px-4">Engine</th>
                  <th className="py-2 px-4">Stage</th>
                  <th className="py-2 px-4">Status</th>
                  <th className="py-2 px-4 text-right">Attempt</th>
                  <th className="py-2 px-4 text-right">Items</th>
                  <th className="py-2 px-4 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {data.recentScannerLogs.slice(0, 8).map((log) => (
                  <tr key={log.id} className="hover:bg-[#111A2E]">
                    <td className="py-2 px-4 font-mono tabular-nums text-slate-300">#{log.scan_id}</td>
                    <td className="py-2 px-4 font-mono text-slate-100">{log.engine_name}</td>
                    <td className="py-2 px-4 text-slate-400">{log.stage}</td>
                    <td className="py-2 px-4 font-mono">
                      <span
                        className={
                          log.status === 'completed'
                            ? 'text-emerald-400'
                            : log.status === 'running' || log.status === 'retrying'
                              ? 'text-cyan-400'
                              : log.status === 'skipped'
                                ? 'text-amber-300'
                                : 'text-red-400'
                        }
                      >
                        {log.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2 px-4 text-right font-mono tabular-nums text-slate-400">{log.attempt}</td>
                    <td className="py-2 px-4 text-right font-mono tabular-nums text-cyan-300">{log.items_discovered}</td>
                    <td className="py-2 px-4 text-right font-mono tabular-nums text-slate-400">{log.duration_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Recent Scan Activities */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="font-display text-sm font-semibold text-slate-100">Recent Scan Activities</h3>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer whitespace-nowrap"
          >
            <span>All Scan History</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>

        {data.recentScans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No scans recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                  <th className="py-2.5 px-4">Scan ID</th>
                  <th className="py-2.5 px-4">Target</th>
                  <th className="py-2.5 px-4">Profile</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Coverage</th>
                  <th className="py-2.5 px-4">LLM AI</th>
                  <th className="py-2.5 px-4 text-right">Findings</th>
                  <th className="py-2.5 px-4 text-right">Duration</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {data.recentScans.map((s) => (
                  <tr key={s.id} className="hover:bg-[#111A2E] transition-colors">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">#{s.id}</td>
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-slate-100 truncate max-w-xs">{s.target_name}</div>
                      <div className="text-[11px] font-mono text-slate-400 truncate max-w-xs">{s.target_url}</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono uppercase text-slate-300">{s.scan_profile}</td>
                    <td className="py-2.5 px-4 font-mono">
                      <span
                        className={
                          s.status === 'completed'
                            ? 'text-emerald-400'
                            : s.status === 'running'
                              ? 'text-cyan-400'
                              : s.status === 'failed'
                                ? 'text-red-400'
                                : 'text-slate-400'
                        }
                      >
                        {s.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-cyan-300">
                      {typeof s.coverage_percentage === 'number' ? `${s.coverage_percentage.toFixed(0)}%` : '—'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-400 uppercase">{s.llm_status || 'pending'}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">
                      {s.finding_count ?? 0}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                      {s.duration_ms !== null ? `${s.duration_ms} ms` : '—'}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-3">
                      <button
                        type="button"
                        onClick={() => onNavigate('findings', { scanId: s.id })}
                        className="text-cyan-400 hover:text-cyan-300 cursor-pointer"
                      >
                        Findings
                      </button>
                      {s.status === 'completed' && (
                        <button
                          type="button"
                          onClick={() =>
                            void downloadAuthorizedFile(`/api/reports/scan/${s.id}/pdf`, `aegisvapt-scan-${s.id}.pdf`).catch(
                              (err) => setExportError(err instanceof Error ? err.message : 'PDF download failed.')
                            )
                          }
                          className="inline-flex items-center gap-1 text-slate-300 hover:text-white cursor-pointer"
                        >
                          <FileDown className="w-3.5 h-3.5" />
                          <span>PDF</span>
                        </button>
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
