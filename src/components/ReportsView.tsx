import { useState } from 'react';
import { FileDown, Sparkles, GitCompare, Loader2, ArrowRight } from 'lucide-react';
import { apiRequest, downloadAuthorizedFile } from '../api';
import type { Finding, Scan } from '../types';
import { SeverityIndicator } from './SeverityTag';

interface ReportsViewProps {
  scans: Scan[];
  onRefresh: () => Promise<void>;
  onOpenFindingsForScan: (scanId: number) => void;
}

interface CompareResult {
  baselineScan: Scan;
  comparisonScan: Scan;
  newFindings: Finding[];
  resolvedFindings: Finding[];
  persistentFindings: Finding[];
}

export function ReportsView({ scans, onRefresh, onOpenFindingsForScan }: ReportsViewProps) {
  const [summaryScanId, setSummaryScanId] = useState<number | null>(null);
  const [loadingSummaryId, setLoadingSummaryId] = useState<number | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  const completedScans = scans.filter((s) => s.status === 'completed');
  const [scanA, setScanA] = useState<number | ''>(completedScans[1]?.id || completedScans[0]?.id || '');
  const [scanB, setScanB] = useState<number | ''>(completedScans[0]?.id || '');
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);

  const selectedSummaryScan = scans.find((s) => s.id === summaryScanId) || null;

  const handleGenerateSummary = async (scanId: number) => {
    setLoadingSummaryId(scanId);
    setSummaryError(null);
    setSummaryScanId(scanId);
    try {
      await apiRequest(`/api/ai/summarize-scan/${scanId}`, { method: 'POST' });
      await onRefresh();
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : 'Failed to generate AI executive summary');
    } finally {
      setLoadingSummaryId(null);
    }
  };

  const handleRunMultiAgent = async (scanId: number) => {
    setLoadingSummaryId(scanId);
    setSummaryError(null);
    setSummaryScanId(scanId);
    try {
      await apiRequest(`/api/scans/${scanId}/analyze`, { method: 'POST' });
      await onRefresh();
    } catch (err) {
      setSummaryError(err instanceof Error ? err.message : 'Multi-agent analysis failed');
    } finally {
      setLoadingSummaryId(null);
    }
  };

  const handleCompare = async () => {
    if (!scanA || !scanB) return;
    setComparing(true);
    setCompareError(null);
    try {
      const res = await apiRequest<CompareResult>(`/api/scans/compare?a=${scanA}&b=${scanB}`);
      setCompareResult(res);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Failed to compare selected scans.');
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scan History & Export Table */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">Scan History & PDF / HTML / JSON Reports</h2>
            <p className="text-xs text-slate-400">
              Enterprise reports include Cover Page, Executive Summary, Asset Tables, Severity Chart, 8-Section Finding Breakdowns, P1–P5 Roadmap, and Multi-Agent AI Analysis.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              void downloadAuthorizedFile('/api/reports/history/json', 'aegisvapt-scan-history.json').catch((err) =>
                setSummaryError(err instanceof Error ? err.message : 'Failed to export scan history JSON')
              )
            }
            className="px-3.5 py-2 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <FileDown className="w-3.5 h-3.5" />
            <span>Export Full History JSON</span>
          </button>
        </div>

        {scans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No scan history recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                  <th className="py-2.5 px-4">Project / Scan Name</th>
                  <th className="py-2.5 px-4">Target</th>
                  <th className="py-2.5 px-4">Profile</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Coverage</th>
                  <th className="py-2.5 px-4">LLM</th>
                  <th className="py-2.5 px-4 text-right">Findings</th>
                  <th className="py-2.5 px-4 text-right">Duration</th>
                  <th className="py-2.5 px-4 text-right">Reports & AI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {scans.map((s) => {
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
                        <div className="font-medium text-slate-100 truncate max-w-[220px]">
                          <span className="font-mono text-cyan-300 mr-1.5">#{s.id}</span>
                          {s.scan_name || `${s.scan_profile.toUpperCase()} Assessment`}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 truncate max-w-[220px]">
                          {s.project_name || 'Standalone Assessment'}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-100">{s.target_name}</div>
                        <div className="text-[11px] font-mono text-slate-400">{s.target_url}</div>
                      </td>
                      <td className="py-3 px-4 font-mono uppercase text-slate-300">{s.scan_profile}</td>
                      <td className="py-3 px-4 font-mono">
                        <span className={statusCls}>{s.status.toUpperCase()}</span>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-cyan-300">
                        {typeof s.coverage_percentage === 'number' ? `${s.coverage_percentage.toFixed(0)}%` : '—'}
                      </td>
                      <td className="py-3 px-4 font-mono uppercase text-slate-400">{s.llm_status || 'pending'}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                        <button
                          type="button"
                          onClick={() => onOpenFindingsForScan(s.id)}
                          className="text-cyan-400 hover:underline cursor-pointer"
                        >
                          {s.finding_count ?? 0}
                        </button>
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                        {s.duration_ms !== null ? `${s.duration_ms} ms` : '—'}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {s.status === 'completed' ? (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() =>
                                void downloadAuthorizedFile(pdfUrl, `aegisvapt-scan-${s.id}.pdf`).catch((err) =>
                                  setSummaryError(err instanceof Error ? err.message : 'PDF download failed')
                                )
                              }
                              className="px-2.5 py-1 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 rounded text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
                            >
                              <FileDown className="w-3 h-3" />
                              <span>PDF</span>
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void downloadAuthorizedFile(
                                  `/api/reports/scan/${s.id}/html`,
                                  `aegisvapt-scan-${s.id}.html`
                                ).catch((err) =>
                                  setSummaryError(err instanceof Error ? err.message : 'HTML export failed')
                                )
                              }
                              className="px-2.5 py-1 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-slate-200 cursor-pointer"
                            >
                              HTML
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void downloadAuthorizedFile(
                                  `/api/reports/scan/${s.id}/json`,
                                  `aegisvapt-scan-${s.id}.json`
                                ).catch((err) =>
                                  setSummaryError(err instanceof Error ? err.message : 'JSON export failed')
                                )
                              }
                              className="px-2.5 py-1 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-slate-300 cursor-pointer"
                            >
                              JSON
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                s.ai_summary ? setSummaryScanId(s.id) : void handleRunMultiAgent(s.id)
                              }
                              disabled={loadingSummaryId === s.id}
                              className="px-2.5 py-1 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                            >
                              {loadingSummaryId === s.id ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <Sparkles className="w-3 h-3 text-cyan-400" />
                              )}
                              <span>{s.ai_summary ? 'View AI Summary' : '8-Agent AI'}</span>
                            </button>
                          </div>
                        ) : (
                          <span className="text-slate-500 font-mono">{s.status}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* AI Executive Summary Viewer */}
      {(selectedSummaryScan || summaryError) && (
        <div className="p-6 bg-[#0D1424] border border-cyan-900/50 rounded-md space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h3 className="font-display text-sm font-semibold text-slate-100">
                AI Executive Assessment Summary — Scan #{selectedSummaryScan?.id}
              </h3>
            </div>
            {selectedSummaryScan && (
              <button
                type="button"
                onClick={() => void handleGenerateSummary(selectedSummaryScan.id)}
                disabled={loadingSummaryId === selectedSummaryScan.id}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Regenerate
              </button>
            )}
          </div>
          {summaryError && <div className="text-xs text-red-300">{summaryError}</div>}
          {loadingSummaryId === selectedSummaryScan?.id ? (
            <div className="text-xs text-slate-400 flex items-center gap-2">
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              <span>Analyzing scan evidence with Google Gemini...</span>
            </div>
          ) : (
            <pre className="whitespace-pre-wrap font-sans text-xs text-slate-200 leading-relaxed bg-[#070B14] border border-slate-800 p-4 rounded">
              {selectedSummaryScan?.ai_summary}
            </pre>
          )}
        </div>
      )}

      {/* Scan Comparison Engine */}
      <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
        <div className="flex items-center gap-2">
          <GitCompare className="w-4 h-4 text-cyan-400" />
          <h3 className="font-display text-sm font-semibold text-slate-100">Scan Comparison & Reassessment Diff</h3>
        </div>
        <p className="text-xs text-slate-400">
          Compare two completed scans to track newly discovered issues, resolved findings, and persistent risks.
        </p>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={scanA}
            onChange={(e) => setScanA(e.target.value ? Number(e.target.value) : '')}
            className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono"
          >
            <option value="">Baseline Scan A</option>
            {completedScans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} — {s.project_name ? `${s.project_name} / ` : ''}{s.scan_name || s.target_name} ({s.scan_profile})
              </option>
            ))}
          </select>

          <ArrowRight className="w-4 h-4 text-slate-500" />

          <select
            value={scanB}
            onChange={(e) => setScanB(e.target.value ? Number(e.target.value) : '')}
            className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono"
          >
            <option value="">Comparison Scan B</option>
            {completedScans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} — {s.project_name ? `${s.project_name} / ` : ''}{s.scan_name || s.target_name} ({s.scan_profile})
              </option>
            ))}
          </select>

          <button
            type="button"
            disabled={!scanA || !scanB || comparing}
            onClick={() => void handleCompare()}
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap"
          >
            {comparing ? 'Comparing...' : 'Compare Scans'}
          </button>
        </div>

        {compareError && (
          <div className="p-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
            {compareError}
          </div>
        )}

        {compareResult && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            <div className="p-4 bg-[#070B14] border border-slate-800 rounded">
              <div className="text-xs font-semibold text-orange-300 mb-2">
                New in #{compareResult.comparisonScan.id} ({compareResult.newFindings.length})
              </div>
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {compareResult.newFindings.length === 0 ? (
                  <div className="text-xs text-slate-500">No new findings introduced.</div>
                ) : (
                  compareResult.newFindings.map((f) => (
                    <div key={f.id} className="text-xs text-slate-300 flex items-start gap-2">
                      <SeverityIndicator severity={f.severity} />
                      <span className="truncate">{f.title}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="p-4 bg-[#070B14] border border-slate-800 rounded">
              <div className="text-xs font-semibold text-emerald-400 mb-2">
                Resolved / Absent ({compareResult.resolvedFindings.length})
              </div>
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {compareResult.resolvedFindings.length === 0 ? (
                  <div className="text-xs text-slate-500">No findings resolved since baseline.</div>
                ) : (
                  compareResult.resolvedFindings.map((f) => (
                    <div key={f.id} className="text-xs text-slate-300 flex items-start gap-2">
                      <SeverityIndicator severity={f.severity} />
                      <span className="truncate">{f.title}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="p-4 bg-[#070B14] border border-slate-800 rounded">
              <div className="text-xs font-semibold text-slate-200 mb-2">
                Persistent ({compareResult.persistentFindings.length})
              </div>
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {compareResult.persistentFindings.length === 0 ? (
                  <div className="text-xs text-slate-500">No persistent findings.</div>
                ) : (
                  compareResult.persistentFindings.map((f) => (
                    <div key={f.id} className="text-xs text-slate-300 flex items-start gap-2">
                      <SeverityIndicator severity={f.severity} />
                      <span className="truncate">{f.title}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
