import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  FileDown,
  FlaskConical,
  GitBranch,
  History,
  Loader2,
  Microscope,
  Package,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest, downloadAuthorizedFile } from '../api';
import type {
  Phase4QualityStatus,
  QualityControlVerdict,
  ResearchAdvisoryCorrelation,
  ResearchCrossCorrelation,
  ResearchDependencyRecord,
  ResearchHypothesis,
  ResearchScopePreset,
  ResearchSession,
  ResearchSoftwareComponent,
  RootCauseBreakdown,
  SafeValidationResult,
  Scan,
  SecuritySensitiveComponent,
  Target,
} from '../types';
import { SeverityIndicator } from './SeverityTag';

interface DeepResearchViewProps {
  targets: Target[];
  scans: Scan[];
  canEdit: boolean;
}

type ResearchSubTab = 'hypotheses' | 'inventory' | 'correlations';

const QUALITY_STATUS_STYLE: Record<Phase4QualityStatus, string> = {
  CONFIRMED: 'text-emerald-400 border-emerald-800/80 bg-emerald-950/50',
  POTENTIAL: 'text-amber-300 border-amber-800/80 bg-amber-950/50',
  NEEDS_MANUAL_REVIEW: 'text-cyan-300 border-cyan-800/80 bg-cyan-950/50',
  OBSERVATION: 'text-sky-300 border-sky-800/80 bg-sky-950/50',
  INFORMATIONAL: 'text-slate-300 border-slate-700 bg-slate-900/70',
  NOT_TESTED: 'text-slate-400 border-slate-800 bg-slate-900/50',
};

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function DeepResearchView({ targets, scans, canEdit }: DeepResearchViewProps) {
  const [presets, setPresets] = useState<ResearchScopePreset[]>([]);
  const [sessions, setSessions] = useState<ResearchSession[]>([]);
  const [activeSession, setActiveSession] = useState<ResearchSession | null>(null);
  const [hypotheses, setHypotheses] = useState<ResearchHypothesis[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Launch form state
  const [codebaseScope, setCodebaseScope] = useState('tests/fixtures/vuln_training_app');
  const [selectedScanId, setSelectedScanId] = useState<string>('');
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [enableOsvLookup, setEnableOsvLookup] = useState(false);
  const [enableBenignLocalHttp, setEnableBenignLocalHttp] = useState(false);
  const [enableAiReasoning, setEnableAiReasoning] = useState(true);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runNote, setRunNote] = useState<string | null>(null);

  // View state
  const [subTab, setSubTab] = useState<ResearchSubTab>('hypotheses');
  const [statusFilter, setStatusFilter] = useState<Phase4QualityStatus | 'ALL'>('ALL');
  const [expandedIds, setExpandedIds] = useState<Record<number, boolean>>({});
  const [revisitNotes, setRevisitNotes] = useState<Record<number, string>>({});
  const [revisitingId, setRevisitingId] = useState<number | null>(null);

  const completedScans = useMemo(
    () => scans.filter((s) => s.status === 'completed'),
    [scans]
  );

  const loadSessionDetail = useCallback(async (sessionId: number) => {
    setLoadingDetail(true);
    try {
      const res = await apiRequest<{ session: ResearchSession; hypotheses: ResearchHypothesis[] }>(
        `/api/research/sessions/${sessionId}`
      );
      setActiveSession(res.session);
      setHypotheses(res.hypotheses);
      if (res.hypotheses.length > 0) {
        setExpandedIds({ [res.hypotheses[0].id]: true });
      }
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const loadInitial = useCallback(async () => {
    setLoadingList(true);
    try {
      const [presetRes, sessionRes] = await Promise.all([
        apiRequest<{ presets: ResearchScopePreset[] }>('/api/research/presets'),
        apiRequest<{ sessions: ResearchSession[] }>('/api/research/sessions'),
      ]);
      setPresets(presetRes.presets);
      setSessions(sessionRes.sessions);
      if (sessionRes.sessions.length > 0) {
        await loadSessionDetail(sessionRes.sessions[0].id);
      }
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Failed to load deep research workspace.');
    } finally {
      setLoadingList(false);
    }
  }, [loadSessionDetail]);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  const handleRunResearch = async () => {
    setRunning(true);
    setRunError(null);
    setRunNote(null);
    try {
      const res = await apiRequest<{
        session: ResearchSession;
        hypotheses: ResearchHypothesis[];
        llmStatus: string;
        errorNote: string | null;
      }>('/api/research/run', {
        method: 'POST',
        body: JSON.stringify({
          codebase_scope: codebaseScope.trim(),
          scan_id: selectedScanId ? Number(selectedScanId) : null,
          target_id: selectedTargetId ? Number(selectedTargetId) : null,
          enable_osv_lookup: enableOsvLookup,
          enable_benign_local_http: enableBenignLocalHttp,
          enable_ai_reasoning: enableAiReasoning,
        }),
      });
      setActiveSession(res.session);
      setHypotheses(res.hypotheses);
      if (res.hypotheses.length > 0) {
        setExpandedIds({ [res.hypotheses[0].id]: true });
      }
      if (res.errorNote) {
        setRunNote(res.errorNote);
      }
      const listRes = await apiRequest<{ sessions: ResearchSession[] }>('/api/research/sessions');
      setSessions(listRes.sessions);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Deep research execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleRevisitHypothesis = async (hypId: number) => {
    if (!activeSession) return;
    const note = (revisitNotes[hypId] || '').trim();
    if (!note) return;
    setRevisitingId(hypId);
    setRunError(null);
    try {
      const res = await apiRequest<{ hypothesis: ResearchHypothesis }>(
        `/api/research/sessions/${activeSession.id}/hypotheses/${hypId}/revisit`,
        {
          method: 'POST',
          body: JSON.stringify({ evidence_note: note }),
        }
      );
      setHypotheses((prev) => prev.map((h) => (h.id === hypId ? res.hypothesis : h)));
      setRevisitNotes((prev) => ({ ...prev, [hypId]: '' }));
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Failed to revisit hypothesis.');
    } finally {
      setRevisitingId(null);
    }
  };

  const toggleExpanded = (id: number) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const softwareInventory = useMemo(
    () => parseJson<ResearchSoftwareComponent[]>(activeSession?.software_inventory_json, []),
    [activeSession]
  );
  const dependencyAnalysis = useMemo(
    () => parseJson<ResearchDependencyRecord[]>(activeSession?.dependency_analysis_json, []),
    [activeSession]
  );
  const sensitiveComponents = useMemo(
    () => parseJson<SecuritySensitiveComponent[]>(activeSession?.sensitive_components_json, []),
    [activeSession]
  );
  const advisories = useMemo(
    () => parseJson<ResearchAdvisoryCorrelation[]>(activeSession?.advisory_correlations_json, []),
    [activeSession]
  );
  const rejectedAdvisories = useMemo(
    () => parseJson<ResearchAdvisoryCorrelation[]>(activeSession?.rejected_advisories_json, []),
    [activeSession]
  );
  const crossCorrelations = useMemo(
    () => parseJson<ResearchCrossCorrelation[]>(activeSession?.cross_correlations_json, []),
    [activeSession]
  );
  const rejectedFps = useMemo(
    () =>
      parseJson<Array<{ file_path?: string; file?: string; line?: number; pattern?: string; reason?: string }>>(
        activeSession?.rejected_false_positives_json,
        []
      ),
    [activeSession]
  );
  const safeValSummary = useMemo(
    () => parseJson<Record<string, unknown>>(activeSession?.safe_validation_summary_json, {}),
    [activeSession]
  );
  const qcSummary = useMemo(
    () => parseJson<Record<string, unknown>>(activeSession?.quality_control_summary_json, {}),
    [activeSession]
  );
  const uncertainties = useMemo(
    () => parseJson<string[]>(activeSession?.remaining_uncertainties_json, []),
    [activeSession]
  );

  const statusCounts = useMemo(() => {
    const counts: Record<Phase4QualityStatus, number> = {
      CONFIRMED: 0,
      POTENTIAL: 0,
      NEEDS_MANUAL_REVIEW: 0,
      OBSERVATION: 0,
      INFORMATIONAL: 0,
      NOT_TESTED: 0,
    };
    for (const h of hypotheses) {
      counts[h.validation_status] = (counts[h.validation_status] || 0) + 1;
    }
    return counts;
  }, [hypotheses]);

  const filteredHypotheses = useMemo(() => {
    if (statusFilter === 'ALL') return hypotheses;
    return hypotheses.filter((h) => h.validation_status === statusFilter);
  }, [hypotheses, statusFilter]);

  return (
    <div className="space-y-6">
      {/* Launch & Scope Configuration Panel */}
      <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Microscope className="w-4 h-4 text-cyan-400" />
              <h2 className="font-display text-base font-semibold text-slate-100">
                Phase 4 · AI Deep Vulnerability Research & Root-Cause Engine
              </h2>
            </div>
            <p className="text-xs text-slate-400 max-w-3xl">
              10-level AST &amp; dependency audit, NVD/GHSA/OSV advisory range evaluation, safe non-destructive verification,
              research memory tracking, and independent quality-control gating.
            </p>
          </div>

          {activeSession && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  void downloadAuthorizedFile(
                    `/api/research/sessions/${activeSession.id}/report/pdf`,
                    `aegisvapt-phase4-research-${activeSession.id}.pdf`
                  )
                }
                className="px-3 py-1.5 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 rounded text-xs text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <FileDown className="w-3.5 h-3.5" />
                <span>Export Phase 4 PDF</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadAuthorizedFile(
                    `/api/research/sessions/${activeSession.id}/report/json`,
                    `aegisvapt-phase4-research-${activeSession.id}.json`
                  )
                }
                className="px-3 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <FileDown className="w-3.5 h-3.5" />
                <span>Export JSON</span>
              </button>
            </div>
          )}
        </div>

        {/* Presets & Scope Form */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          <div>
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Authorized Scope Preset</label>
            <select
              value={presets.some((p) => p.codebase_scope === codebaseScope) ? codebaseScope : '__custom__'}
              onChange={(e) => {
                if (e.target.value !== '__custom__') {
                  setCodebaseScope(e.target.value);
                }
              }}
              className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.codebase_scope}>
                  {p.label}
                </option>
              ))}
              <option value="__custom__">Custom Workspace Path</option>
            </select>
          </div>

          <div>
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Relative Codebase Path</label>
            <input
              type="text"
              value={codebaseScope}
              onChange={(e) => setCodebaseScope(e.target.value)}
              placeholder="e.g. server/labRoutes.ts or backend"
              className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-slate-200"
            />
          </div>

          <div>
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Link Completed Scan (Optional)</label>
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono"
            >
              <option value="">Standalone Source Audit</option>
              {completedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} · {s.target_name} ({s.scan_profile})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[11px] font-medium text-slate-400 mb-1">Link Target Context (Optional)</label>
            <select
              value={selectedTargetId}
              onChange={(e) => setSelectedTargetId(e.target.value)}
              className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              <option value="">Auto from Scan / None</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.environment})
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-1 border-t border-slate-800/80">
          <div className="flex flex-wrap items-center gap-5 text-xs text-slate-300">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enableAiReasoning}
                onChange={(e) => setEnableAiReasoning(e.target.checked)}
                className="accent-cyan-400"
              />
              <span>Gemini Root-Cause Synthesis</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enableOsvLookup}
                onChange={(e) => setEnableOsvLookup(e.target.checked)}
                className="accent-cyan-400"
              />
              <span>Live OSV.dev Advisory Lookup</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={enableBenignLocalHttp}
                onChange={(e) => setEnableBenignLocalHttp(e.target.checked)}
                className="accent-cyan-400"
              />
              <span>Benign Local /lab Reflection Check</span>
            </label>
          </div>

          <div className="flex items-center gap-3">
            {sessions.length > 0 && (
              <div className="flex items-center gap-2">
                <History className="w-3.5 h-3.5 text-slate-400" />
                <select
                  value={activeSession?.id || ''}
                  onChange={(e) => {
                    const id = Number(e.target.value);
                    if (id) void loadSessionDetail(id);
                  }}
                  className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-slate-200"
                >
                  {sessions.map((sess) => (
                    <option key={sess.id} value={sess.id}>
                      Session #{sess.id} · {sess.codebase_scope} ({sess.hypothesis_count ?? 0} hyps)
                    </option>
                  ))}
                </select>
              </div>
            )}

            {canEdit && (
              <button
                type="button"
                disabled={running || !codebaseScope.trim()}
                onClick={() => void handleRunResearch()}
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
              >
                {running ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FlaskConical className="w-3.5 h-3.5" />}
                <span>{running ? 'Researching Codebase...' : 'Run Deep Research'}</span>
              </button>
            )}
          </div>
        </div>

        {runError && (
          <div className="px-4 py-2.5 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
            {runError}
          </div>
        )}
        {runNote && (
          <div className="px-4 py-2.5 bg-amber-950/40 border border-amber-800/60 rounded text-xs text-amber-200">
            {runNote}
          </div>
        )}
      </div>

      {/* Active Session Display */}
      {loadingList || loadingDetail ? (
        <div className="p-10 bg-[#0D1424] border border-slate-800 rounded-md flex items-center justify-center gap-2 text-xs text-slate-400">
          <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
          <span>Loading research session telemetry...</span>
        </div>
      ) : !activeSession ? (
        <div className="p-10 bg-[#0D1424] border border-slate-800 rounded-md text-center space-y-2">
          <div className="text-sm font-medium text-slate-200">No Deep Research Sessions Recorded</div>
          <div className="text-xs text-slate-400">
            Select an authorized scope above and launch a Phase 4 analysis to generate evidence-backed hypotheses, CVE correlations, and a 13-section report.
          </div>
        </div>
      ) : (
        <>
          {/* KPI & Quality-Control Telemetry Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">CONFIRMED</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-emerald-400">
                {statusCounts.CONFIRMED}
              </div>
              <div className="text-[11px] text-slate-500">Strict evidence verified</div>
            </div>
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">POTENTIAL</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-amber-300">
                {statusCounts.POTENTIAL}
              </div>
              <div className="text-[11px] text-slate-500">Unconfirmed runtime path</div>
            </div>
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">MANUAL REVIEW</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-cyan-300">
                {statusCounts.NEEDS_MANUAL_REVIEW}
              </div>
              <div className="text-[11px] text-slate-500">Requires human validation</div>
            </div>
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">MATCHED CVES</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-orange-300">
                {advisories.length}
              </div>
              <div className="text-[11px] text-slate-500 tabular-nums">
                {rejectedAdvisories.length} patched/rejected
              </div>
            </div>
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">SUPPRESSED FPS</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-200">
                {rejectedFps.length}
              </div>
              <div className="text-[11px] text-slate-500">Safe counterfactuals</div>
            </div>
            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-400">QC DOWNGRADES</div>
              <div className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-100">
                {String(qcSummary.downgraded_count ?? 0)}
              </div>
              <div className="text-[11px] text-slate-500 font-mono">
                AI: {activeSession.llm_status.toUpperCase()}
              </div>
            </div>
          </div>

          {/* Executive Summary Card */}
          <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-display font-semibold text-slate-100">
                Executive Research Summary · Session #{activeSession.id}
              </span>
              <span className="font-mono text-slate-400">
                Scope: {activeSession.codebase_scope} · Components: {sensitiveComponents.length} · Deps: {dependencyAnalysis.length}
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap">
              {activeSession.executive_summary || 'Deterministic Phase 4 deep research complete.'}
            </p>
          </div>

          {/* Sub-Navigation Tabs */}
          <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
            <button
              type="button"
              onClick={() => setSubTab('hypotheses')}
              className={`px-3.5 py-1.5 rounded text-xs font-medium cursor-pointer whitespace-nowrap ${
                subTab === 'hypotheses'
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              Hypotheses &amp; Root Cause ({hypotheses.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('inventory')}
              className={`px-3.5 py-1.5 rounded text-xs font-medium cursor-pointer whitespace-nowrap ${
                subTab === 'inventory'
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              Software, Deps &amp; CVEs ({advisories.length + rejectedAdvisories.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab('correlations')}
              className={`px-3.5 py-1.5 rounded text-xs font-medium cursor-pointer whitespace-nowrap ${
                subTab === 'correlations'
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              Correlations, Safe Checks &amp; Uncertainties ({crossCorrelations.length + rejectedFps.length})
            </button>
          </div>

          {/* Sub-Tab 1: Hypotheses & 9-Field Root Cause */}
          {subTab === 'hypotheses' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {(['ALL', 'CONFIRMED', 'POTENTIAL', 'NEEDS_MANUAL_REVIEW', 'OBSERVATION', 'INFORMATIONAL', 'NOT_TESTED'] as const).map(
                  (st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => setStatusFilter(st)}
                      className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer whitespace-nowrap ${
                        statusFilter === st
                          ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                          : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {st}
                    </button>
                  )
                )}
              </div>

              {filteredHypotheses.length === 0 ? (
                <div className="p-8 bg-[#0D1424] border border-slate-800 rounded-md text-center text-xs text-slate-500">
                  No hypotheses match the selected quality-control filter.
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredHypotheses.map((h) => {
                    const isOpen = Boolean(expandedIds[h.id]);
                    const rc = parseJson<Partial<RootCauseBreakdown>>(h.root_cause_json, {});
                    const supporting = parseJson<string[]>(h.supporting_evidence_json, []);
                    const contradicting = parseJson<string[]>(h.contradicting_evidence_json, []);
                    const steps = parseJson<string[]>(h.analysis_steps_json, []);
                    const cves = parseJson<string[]>(h.related_cve_ids_json, []);
                    const safeVal = parseJson<SafeValidationResult | null>(h.safe_validation_json, null);
                    const qc = parseJson<QualityControlVerdict | null>(h.quality_control_json, null);

                    return (
                      <div key={h.id} className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                        <button
                          type="button"
                          onClick={() => toggleExpanded(h.id)}
                          className="w-full px-5 py-4 text-left flex flex-wrap items-center justify-between gap-3 hover:bg-[#111A2E] cursor-pointer"
                        >
                          <div className="flex items-start gap-3 min-w-0">
                            {isOpen ? (
                              <ChevronDown className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                            ) : (
                              <ChevronRight className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                            )}
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-xs text-cyan-400">{h.finding_uid}</span>
                                <span className="font-medium text-sm text-slate-100">{h.title}</span>
                              </div>
                              <div className="text-[11px] font-mono text-slate-400 truncate">
                                {h.affected_component}
                                {h.file_path ? ` · ${h.file_path}:${h.line_start ?? '?'}` : ''}
                                {cves.length > 0 ? ` · CVEs: ${cves.join(', ')}` : ''}
                                {h.revisit_count > 0 ? ` · Revisited ${h.revisit_count}x` : ''}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2.5 shrink-0">
                            <SeverityIndicator severity={h.severity} />
                            <span className="text-[11px] font-mono text-slate-400">
                              CONF: {h.confidence}
                            </span>
                            <span
                              className={`px-2 py-0.5 text-[11px] font-mono border rounded ${
                                QUALITY_STATUS_STYLE[h.validation_status]
                              }`}
                            >
                              {h.validation_status}
                            </span>
                          </div>
                        </button>

                        {isOpen && (
                          <div className="px-5 pb-5 pt-2 border-t border-slate-800/80 space-y-5 bg-[#090F1C]">
                            {/* Suspicious Behavior & Code Evidence */}
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                              <div className="space-y-2">
                                <div className="text-[11px] font-mono uppercase text-slate-400">
                                  Observed Pattern &amp; Security Impact
                                </div>
                                <p className="text-xs text-slate-200 leading-relaxed">{h.suspicious_behavior}</p>
                                <p className="text-xs text-slate-400 leading-relaxed">
                                  <span className="text-slate-300 font-medium">Impact:</span> {h.security_impact}
                                </p>
                                <p className="text-xs text-emerald-300/90 leading-relaxed">
                                  <span className="font-medium">Remediation:</span> {h.remediation}
                                </p>
                              </div>

                              <div className="space-y-1.5">
                                <div className="text-[11px] font-mono uppercase text-slate-400">
                                  Code Evidence {h.file_path ? `(${h.file_path}:${h.line_start}-${h.line_end})` : '(Dependency / Manifest)'}
                                </div>
                                <pre className="p-3 bg-[#050811] border border-slate-800 rounded text-[11px] font-mono text-cyan-200 overflow-x-auto whitespace-pre-wrap">
                                  {h.code_evidence || 'No inline source snippet (manifest/configuration hypothesis).'}
                                </pre>
                              </div>
                            </div>

                            {/* 9-Dimension Root-Cause Breakdown */}
                            <div className="p-4 bg-[#0D1424] border border-slate-800 rounded space-y-3">
                              <div className="text-[11px] font-mono uppercase text-cyan-400">
                                9-Dimension Root-Cause Analysis
                              </div>
                              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                                <div>
                                  <div className="text-slate-400 text-[11px]">Involved Component</div>
                                  <div className="text-slate-200 mt-0.5">{rc.involved_component || h.affected_component}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Violated Security Assumption</div>
                                  <div className="text-slate-200 mt-0.5">{rc.security_assumption || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Influencing Input / State</div>
                                  <div className="text-slate-200 mt-0.5">{rc.influencing_input_or_state || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Missing Protection</div>
                                  <div className="text-slate-200 mt-0.5">{rc.missing_validation_or_protection || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Expected Secure Behavior</div>
                                  <div className="text-slate-200 mt-0.5">{rc.expected_behavior || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Divergent Evidence</div>
                                  <div className="text-slate-200 mt-0.5">{rc.divergent_evidence || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Required Conditions</div>
                                  <div className="text-slate-200 mt-0.5">{rc.required_conditions || '—'}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Potential Impact</div>
                                  <div className="text-slate-200 mt-0.5">{rc.potential_impact || h.security_impact}</div>
                                </div>
                                <div>
                                  <div className="text-slate-400 text-[11px]">Remaining Uncertainties</div>
                                  <div className="text-amber-200/90 mt-0.5">{rc.remaining_uncertainties || '—'}</div>
                                </div>
                              </div>
                            </div>

                            {/* Research Memory: Supporting / Contradicting / Steps / QC */}
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                              <div className="p-4 bg-[#0D1424] border border-slate-800 rounded space-y-2">
                                <div className="text-[11px] font-mono uppercase text-slate-400">
                                  Research Memory · Evidence &amp; Reasoning Steps
                                </div>
                                <div>
                                  <div className="text-emerald-400 font-medium mb-1">Supporting Evidence ({supporting.length})</div>
                                  <ul className="space-y-1 text-slate-300 list-disc pl-4">
                                    {supporting.map((item, idx) => (
                                      <li key={idx}>{item}</li>
                                    ))}
                                  </ul>
                                </div>
                                {contradicting.length > 0 && (
                                  <div className="pt-1">
                                    <div className="text-amber-300 font-medium mb-1">Contradicting / Mitigating Factors ({contradicting.length})</div>
                                    <ul className="space-y-1 text-slate-300 list-disc pl-4">
                                      {contradicting.map((item, idx) => (
                                        <li key={idx}>{item}</li>
                                      ))}
                                    </ul>
                                  </div>
                                )}
                                <div className="pt-1">
                                  <div className="text-slate-400 font-medium mb-1">Analysis Trail</div>
                                  <ol className="space-y-1 text-slate-400 list-decimal pl-4 font-mono text-[11px]">
                                    {steps.map((step, idx) => (
                                      <li key={idx}>{step}</li>
                                    ))}
                                  </ol>
                                </div>
                              </div>

                              <div className="p-4 bg-[#0D1424] border border-slate-800 rounded space-y-3">
                                <div className="flex items-center justify-between">
                                  <div className="text-[11px] font-mono uppercase text-slate-400">
                                    Safe Validation &amp; Quality Control Gate
                                  </div>
                                  {qc && (
                                    <span className={`text-[11px] font-mono ${qc.passed ? 'text-emerald-400' : 'text-amber-300'}`}>
                                      QC: {qc.passed ? 'VERIFIED' : 'DOWNGRADED'} ({qc.original_status} → {qc.enforced_status})
                                    </span>
                                  )}
                                </div>

                                {safeVal && (
                                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                                    <div className="font-mono text-[11px] text-cyan-300">
                                      Method: {safeVal.method} · Outcome: {safeVal.outcome}
                                    </div>
                                    <div className="text-slate-300">{safeVal.details}</div>
                                    <div className="text-[11px] text-slate-500">{safeVal.non_destructive_guarantee}</div>
                                  </div>
                                )}

                                {qc?.downgrade_reason && (
                                  <div className="p-2.5 bg-amber-950/40 border border-amber-800/60 rounded text-amber-200">
                                    <span className="font-semibold">QC Downgrade Note:</span> {qc.downgrade_reason}
                                  </div>
                                )}
                                {qc?.hallucination_flags && qc.hallucination_flags.length > 0 && (
                                  <div className="p-2.5 bg-red-950/40 border border-red-800/60 rounded text-red-200">
                                    <span className="font-semibold">QC Hallucination Guards Triggered:</span>{' '}
                                    {qc.hallucination_flags.join('; ')}
                                  </div>
                                )}

                                <div className="text-slate-300">
                                  <span className="text-slate-400 font-medium">Final Conclusion:</span> {h.final_conclusion}
                                </div>

                                {/* Hypothesis Revisit Control */}
                                {canEdit && (
                                  <div className="pt-2 border-t border-slate-800 space-y-2">
                                    <label className="block text-[11px] font-mono text-slate-400">
                                      Revisit Hypothesis with New Evidence / Mitigation Note
                                    </label>
                                    <div className="flex gap-2">
                                      <input
                                        type="text"
                                        value={revisitNotes[h.id] || ''}
                                        onChange={(e) =>
                                          setRevisitNotes((prev) => ({ ...prev, [h.id]: e.target.value }))
                                        }
                                        placeholder="e.g. Verified upstream strict schema validation or WAF rule mitigates input..."
                                        className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
                                      />
                                      <button
                                        type="button"
                                        disabled={revisitingId === h.id || !(revisitNotes[h.id] || '').trim()}
                                        onClick={() => void handleRevisitHypothesis(h.id)}
                                        className="px-3 py-1.5 bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-40 border border-cyan-500/40 rounded text-xs text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                                      >
                                        {revisitingId === h.id ? (
                                          <Loader2 className="w-3 h-3 animate-spin" />
                                        ) : (
                                          <RefreshCw className="w-3 h-3" />
                                        )}
                                        <span>Revisit</span>
                                      </button>
                                    </div>
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Sub-Tab 2: Software, Dependencies & CVE Correlations */}
          {subTab === 'inventory' && (
            <div className="space-y-6">
              {/* Matched CVE Correlations */}
              <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-orange-400" />
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Known CVE &amp; Security Advisory Matches ({advisories.length})
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    Version match separated from exploitability confirmation
                  </span>
                </div>
                {advisories.length === 0 ? (
                  <div className="p-6 text-xs text-slate-500">No vulnerable dependency version ranges matched in this scope.</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 bg-[#0A101D] text-[11px] text-slate-400">
                          <th className="py-2.5 px-4">CVE ID</th>
                          <th className="py-2.5 px-4">Product · Version</th>
                          <th className="py-2.5 px-4">Affected Range → Fixed</th>
                          <th className="py-2.5 px-4">Source · Date</th>
                          <th className="py-2.5 px-4">Match Status · Confidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {advisories.map((adv, idx) => (
                          <tr key={`${adv.cve_id}-${idx}`} className="hover:bg-[#111A2E]">
                            <td className="py-3 px-4 font-mono text-orange-300 whitespace-nowrap">{adv.cve_id}</td>
                            <td className="py-3 px-4">
                              <div className="font-medium text-slate-100">
                                {adv.affected_product} ({adv.ecosystem})
                              </div>
                              <div className="text-[11px] font-mono text-slate-400">
                                Installed: {adv.installed_version || 'unknown'}
                              </div>
                              <div className="text-[11px] text-slate-400 mt-0.5">{adv.summary}</div>
                            </td>
                            <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                              {adv.affected_version_range} → {adv.fixed_version || 'N/A'}
                            </td>
                            <td className="py-3 px-4 text-slate-400">
                              <div>{adv.advisory_source}</div>
                              <div className="font-mono text-[11px]">{adv.publication_date}</div>
                            </td>
                            <td className="py-3 px-4">
                              <div className="font-mono text-[11px] text-amber-300">{adv.match_status}</div>
                              <div className="font-mono text-[11px] text-slate-400">
                                Confidence: {adv.match_confidence}
                              </div>
                              {adv.backport_note && (
                                <div className="text-[11px] text-cyan-300/80 mt-0.5">{adv.backport_note}</div>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Rejected / Patched Advisories */}
              {rejectedAdvisories.length > 0 && (
                <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Rejected / Non-Affected Advisories ({rejectedAdvisories.length})
                    </h3>
                  </div>
                  <div className="divide-y divide-slate-800/70">
                    {rejectedAdvisories.map((r, idx) => (
                      <div key={`${r.cve_id}-${idx}`} className="px-5 py-3 text-xs flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-mono text-emerald-400">{r.cve_id}</span>{' '}
                          <span className="text-slate-200 font-medium">
                            {r.affected_product} {r.installed_version || '(version unknown)'}
                          </span>
                          <span className="text-slate-400"> — {r.rejected_reason || r.match_status}</span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-400">{r.match_status}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Software Inventory & Dependencies */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
                    <Package className="w-4 h-4 text-cyan-400" />
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Software &amp; Framework Inventory ({softwareInventory.length})
                    </h3>
                  </div>
                  <div className="divide-y divide-slate-800/70 max-h-96 overflow-y-auto">
                    {softwareInventory.length === 0 ? (
                      <div className="p-5 text-xs text-slate-500">No software components detected.</div>
                    ) : (
                      softwareInventory.map((sw, idx) => (
                        <div key={idx} className="px-5 py-3 text-xs space-y-0.5">
                          <div className="flex items-center justify-between">
                            <span className="font-medium text-slate-100">
                              {sw.name} {sw.version ? `(${sw.version})` : ''}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400">
                              {sw.language_or_runtime} · {sw.confidence}
                            </span>
                          </div>
                          <div className="text-slate-400">{sw.purpose}</div>
                          <div className="font-mono text-[11px] text-slate-500">Source: {sw.detection_source}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800">
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Dependency Manifest Records ({dependencyAnalysis.length})
                    </h3>
                  </div>
                  <div className="divide-y divide-slate-800/70 max-h-96 overflow-y-auto">
                    {dependencyAnalysis.length === 0 ? (
                      <div className="p-5 text-xs text-slate-500">No manifest dependencies found in scope.</div>
                    ) : (
                      dependencyAnalysis.map((d, idx) => (
                        <div key={idx} className="px-5 py-3 text-xs flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="font-medium text-slate-100">
                              {d.name} <span className="font-mono text-cyan-300">{d.declared_spec}</span>
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {d.manifest_file}
                              {d.line_number ? `:${d.line_number}` : ''} · {d.ecosystem}
                            </div>
                            {d.backport_or_build_note && (
                              <div className="text-[11px] text-amber-300">{d.backport_or_build_note}</div>
                            )}
                          </div>
                          <span className="font-mono text-[11px] text-slate-400">
                            {d.resolved_version || 'unpinned'}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Sub-Tab 3: Cross-Source Correlations, Suppressed Safe Counterfactuals & Uncertainties */}
          {subTab === 'correlations' && (
            <div className="space-y-6">
              {/* Cross-Source Correlations */}
              <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
                  <GitBranch className="w-4 h-4 text-cyan-400" />
                  <h3 className="font-display text-sm font-semibold text-slate-100">
                    Cross-Source Correlations ({crossCorrelations.length})
                  </h3>
                </div>
                {crossCorrelations.length === 0 ? (
                  <div className="p-5 text-xs text-slate-500">No cross-source correlations formed for this scope.</div>
                ) : (
                  <div className="divide-y divide-slate-800/70">
                    {crossCorrelations.map((c, idx) => (
                      <div key={idx} className="p-5 text-xs space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">{c.title}</span>
                          <span className="font-mono text-[11px] text-cyan-300">
                            Linked: {c.linked_hypothesis_ids.join(', ')}
                          </span>
                        </div>
                        <p className="text-slate-300">{c.explanation}</p>
                        <div className="text-slate-400">
                          <span className="text-slate-300 font-medium">Shared Root Cause:</span> {c.shared_root_cause}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Suppressed False Positives & Safe Validation */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <h3 className="font-display text-sm font-semibold text-slate-100">
                      Verified Protected Patterns / Rejected False Positives ({rejectedFps.length})
                    </h3>
                  </div>
                  <div className="divide-y divide-slate-800/70">
                    {rejectedFps.length === 0 ? (
                      <div className="p-5 text-xs text-slate-500">No suppressed counterfactual patterns recorded.</div>
                    ) : (
                      rejectedFps.map((fp, idx) => (
                        <div key={idx} className="px-5 py-3 text-xs space-y-0.5">
                          <div className="font-mono text-emerald-300">
                            {fp.file_path || fp.file}:{fp.line ?? '?'} · {fp.pattern || 'Protected Sink'}
                          </div>
                          <div className="text-slate-400">{fp.reason}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                <div className="bg-[#0D1424] border border-slate-800 rounded-md p-5 space-y-4">
                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-100 mb-2">
                      Safe Validation &amp; Quality-Control Guarantees
                    </h3>
                    <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-300 space-y-1 font-mono">
                      <div>Policy: {String(safeValSummary.policy || 'Non-destructive only (no RCE/exploit/memory extraction)')}</div>
                      <div>Checks Executed: {String(safeValSummary.total_checks_executed ?? 0)}</div>
                      <div>QC Gate Passed: {String(qcSummary.passed_count ?? 0)} · Downgraded: {String(qcSummary.downgraded_count ?? 0)}</div>
                    </div>
                  </div>

                  <div>
                    <h3 className="font-display text-sm font-semibold text-slate-100 mb-2">
                      Remaining Uncertainties &amp; Manual Review Scope ({uncertainties.length})
                    </h3>
                    {uncertainties.length === 0 ? (
                      <div className="text-xs text-slate-500">No remaining uncertainties recorded.</div>
                    ) : (
                      <ul className="space-y-1.5 text-xs text-amber-200/90 list-disc pl-4">
                        {uncertainties.map((u, idx) => (
                          <li key={idx}>{u}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
