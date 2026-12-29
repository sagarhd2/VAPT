import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Search,
  Sparkles,
  Loader2,
  CheckCircle,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  ShieldCheck,
  ShieldAlert,
  ExternalLink,
} from 'lucide-react';
import { apiRequest } from '../api';
import type {
  AiFindingAnalysis,
  Confidence,
  Finding,
  KnowledgeSourceAttribution,
  Phase6VerificationStatus,
  RemediationStatus,
  Severity,
  Target,
  ValidationStatus,
} from '../types';
import {
  ConfidenceLabel,
  FindingKindLabel,
  Phase6VerificationLabel,
  PriorityTag,
  RemediationLabel,
  SeverityIndicator,
  normalizeToPhase6Status,
} from './SeverityTag';

interface FindingsViewProps {
  targets: Target[];
  initialSeverityFilter?: Severity | 'ALL';
  initialScanIdFilter?: number | 'ALL';
  initialValidationFilter?: ValidationStatus | 'ALL';
  canEdit: boolean;
  onChanged: () => Promise<void>;
}

const SEVERITY_TABS: Array<{ key: Severity | 'ALL'; label: string }> = [
  { key: 'ALL', label: 'All' },
  { key: 'CRITICAL', label: 'Critical' },
  { key: 'HIGH', label: 'High' },
  { key: 'MEDIUM', label: 'Medium' },
  { key: 'LOW', label: 'Low' },
  { key: 'INFO', label: 'Informational' },
];

const PHASE6_STATUS_TABS: Array<{ key: Phase6VerificationStatus | 'ALL'; label: string }> = [
  { key: 'ALL', label: 'All Statuses' },
  { key: 'CONFIRMED', label: 'Confirmed' },
  { key: 'POTENTIAL', label: 'Potential' },
  { key: 'UNVERIFIED', label: 'Unverified' },
  { key: 'FALSE_POSITIVE', label: 'False Positive' },
  { key: 'INFORMATIONAL', label: 'Informational' },
  { key: 'NOT_TESTED', label: 'Not Tested' },
];

function mapInitialValidationToPhase6(val?: ValidationStatus | 'ALL'): Phase6VerificationStatus | 'ALL' {
  if (!val || val === 'ALL') return 'ALL';
  if (val === 'NEEDS_MANUAL_REVIEW') return 'UNVERIFIED';
  if (val === 'CONFIRMED' || val === 'POTENTIAL' || val === 'NOT_TESTED') return val;
  return 'ALL';
}

export function FindingsView({
  targets,
  initialSeverityFilter = 'ALL',
  initialScanIdFilter = 'ALL',
  initialValidationFilter = 'ALL',
  canEdit,
  onChanged,
}: FindingsViewProps) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<Severity | 'ALL'>(initialSeverityFilter);
  const [phase6Filter, setPhase6Filter] = useState<Phase6VerificationStatus | 'ALL'>(
    mapInitialValidationToPhase6(initialValidationFilter)
  );
  const [confidenceFilter, setConfidenceFilter] = useState<Confidence | 'ALL'>('ALL');
  const [remediationFilter, setRemediationFilter] = useState<RemediationStatus | 'ALL'>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [cveFilter, setCveFilter] = useState<string>('ALL');
  const [targetFilter, setTargetFilter] = useState<string>('ALL');
  const [scanIdFilter, setScanIdFilter] = useState<number | 'ALL'>(initialScanIdFilter);
  const [sortBy, setSortBy] = useState<
    'priority' | 'severity' | 'cvss' | 'confidence' | 'validation_status' | 'affected_component' | 'title' | 'scanner_module' | 'created_at'
  >('priority');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  useEffect(() => {
    setSeverity(initialSeverityFilter);
    setPage(1);
  }, [initialSeverityFilter]);

  useEffect(() => {
    setScanIdFilter(initialScanIdFilter);
    setPage(1);
  }, [initialScanIdFilter]);

  useEffect(() => {
    setPhase6Filter(mapInitialValidationToPhase6(initialValidationFilter));
    setPage(1);
  }, [initialValidationFilter]);

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const params = new URLSearchParams();
      params.set('page', String(page));
      params.set('limit', '35');
      params.set('sort_by', sortBy);
      params.set('sort_dir', sortDir);
      if (severity !== 'ALL') params.set('severity', severity);
      if (phase6Filter !== 'ALL') params.set('phase6_status', phase6Filter);
      if (confidenceFilter !== 'ALL') params.set('confidence', confidenceFilter);
      if (remediationFilter !== 'ALL') params.set('remediation_status', remediationFilter);
      if (categoryFilter !== 'ALL') params.set('category', categoryFilter);
      if (cveFilter !== 'ALL') params.set('cve', cveFilter);
      if (targetFilter !== 'ALL') params.set('target_id', targetFilter);
      if (scanIdFilter !== 'ALL') params.set('scan_id', String(scanIdFilter));
      if (search.trim()) params.set('search', search.trim());

      const res = await apiRequest<{
        findings: Finding[];
        total?: number;
        page?: number;
        totalPages?: number;
      }>(`/api/findings?${params.toString()}`);

      const list = Array.isArray(res?.findings) ? res.findings : [];
      setFindings(list);
      setTotal(res?.total ?? list.length);
      setTotalPages(res?.totalPages ?? 1);
      if (list.length > 0 && (!selectedId || !list.some((f) => f.id === selectedId))) {
        setSelectedId(list[0].id);
      } else if (list.length === 0) {
        setSelectedId(null);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load findings.');
      setFindings([]);
    } finally {
      setLoading(false);
    }
  }, [
    page,
    sortBy,
    sortDir,
    severity,
    phase6Filter,
    confidenceFilter,
    remediationFilter,
    categoryFilter,
    cveFilter,
    targetFilter,
    scanIdFilter,
    search,
    selectedId,
  ]);

  useEffect(() => {
    void loadFindings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    page,
    sortBy,
    sortDir,
    severity,
    phase6Filter,
    confidenceFilter,
    remediationFilter,
    categoryFilter,
    cveFilter,
    targetFilter,
    scanIdFilter,
  ]);

  const distinctCategories = useMemo(() => {
    const set = new Set<string>();
    findings.forEach((f) => {
      if (f.category) set.add(f.category);
    });
    if (categoryFilter !== 'ALL') set.add(categoryFilter);
    return Array.from(set).sort();
  }, [findings, categoryFilter]);

  const distinctCves = useMemo(() => {
    const set = new Set<string>();
    findings.forEach((f) => {
      if (f.cve_id) set.add(f.cve_id);
    });
    if (cveFilter !== 'ALL' && cveFilter !== 'HAS_CVE') set.add(cveFilter);
    return Array.from(set).sort();
  }, [findings, cveFilter]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedId) || null,
    [findings, selectedId]
  );

  const parsedAi: AiFindingAnalysis | null = useMemo(() => {
    if (!selectedFinding?.ai_explanation) return null;
    try {
      return JSON.parse(selectedFinding.ai_explanation) as AiFindingAnalysis;
    } catch {
      return null;
    }
  }, [selectedFinding]);

  const corroboratingEngines: string[] = useMemo(() => {
    if (!selectedFinding?.corroborating_engines_json) return [];
    try {
      const parsed = JSON.parse(selectedFinding.corroborating_engines_json);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }, [selectedFinding]);

  const parsedReferences: string[] = useMemo(() => {
    if (!selectedFinding?.references_json) return [];
    try {
      const parsed = JSON.parse(selectedFinding.references_json);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }, [selectedFinding]);

  const knowledgeSources: KnowledgeSourceAttribution[] = useMemo(() => {
    if (parsedAi?.knowledge_sources && parsedAi.knowledge_sources.length > 0) {
      return parsedAi.knowledge_sources;
    }
    if (!selectedFinding?.knowledge_sources_json) return [];
    try {
      const parsed = JSON.parse(selectedFinding.knowledge_sources_json);
      return Array.isArray(parsed) ? (parsed as KnowledgeSourceAttribution[]) : [];
    } catch {
      return [];
    }
  }, [parsedAi, selectedFinding]);

  const handleUpdateFindingState = async (payload: {
    remediation_status?: RemediationStatus;
    phase6_status?: Phase6VerificationStatus;
  }) => {
    if (!selectedFinding) return;
    setUpdatingStatus(true);
    setLoadError(null);
    try {
      const res = await apiRequest<{ finding: Finding }>(`/api/findings/${selectedFinding.id}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      });
      setFindings((prev) => prev.map((f) => (f.id === res.finding.id ? res.finding : f)));
      await onChanged();
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to update finding state.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleGenerateAiExplanation = async () => {
    if (!selectedFinding) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await apiRequest<{ analysis: AiFindingAnalysis; finding: Finding }>(
        `/api/ai/explain-finding/${selectedFinding.id}`,
        { method: 'POST' }
      );
      setFindings((prev) => prev.map((f) => (f.id === res.finding.id ? res.finding : f)));
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Failed to generate AI explanation');
    } finally {
      setAiLoading(false);
    }
  };

  const confirmedCount = findings.filter(
    (f) => normalizeToPhase6Status(f.phase6_status || f.validation_status || f.verification_status) === 'CONFIRMED'
  ).length;
  const potentialCount = findings.filter((f) => {
    const st = normalizeToPhase6Status(f.phase6_status || f.validation_status || f.verification_status);
    return st === 'POTENTIAL' || st === 'UNVERIFIED';
  }).length;
  const cveCount = findings.filter((f) => Boolean(f.cve_id)).length;

  const selectedPhase6 = selectedFinding
    ? normalizeToPhase6Status(selectedFinding.phase6_status || selectedFinding.validation_status || selectedFinding.verification_status)
    : 'POTENTIAL';

  const selectedHost = useMemo(() => {
    if (!selectedFinding) return '—';
    try {
      if (selectedFinding.affected_component.startsWith('http')) {
        return new URL(selectedFinding.affected_component).host;
      }
      if (selectedFinding.target_url) {
        return new URL(selectedFinding.target_url).host;
      }
    } catch {
      // Ignore parse failures
    }
    return selectedFinding.target_name || `Target #${selectedFinding.target_id}`;
  }, [selectedFinding]);

  return (
    <div className="space-y-4">
      {/* Enterprise Multi-Facet Filter Bar */}
      <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md space-y-3">
        {/* Quick Severity Strip + Verification Status Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {SEVERITY_TABS.map((tab) => {
              const active = severity === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => {
                    setSeverity(tab.key);
                    setPage(1);
                  }}
                  className={`px-2.5 py-1 text-xs font-mono rounded border transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-semibold'
                      : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {PHASE6_STATUS_TABS.map((tab) => {
              const active = phase6Filter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => {
                    setPhase6Filter(tab.key);
                    setPage(1);
                  }}
                  className={`px-2.5 py-1 text-[11px] font-mono rounded border transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300 font-semibold'
                      : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Search + Structured Dropdown Filters */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[230px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setPage(1);
                  void loadFindings();
                }
              }}
              placeholder="Search title, CVE, CWE, endpoint, UID, or evidence..."
              className="w-full pl-9 pr-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
            />
          </div>

          <select
            value={confidenceFilter}
            onChange={(e) => {
              setConfidenceFilter(e.target.value as Confidence | 'ALL');
              setPage(1);
            }}
            className="px-2.5 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Confidence</option>
            <option value="VERY_HIGH">Confidence: Very High</option>
            <option value="HIGH">Confidence: High</option>
            <option value="MEDIUM">Confidence: Medium</option>
            <option value="LOW">Confidence: Low</option>
          </select>

          <select
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setPage(1);
            }}
            className="px-2.5 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 max-w-[200px]"
          >
            <option value="ALL">All Categories</option>
            {distinctCategories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>

          <select
            value={cveFilter}
            onChange={(e) => {
              setCveFilter(e.target.value);
              setPage(1);
            }}
            className="px-2.5 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All CVE Filters</option>
            <option value="HAS_CVE">CVE-Mapped Only</option>
            {distinctCves.map((cve) => (
              <option key={cve} value={cve}>
                {cve}
              </option>
            ))}
          </select>

          <select
            value={targetFilter}
            onChange={(e) => {
              setTargetFilter(e.target.value);
              setPage(1);
            }}
            className="px-2.5 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Assets</option>
            {targets.map((t) => (
              <option key={t.id} value={String(t.id)}>
                {t.name}
              </option>
            ))}
          </select>

          <select
            value={remediationFilter}
            onChange={(e) => {
              setRemediationFilter(e.target.value as RemediationStatus | 'ALL');
              setPage(1);
            }}
            className="px-2.5 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Remediation</option>
            <option value="OPEN">Open</option>
            <option value="IN_PROGRESS">In Progress</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          {scanIdFilter !== 'ALL' && (
            <button
              type="button"
              onClick={() => {
                setScanIdFilter('ALL');
                setPage(1);
              }}
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 rounded text-xs text-cyan-300 font-mono cursor-pointer whitespace-nowrap"
            >
              Scan #{scanIdFilter} ×
            </button>
          )}

          <button
            type="button"
            onClick={() => {
              setPage(1);
              void loadFindings();
            }}
            className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap"
          >
            Search
          </button>
        </div>

        {/* Summary & Sort Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/70 text-xs">
          <div className="font-mono text-slate-400 tabular-nums flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>
              Slice: <span className="text-emerald-400 font-semibold">{confirmedCount} Confirmed</span>
            </span>
            <span>·</span>
            <span>
              <span className="text-amber-300">{potentialCount} Potential / Unverified</span>
            </span>
            <span>·</span>
            <span>
              <span className="text-cyan-300">{cveCount} CVE-Mapped</span>
            </span>
            <span>·</span>
            <span>{total} total records</span>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-slate-400">Sort:</span>
            <select
              value={sortBy}
              onChange={(e) => {
                const next = e.target.value as typeof sortBy;
                setSortBy(next);
                setSortDir(next === 'priority' || next === 'severity' ? 'asc' : 'desc');
                setPage(1);
              }}
              className="px-2 py-1 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
            >
              <option value="priority">Remediation Priority (P1–P5)</option>
              <option value="severity">Severity Rank</option>
              <option value="cvss">CVSS Score</option>
              <option value="confidence">Confidence</option>
              <option value="validation_status">Verification Status</option>
              <option value="affected_component">Affected Asset</option>
              <option value="scanner_module">Detection Engine</option>
              <option value="created_at">Timestamp</option>
            </select>
            <button
              type="button"
              onClick={() => {
                setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
                setPage(1);
              }}
              className="px-2 py-1 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-slate-300 inline-flex items-center gap-1 cursor-pointer"
            >
              <ArrowUpDown className="w-3 h-3" />
              <span>{sortDir.toUpperCase()}</span>
            </button>
          </div>
        </div>
      </div>

      {loadError && (
        <div className="px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200 flex items-center justify-between gap-3">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => void loadFindings()}
            className="px-2.5 py-1 bg-red-900/60 hover:bg-red-800/70 rounded text-xs text-red-100 cursor-pointer whitespace-nowrap"
          >
            Retry
          </button>
        </div>
      )}

      {/* Master-Detail Enterprise Findings Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left List */}
        <div className="lg:col-span-5 bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">Vulnerability Register</span>
            <span className="text-xs font-mono tabular-nums text-slate-400">{total} total</span>
          </div>

          {loading ? (
            <div className="p-6 text-center text-xs text-slate-400">Loading findings...</div>
          ) : findings.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No findings match the active filter criteria.
            </div>
          ) : (
            <>
              <div className="divide-y divide-slate-800/80 max-h-[760px] overflow-y-auto">
                {findings.map((f) => {
                  const active = f.id === selectedId;
                  const statusVal = f.phase6_status || f.validation_status || f.verification_status;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => {
                        setSelectedId(f.id);
                        setAiError(null);
                      }}
                      className={`w-full text-left p-4 transition-colors cursor-pointer ${
                        active ? 'bg-[#131F38]' : 'hover:bg-[#111A2E]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <div className="flex items-center gap-2">
                          <SeverityIndicator severity={f.severity} />
                          <PriorityTag rank={f.remediation_priority_rank} />
                          {f.cvss_score !== null && (
                            <span className="text-[11px] font-mono text-slate-300 tabular-nums">
                              {f.cvss_score.toFixed(1)}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 text-[11px] font-mono">
                          <Phase6VerificationLabel status={statusVal} />
                          <span className="text-slate-600">·</span>
                          <ConfidenceLabel confidence={f.confidence} />
                        </div>
                      </div>

                      <div className="text-xs font-semibold text-slate-100 leading-snug mb-1.5">{f.title}</div>

                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                        <span className="truncate">
                          {f.target_name || `Target #${f.target_id}`} · {f.cve_id || f.cwe_id || f.scanner_module}
                          {f.kev_listed ? ' · KEV' : ''}
                        </span>
                        <RemediationLabel status={f.remediation_status} />
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="px-4 py-2.5 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono tabular-nums">
                  Page {page}/{totalPages}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="p-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="p-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 cursor-pointer"
                  >
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </>
          )}
        </div>

        {/* Right Detail Panel: 9-Section (A–I) Detailed Vulnerability Page */}
        <div className="lg:col-span-7 bg-[#0D1424] border border-slate-800 rounded-md p-6">
          {!selectedFinding ? (
            <div className="py-24 text-center text-xs text-slate-500">
              Select a finding from the vulnerability register to inspect evidence, scoring basis, asset context, remediation guidance, and AI analysis.
            </div>
          ) : (
            <div className="space-y-6">
              {/* A. Finding Overview */}
              <section className="space-y-3 pb-4 border-b border-slate-800">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  A · Finding Overview
                </div>
                <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono text-slate-400">
                  <SeverityIndicator severity={selectedFinding.severity} />
                  <PriorityTag rank={selectedFinding.remediation_priority_rank} />
                  <span>·</span>
                  <Phase6VerificationLabel status={selectedPhase6} />
                  <span>·</span>
                  <span>
                    Confidence: <ConfidenceLabel confidence={selectedFinding.confidence} />
                  </span>
                  <span>·</span>
                  <FindingKindLabel kind={selectedFinding.finding_kind} />
                </div>

                <h2 className="font-display text-lg font-semibold text-slate-100 leading-snug">
                  {selectedFinding.title}
                </h2>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1 text-xs">
                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[10px] font-mono uppercase text-slate-500">Finding ID</div>
                    <div className="font-mono text-slate-200 mt-0.5 truncate tabular-nums">
                      {selectedFinding.finding_uid || `F-${selectedFinding.id}`}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[10px] font-mono uppercase text-slate-500">CVSS v3.1 / v4.0</div>
                    <div className="font-mono text-slate-200 mt-0.5 tabular-nums">
                      {selectedFinding.cvss_score !== null ? selectedFinding.cvss_score.toFixed(1) : 'N/A'}
                      {selectedFinding.cvss_v4_score !== null && selectedFinding.cvss_v4_score !== undefined
                        ? ` / ${selectedFinding.cvss_v4_score.toFixed(1)}`
                        : ''}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[10px] font-mono uppercase text-slate-500">CVE / CWE</div>
                    <div className="font-mono text-cyan-300 mt-0.5 truncate">
                      {selectedFinding.cve_id || 'No CVE'} · {selectedFinding.cwe_id || 'N/A'}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[10px] font-mono uppercase text-slate-500">Category / OWASP</div>
                    <div className="font-mono text-slate-200 mt-0.5 truncate">
                      {selectedFinding.owasp_code || selectedFinding.category}
                    </div>
                  </div>
                </div>

                {Boolean(selectedFinding.kev_listed) && (
                  <div className="p-3 bg-red-950/40 border border-red-800/70 rounded flex items-start gap-2.5">
                    <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                    <div className="text-xs">
                      <div className="font-semibold text-red-300">Known Exploited Vulnerability Intelligence</div>
                      <p className="text-red-200/80 mt-0.5">
                        {selectedFinding.kev_notes || 'Listed in CISA KEV catalog. Prioritize patching once version applicability is verified.'}
                      </p>
                    </div>
                  </div>
                )}

                {selectedFinding.severity === 'CRITICAL' && selectedFinding.confidence === 'LOW' && (
                  <div className="p-2.5 bg-amber-950/30 border border-amber-800/60 rounded text-[11px] text-amber-200">
                    Severity &amp; Confidence Separated: Critical severity potential flagged with LOW confidence. Do not treat as confirmed until verified safely.
                  </div>
                )}

                {canEdit && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-400 mr-1">Verification:</span>
                      <button
                        type="button"
                        disabled={updatingStatus}
                        onClick={() => void handleUpdateFindingState({ phase6_status: 'CONFIRMED' })}
                        className={`px-2.5 py-1 text-[11px] font-mono rounded border inline-flex items-center gap-1 cursor-pointer ${
                          selectedPhase6 === 'CONFIRMED'
                            ? 'bg-emerald-500/20 border-emerald-500/60 text-emerald-300'
                            : 'bg-[#070B14] border-slate-800 text-slate-300 hover:border-emerald-700'
                        }`}
                      >
                        <ShieldCheck className="w-3 h-3" />
                        <span>Verify Manually</span>
                      </button>
                      <button
                        type="button"
                        disabled={updatingStatus}
                        onClick={() =>
                          void handleUpdateFindingState({
                            phase6_status: 'FALSE_POSITIVE',
                            remediation_status: 'FALSE_POSITIVE',
                          })
                        }
                        className={`px-2.5 py-1 text-[11px] font-mono rounded border cursor-pointer ${
                          selectedPhase6 === 'FALSE_POSITIVE'
                            ? 'bg-slate-800 border-slate-600 text-slate-200'
                            : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        False Positive
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-400 mr-1">Workflow:</span>
                      {(['OPEN', 'IN_PROGRESS', 'RESOLVED'] as RemediationStatus[]).map((st) => (
                        <button
                          key={st}
                          type="button"
                          disabled={updatingStatus}
                          onClick={() => void handleUpdateFindingState({ remediation_status: st })}
                          className={`px-2.5 py-1 text-[11px] font-mono rounded border cursor-pointer ${
                            selectedFinding.remediation_status === st
                              ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200'
                              : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {st.replace('_', ' ')}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </section>

              {/* B. Affected Asset */}
              <section className="space-y-2">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  B · Affected Asset &amp; Component
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <div className="text-[10px] font-mono uppercase text-slate-500">Host / Asset ID</div>
                    <div className="font-mono text-slate-200 mt-0.5 break-all">
                      {selectedHost} {selectedFinding.asset_id ? `(${selectedFinding.asset_id})` : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] font-mono uppercase text-slate-500">Detection Source / Method</div>
                    <div className="font-mono text-slate-200 mt-0.5">
                      {selectedFinding.detection_source || selectedFinding.scanner_module}
                      {selectedFinding.http_method ? ` · ${selectedFinding.http_method}` : ''}
                      {selectedFinding.parameter ? ` · param:${selectedFinding.parameter}` : ''}
                    </div>
                  </div>
                  <div className="sm:col-span-2">
                    <div className="text-[10px] font-mono uppercase text-slate-500">Endpoint / Affected Service</div>
                    <div className="font-mono text-cyan-300 mt-0.5 break-all">
                      {selectedFinding.affected_component}
                    </div>
                  </div>
                  {selectedFinding.cpe_uri && (
                    <div className="sm:col-span-2">
                      <div className="text-[10px] font-mono uppercase text-slate-500">CPE 2.3 Identifier</div>
                      <div className="font-mono text-slate-300 mt-0.5 break-all">{selectedFinding.cpe_uri}</div>
                    </div>
                  )}
                </div>
              </section>

              {/* C. Simple-English & Technical Explanation */}
              <section className="space-y-2.5">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  C · Simple-English &amp; Technical Explanation
                </div>
                {parsedAi?.simple_english_explanation && (
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1">
                    <div className="text-[10px] font-mono uppercase text-cyan-400">Simple-English Summary</div>
                    <p className="text-xs text-slate-200 leading-relaxed">{parsedAi.simple_english_explanation}</p>
                  </div>
                )}
                <p className="text-xs text-slate-200 leading-relaxed">
                  {selectedFinding.technical_description ||
                    `${selectedFinding.category} condition observed on ${selectedFinding.affected_component}.`}
                </p>
              </section>

              {/* D. Evidence */}
              <section className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                    D · Sanitized Evidence &amp; Verification Proof
                  </div>
                  <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400">
                    {typeof selectedFinding.evidence_completeness_score === 'number' && (
                      <span className="tabular-nums">
                        Completeness: {selectedFinding.evidence_completeness_score}/100
                      </span>
                    )}
                    {selectedFinding.raw_evidence_ref && <span>Ref: {selectedFinding.raw_evidence_ref}</span>}
                  </div>
                </div>

                <pre className="p-3 bg-[#070B14] border border-slate-800 rounded font-mono text-xs text-slate-200 whitespace-pre-wrap break-words">
                  {selectedFinding.evidence}
                </pre>

                {corroboratingEngines.length > 0 && (
                  <div className="text-[11px] font-mono text-slate-300">
                    Corroborating Engines: {corroboratingEngines.join(', ')}
                  </div>
                )}

                {(selectedFinding.expected_behavior || selectedFinding.actual_behavior) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                      <div className="text-[10px] font-mono uppercase text-slate-400 mb-1">Expected Secure Behavior</div>
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {selectedFinding.expected_behavior || 'N/A'}
                      </p>
                    </div>
                    <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                      <div className="text-[10px] font-mono uppercase text-slate-400 mb-1">Actual Observed Behavior</div>
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {selectedFinding.actual_behavior || 'N/A'}
                      </p>
                    </div>
                  </div>
                )}
              </section>

              {/* E. Impact */}
              <section className="space-y-2">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  E · Security &amp; Business Impact
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-300">Technical &amp; Operational Impact</div>
                    <p className="text-xs text-slate-300 leading-relaxed">{selectedFinding.impact}</p>
                    <p className="text-[11px] text-slate-400 leading-relaxed">{selectedFinding.business_impact}</p>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1.5">
                    <div className="text-[11px] font-semibold text-slate-300">CVSS v3.1 &amp; v4.0 Basis</div>
                    {selectedFinding.cvss_score !== null ? (
                      <div className="text-xs font-mono text-slate-200 space-y-1">
                        <div>CVSS v3.1 Base: {selectedFinding.cvss_score}</div>
                        <div className="text-[11px] text-slate-400 break-all">{selectedFinding.cvss_vector}</div>
                        {selectedFinding.cvss_v4_score !== null && selectedFinding.cvss_v4_score !== undefined && (
                          <>
                            <div className="pt-1">CVSS v4.0 Base: {selectedFinding.cvss_v4_score}</div>
                            <div className="text-[11px] text-slate-400 break-all">{selectedFinding.cvss_v4_vector}</div>
                          </>
                        )}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400 leading-relaxed">
                        Unassigned — preliminary or unverified observations do not receive fabricated CVSS vectors.
                      </p>
                    )}
                  </div>
                </div>
              </section>

              {/* F. Root Cause */}
              <section className="space-y-1.5">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  F · Root Cause &amp; Classification Rationale
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1.5">
                  <p className="text-xs text-slate-200 leading-relaxed">
                    {selectedFinding.classification_rationale ||
                      'Classified by deterministic multi-engine verification policy.'}
                  </p>
                </div>
              </section>

              {/* G. Remediation + 11-Point Gemini AI Security Analysis */}
              <section className="space-y-3">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  G · Remediation &amp; AI Engineering Analysis
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded">
                  <div className="text-[11px] font-semibold text-slate-300 mb-1">Recommended Fix</div>
                  <p className="text-xs text-slate-200 leading-relaxed">{selectedFinding.remediation}</p>
                </div>

                <div className="pt-2 border-t border-slate-800/70 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-display text-sm font-semibold text-slate-100 flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-cyan-400" />
                        <span>Gemini Evidence-Grounded Security Analysis</span>
                      </h3>
                      <p className="text-[11px] text-slate-400">
                        Explains detection context, preconditions, unverified gaps, fix steps, and verification checks without fabricating findings.
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={aiLoading}
                      onClick={() => void handleGenerateAiExplanation()}
                      className="px-3.5 py-2 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-xs font-medium rounded flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                    >
                      {aiLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                      <span>{parsedAi ? 'Refresh AI Analysis' : 'Run Gemini Analysis'}</span>
                    </button>
                  </div>

                  {aiError && (
                    <div className="px-3 py-2 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
                      {aiError}
                    </div>
                  )}

                  {parsedAi && (
                    <div className="p-4 bg-[#070B14] border border-cyan-900/50 rounded space-y-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-cyan-400">
                        <span className="inline-flex items-center gap-1.5">
                          <CheckCircle className="w-3.5 h-3.5" />
                          <span>Gemini Analysis (Strictly Grounded in Recorded Evidence)</span>
                        </span>
                        {parsedAi.epistemic_classification && (
                          <FindingKindLabel kind={parsedAi.epistemic_classification} />
                        )}
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <div className="font-semibold text-slate-200 mb-0.5">What Was Detected</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.what_was_detected || parsedAi.plain_explanation}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-200 mb-0.5">Why It Is a Security Concern</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.why_security_concern || parsedAi.why_it_matters}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-200 mb-0.5">Affected Asset &amp; Component</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.affected_asset || selectedHost}
                            {parsedAi.affected_component_or_endpoint ? ` — ${parsedAi.affected_component_or_endpoint}` : ''}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-200 mb-0.5">Preconditions &amp; Business Impact</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.preconditions_required || 'Reachability of affected service.'}{' '}
                            {parsedAi.business_impact || parsedAi.potential_impact}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-200 mb-0.5">Safe Verification Performed</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.safe_verification_performed || parsedAi.verification_note}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-amber-300 mb-0.5">What Remains Unverified</div>
                          <p className="text-slate-300 leading-relaxed">
                            {parsedAi.unverified_aspects || 'Full exploitability and downstream impact require manual confirmation.'}
                          </p>
                        </div>
                      </div>

                      {(parsedAi.false_positive_considerations || parsedAi.missing_evidence_analysis) && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          {parsedAi.missing_evidence_analysis && (
                            <div className="p-2.5 bg-[#0B1222] border border-slate-800 rounded">
                              <div className="font-semibold text-amber-300 mb-0.5">Missing Evidence Check</div>
                              <p className="text-slate-300 leading-relaxed">{parsedAi.missing_evidence_analysis}</p>
                            </div>
                          )}
                          {parsedAi.false_positive_considerations && (
                            <div className="p-2.5 bg-[#0B1222] border border-slate-800 rounded">
                              <div className="font-semibold text-amber-300 mb-0.5">False-Positive Considerations</div>
                              <p className="text-slate-300 leading-relaxed">{parsedAi.false_positive_considerations}</p>
                            </div>
                          )}
                        </div>
                      )}

                      {parsedAi.cross_finding_risk_notes && (
                        <div className="p-2.5 bg-[#0B1222] border border-slate-800 rounded">
                          <div className="font-semibold text-cyan-300 mb-0.5">Cross-Finding Asset Correlation</div>
                          <p className="text-slate-300 leading-relaxed">{parsedAi.cross_finding_risk_notes}</p>
                        </div>
                      )}

                      <div>
                        <div className="font-semibold text-slate-200 mb-1">Developer Fix Steps</div>
                        <ul className="list-disc pl-5 space-y-1 text-slate-300">
                          {(parsedAi.developer_fix_steps?.length ? parsedAi.developer_fix_steps : parsedAi.remediation_steps).map(
                            (step, i) => (
                              <li key={i}>{step}</li>
                            )
                          )}
                        </ul>
                      </div>

                      {(parsedAi.retest_recommendations?.length || parsedAi.fix_confirmation_steps?.length) ? (
                        <div>
                          <div className="font-semibold text-slate-200 mb-1">Retest &amp; Fix Verification Recommendations</div>
                          <ul className="list-disc pl-5 space-y-1 text-slate-300">
                            {(parsedAi.retest_recommendations?.length
                              ? parsedAi.retest_recommendations
                              : parsedAi.fix_confirmation_steps || []
                            ).map((step, i) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ul>
                        </div>
                      ) : null}

                      <div>
                        <div className="font-semibold text-slate-200 mb-1">Secure Configuration / Code Example</div>
                        <pre className="p-3 bg-[#0B1120] border border-slate-800 rounded font-mono text-[11px] text-cyan-200 overflow-x-auto">
                          {parsedAi.secure_code_example}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              </section>

              {/* H. References & Attributed Vulnerability Knowledge Sources */}
              <section className="space-y-2.5">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  H · References &amp; Attributed Knowledge Sources
                </div>

                {knowledgeSources.length > 0 && (
                  <div className="space-y-2">
                    {knowledgeSources.map((ks, idx) => (
                      <div key={`${ks.knowledge_id}-${idx}`} className="p-3 bg-[#070B14] border border-slate-800 rounded text-xs space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-cyan-300">{ks.title}</span>
                          <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                            {ks.category_name}
                            {typeof ks.relevance_score === 'number' ? ` · Match ${(ks.relevance_score * 100).toFixed(0)}%` : ''}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 break-all">
                          Source: {ks.repository} · File: {ks.file_path} · Author: {ks.author} · License: {ks.license}
                        </div>
                        {ks.false_positive_indicators && (
                          <div className="text-[11px] text-slate-300 pt-0.5">
                            <span className="text-amber-300 font-medium">False-Positive Check:</span> {ks.false_positive_indicators}
                          </div>
                        )}
                        {ks.retest_recommendation && (
                          <div className="text-[11px] text-slate-300">
                            <span className="text-emerald-300 font-medium">Retest Guidance:</span> {ks.retest_recommendation}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {parsedReferences.length > 0 ? (
                  <ul className="space-y-1 text-xs font-mono text-cyan-300">
                    {parsedReferences.map((ref, idx) => (
                      <li key={idx} className="break-all flex items-center gap-1.5">
                        <ExternalLink className="w-3 h-3 shrink-0 text-slate-500" />
                        <span>{ref}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500">No external advisory URLs linked for this finding.</p>
                )}
              </section>

              {/* I. Verification & Limitations */}
              <section className="space-y-1.5">
                <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                  I · Verification Status, Timestamps &amp; Scope Limitations
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                    <span>First Detected: {selectedFinding.first_detected_at || selectedFinding.created_at}</span>
                    <span>Last Verified: {selectedFinding.last_verified_at || selectedFinding.updated_at}</span>
                  </div>
                  {selectedFinding.verification_notes && (
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Verification Notes: {selectedFinding.verification_notes}
                    </p>
                  )}
                  <div className="flex items-start gap-2 pt-1 border-t border-slate-800/70">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <p className="text-[11px] text-slate-400 leading-relaxed">{selectedFinding.limitations}</p>
                  </div>
                </div>
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
