import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Play, Loader2, ShieldAlert, ChevronDown, ChevronRight, CheckCircle2, XCircle } from 'lucide-react';
import { apiRequest } from '../api';
import type {
  DetectionStatus,
  Finding,
  OwaspCategorySummary,
  Scan,
  ScanModuleResult,
  ScanProgress,
  Severity,
  Target,
} from '../types';
import { SeverityIndicator, VerificationLabel } from './SeverityTag';

interface OwaspViewProps {
  targets: Target[];
  recentScans: Scan[];
  canEdit: boolean;
  onScanFinished: () => Promise<void>;
}

type OwaspLauncherMode =
  | 'owasp-full'
  | 'owasp-sqli'
  | 'owasp-xss'
  | 'owasp-access-control'
  | 'owasp-auth'
  | 'owasp-misconfig';

const OWASP_MODULES: Array<{
  id: OwaspLauncherMode;
  label: string;
  endpoint: string;
  description: string;
}> = [
  {
    id: 'owasp-full',
    label: 'Full OWASP Top 10:2025',
    endpoint: '/api/owasp/scan',
    description: 'Orchestrates A01–A10 modules including SQLi, XSS context analysis, Access Control, Auth/Session, and Misconfiguration.',
  },
  {
    id: 'owasp-sqli',
    label: 'SQL Injection Engine',
    endpoint: '/api/owasp/sqli',
    description: 'Non-destructive baseline comparison and database error-signature detection on discovered GET parameters.',
  },
  {
    id: 'owasp-xss',
    label: 'XSS & Output Encoding',
    endpoint: '/api/owasp/xss',
    description: 'Harmless non-executing marker reflection analyzing HTML body, attribute, script, and plain-text contexts.',
  },
  {
    id: 'owasp-access-control',
    label: 'Broken Access Control',
    endpoint: '/api/owasp/access-control',
    description: 'Evaluates CORS rules, public vs test-account authorization boundaries, and controlled IDOR fixture indicators.',
  },
  {
    id: 'owasp-auth',
    label: 'Auth & Session Security',
    endpoint: '/api/owasp/authentication',
    description: 'Audits cookie flags (HttpOnly, Secure, SameSite), cleartext login forms, and anti-CSRF protections.',
  },
  {
    id: 'owasp-misconfig',
    label: 'Security Misconfiguration',
    endpoint: '/api/owasp/misconfiguration',
    description: 'Integrates HTTP headers and SSL/TLS posture with OPTIONS methods, directory indexing, and debug exposure checks.',
  },
];

const DETECTION_STATUS_COLORS: Record<DetectionStatus, string> = {
  CONFIRMED: 'text-emerald-400',
  POTENTIAL: 'text-amber-300',
  OBSERVATION: 'text-cyan-300',
  INFORMATIONAL: 'text-slate-400',
  NOT_TESTED: 'text-slate-500',
  ERROR: 'text-rose-400',
};

export function OwaspView({ targets, recentScans, canEdit, onScanFinished }: OwaspViewProps) {
  const [selectedTargetId, setSelectedTargetId] = useState<number | ''>(targets[0]?.id || '');
  const [mode, setMode] = useState<OwaspLauncherMode>('owasp-full');
  const [showTestContext, setShowTestContext] = useState(false);
  const [userCookie, setUserCookie] = useState('');
  const [adminCookie, setAdminCookie] = useState('');
  const [protectedEndpointsText, setProtectedEndpointsText] = useState('');

  const [categories, setCategories] = useState<OwaspCategorySummary[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [statusFilter, setStatusFilter] = useState<DetectionStatus | 'ALL'>('ALL');
  const [selectedFindingId, setSelectedFindingId] = useState<number | null>(null);

  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [moduleResults, setModuleResults] = useState<ScanModuleResult[]>([]);
  const [launching, setLaunching] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const onScanFinishedRef = useRef(onScanFinished);
  useEffect(() => {
    onScanFinishedRef.current = onScanFinished;
  }, [onScanFinished]);

  const owaspScans = useMemo(
    () => recentScans.filter((s) => s.scan_profile.startsWith('owasp')),
    [recentScans]
  );

  useEffect(() => {
    if (!selectedTargetId && targets.length > 0) {
      setSelectedTargetId(targets[0].id);
    }
  }, [targets, selectedTargetId]);

  const loadOwaspOverview = useCallback(async (scanId?: number) => {
    setLoading(true);
    try {
      const catQuery = scanId ? `?scan_id=${scanId}` : '';
      const findingParams = new URLSearchParams();
      if (scanId) findingParams.set('scan_id', String(scanId));
      if (selectedCategory !== 'ALL') findingParams.set('owasp_code', selectedCategory);
      if (severityFilter !== 'ALL') findingParams.set('severity', severityFilter);
      if (statusFilter !== 'ALL') findingParams.set('detection_status', statusFilter);

      const [catRes, findRes] = await Promise.all([
        apiRequest<{ categories: OwaspCategorySummary[] }>(`/api/owasp/categories${catQuery}`),
        apiRequest<{ findings: Finding[] }>(`/api/owasp/findings?${findingParams.toString()}`),
      ]);
      setCategories(catRes.categories);
      setFindings(findRes.findings);
      if (findRes.findings.length > 0) {
        setSelectedFindingId((prev) =>
          prev && findRes.findings.some((f) => f.id === prev) ? prev : findRes.findings[0].id
        );
      } else {
        setSelectedFindingId(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load OWASP assessment data');
    } finally {
      setLoading(false);
    }
  }, [selectedCategory, severityFilter, statusFilter]);

  useEffect(() => {
    void loadOwaspOverview(activeScan?.status === 'completed' ? activeScan.id : undefined);
  }, [loadOwaspOverview, activeScan?.id, activeScan?.status]);

  const loadSpecificScan = useCallback(async (scanId: number) => {
    try {
      const res = await apiRequest<{
        scan: Scan;
        findings: Finding[];
        moduleResults: ScanModuleResult[];
        progress: ScanProgress | null;
      }>(`/api/owasp/scan/${scanId}`);
      setActiveScan(res.scan);
      setModuleResults(res.moduleResults || []);
      setProgress(res.progress || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load OWASP scan #${scanId}`);
    }
  }, []);

  const activeScanId = activeScan?.id ?? null;
  const activeScanStatus = activeScan?.status ?? null;

  useEffect(() => {
    if (!activeScanId || (activeScanStatus !== 'running' && activeScanStatus !== 'queued')) {
      return;
    }

    let cancelled = false;
    let inFlight = false;
    let consecutiveErrors = 0;

    const timer = setInterval(async () => {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        const statusRes = await apiRequest<{
          id: number;
          status: Scan['status'];
          progress: ScanProgress | null;
        }>(`/api/scans/${activeScanId}/status`);

        if (cancelled) return;
        consecutiveErrors = 0;
        setProgress(statusRes.progress || null);

        if (
          statusRes.status === 'completed' ||
          statusRes.status === 'failed' ||
          statusRes.status === 'cancelled'
        ) {
          clearInterval(timer);
          await loadSpecificScan(activeScanId);
          if (!cancelled) {
            await onScanFinishedRef.current().catch(() => undefined);
            await loadOwaspOverview(activeScanId);
          }
        }
      } catch (err) {
        if (cancelled) return;
        consecutiveErrors += 1;
        if (consecutiveErrors >= 5) {
          clearInterval(timer);
          setError(err instanceof Error ? err.message : 'Lost connection while polling OWASP assessment.');
        }
      } finally {
        inFlight = false;
      }
    }, 800);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [activeScanId, activeScanStatus, loadSpecificScan, loadOwaspOverview]);

  const handleStartAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTargetId) return;
    setError(null);
    setLaunching(true);
    setModuleResults([]);
    setProgress(null);

    try {
      const mod = OWASP_MODULES.find((m) => m.id === mode)!;
      const owaspOptions: Record<string, unknown> = {};

      if (userCookie.trim()) {
        owaspOptions.user_context = {
          role_label: 'test-user',
          cookie: userCookie.trim(),
        };
      }
      if (adminCookie.trim()) {
        owaspOptions.admin_context = {
          role_label: 'test-admin',
          cookie: adminCookie.trim(),
        };
      }
      if (protectedEndpointsText.trim()) {
        owaspOptions.protected_endpoints = protectedEndpointsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      }

      const res = await apiRequest<{ scan: Scan }>(mod.endpoint, {
        method: 'POST',
        body: JSON.stringify({
          target_id: Number(selectedTargetId),
          owasp_options: owaspOptions,
        }),
      });
      setActiveScan(res.scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start OWASP assessment');
    } finally {
      setLaunching(false);
    }
  };

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedFindingId) || null,
    [findings, selectedFindingId]
  );

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of findings) {
      counts[f.severity] += 1;
    }
    return counts;
  }, [findings]);

  const parsedReferences = useMemo(() => {
    if (!selectedFinding?.references_json) return [] as string[];
    try {
      const arr = JSON.parse(selectedFinding.references_json);
      return Array.isArray(arr) ? (arr as string[]) : [];
    } catch {
      return [];
    }
  }, [selectedFinding]);

  return (
    <div className="space-y-6">
      {/* Assessment Launcher */}
      <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              OWASP Top 10:2025 Vulnerability Assessment Engine
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Controlled, non-destructive web application checks with redacted technical evidence and confidence separation.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {activeScan && (
              <button
                type="button"
                onClick={() => {
                  setActiveScan(null);
                  setModuleResults([]);
                }}
                className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 hover:border-slate-700 rounded text-xs text-slate-300 cursor-pointer whitespace-nowrap"
              >
                All Target Findings
              </button>
            )}
            {owaspScans.length > 0 && (
              <select
                value={activeScan?.id || ''}
                onChange={(e) => {
                  const id = Number(e.target.value);
                  if (id) void loadSpecificScan(id);
                }}
                className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono"
              >
                <option value="">Recent OWASP Scans ({owaspScans.length})</option>
                {owaspScans.slice(0, 15).map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} · {s.scan_profile.toUpperCase()} · {s.target_name} ({s.status})
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>

        {error && (
          <div className="mb-4 px-3.5 py-2.5 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
            {error}
          </div>
        )}

        <form onSubmit={handleStartAssessment} className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
            <div className="lg:col-span-5">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Authorized Target Asset
              </label>
              <select
                value={selectedTargetId}
                onChange={(e) => setSelectedTargetId(Number(e.target.value))}
                disabled={!canEdit || targets.length === 0}
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-100"
              >
                {targets.length === 0 ? (
                  <option value="">No authorized targets in allowlist</option>
                ) : (
                  targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.base_url})
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="lg:col-span-7 flex flex-wrap items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => setShowTestContext((prev) => !prev)}
                className="px-3 py-2 bg-[#070B14] border border-slate-800 hover:border-slate-700 rounded text-xs text-slate-300 flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                {showTestContext ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                <span>Authorized Test Account Context (Optional)</span>
              </button>

              {canEdit && (
                <button
                  type="submit"
                  disabled={launching || !selectedTargetId}
                  className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded flex items-center gap-2 cursor-pointer whitespace-nowrap"
                >
                  {launching ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                  <span>Run OWASP Assessment</span>
                </button>
              )}
            </div>
          </div>

          {/* Module Selector Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
            {OWASP_MODULES.map((m) => {
              const selected = m.id === mode;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setMode(m.id)}
                  className={`text-left p-3.5 rounded border transition-colors cursor-pointer ${
                    selected
                      ? 'bg-cyan-500/10 border-cyan-500/60'
                      : 'bg-[#070B14] border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-100">{m.label}</div>
                  <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{m.description}</p>
                </button>
              );
            })}
          </div>

          {/* Optional Approved Test Account Context */}
          {showTestContext && (
            <div className="p-4 bg-[#070B14] border border-slate-800 rounded grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Test User Cookie (Non-Admin)</label>
                <input
                  type="password"
                  value={userCookie}
                  onChange={(e) => setUserCookie(e.target.value)}
                  placeholder="session=test_user_cookie"
                  className="w-full px-3 py-1.5 bg-[#0B1120] border border-slate-800 rounded text-xs text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Test Admin Cookie (Optional)</label>
                <input
                  type="password"
                  value={adminCookie}
                  onChange={(e) => setAdminCookie(e.target.value)}
                  placeholder="session=test_admin_cookie"
                  className="w-full px-3 py-1.5 bg-[#0B1120] border border-slate-800 rounded text-xs text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Protected Test Endpoints (comma-separated)</label>
                <input
                  type="text"
                  value={protectedEndpointsText}
                  onChange={(e) => setProtectedEndpointsText(e.target.value)}
                  placeholder="/lab/admin-preview, /api/test-role"
                  className="w-full px-3 py-1.5 bg-[#0B1120] border border-slate-800 rounded text-xs text-slate-100 font-mono"
                />
              </div>
            </div>
          )}
        </form>

        {/* Live Scan Execution Status */}
        {activeScan && (
          <div className="mt-4 pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-4 text-xs">
            <div className="flex items-center gap-2.5">
              {activeScan.status === 'running' || activeScan.status === 'queued' ? (
                <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />
              ) : activeScan.status === 'completed' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              ) : (
                <XCircle className="w-4 h-4 text-rose-400" />
              )}
              <span className="font-mono text-slate-200">
                Scan #{activeScan.id} · {activeScan.scan_profile.toUpperCase()} · {activeScan.status.toUpperCase()}
              </span>
              {progress?.currentStep && (
                <span className="text-slate-400">· {progress.currentStep}</span>
              )}
            </div>
            <div className="font-mono tabular-nums text-slate-400">
              {activeScan.duration_ms !== null ? `${activeScan.duration_ms} ms` : 'Executing...'}
              {moduleResults.length > 0 ? ` · ${moduleResults.length} modules completed` : ''}
            </div>
          </div>
        )}
      </div>

      {/* OWASP Top 10:2025 Category Matrix */}
      <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-100">
              OWASP Top 10:2025 Coverage Overview
            </h3>
            <p className="text-[11px] text-slate-400">
              Click any category to filter recorded evidence below. Automated scope is separated from manual requirements.
            </p>
          </div>
          {selectedCategory !== 'ALL' && (
            <button
              type="button"
              onClick={() => setSelectedCategory('ALL')}
              className="px-2.5 py-1 bg-[#070B14] border border-slate-800 rounded text-xs text-cyan-300 font-mono cursor-pointer"
            >
              Clear Category Filter ({selectedCategory})
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
          {categories.map((cat) => {
            const active = selectedCategory === cat.code;
            return (
              <button
                key={cat.code}
                type="button"
                onClick={() => setSelectedCategory(active ? 'ALL' : cat.code)}
                className={`text-left p-3.5 rounded border transition-colors cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 border-cyan-500/60'
                    : 'bg-[#070B14] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-cyan-300 font-semibold">{cat.code}</span>
                  <span className="tabular-nums text-slate-300">{cat.total_findings}</span>
                </div>
                <div className="text-xs font-semibold text-slate-100 mt-1 line-clamp-1">{cat.name}</div>
                <div className="text-[11px] font-mono tabular-nums text-slate-400 mt-2">
                  Confirmed: {cat.confirmed_count} · Potential: {cat.potential_count}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Severity Summary Strip & Filters */}
      <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-5 text-xs font-mono tabular-nums">
          <span className="text-slate-300">Total OWASP Records: {findings.length}</span>
          <span className="text-red-400">Critical: {severityCounts.CRITICAL}</span>
          <span className="text-orange-400">High: {severityCounts.HIGH}</span>
          <span className="text-amber-300">Medium: {severityCounts.MEDIUM}</span>
          <span className="text-sky-300">Low: {severityCounts.LOW}</span>
          <span className="text-slate-400">Info: {severityCounts.INFO}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
            className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Informational</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as DetectionStatus | 'ALL')}
            className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Detection Statuses</option>
            <option value="CONFIRMED">Confirmed</option>
            <option value="POTENTIAL">Potential</option>
            <option value="OBSERVATION">Observation</option>
            <option value="INFORMATIONAL">Informational</option>
            <option value="NOT_TESTED">Not Tested</option>
            <option value="ERROR">Error</option>
          </select>
        </div>
      </div>

      {/* Findings List & Evidence Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-5 bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">OWASP Evidence Records</span>
            <span className="text-xs font-mono tabular-nums text-slate-400">{findings.length} entries</span>
          </div>

          {loading ? (
            <div className="p-8 text-center text-xs text-slate-400">Loading OWASP assessment findings...</div>
          ) : findings.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No OWASP findings recorded for the active selection. Run an assessment above to populate evidence.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[640px] overflow-y-auto">
              {findings.map((f) => {
                const active = f.id === selectedFindingId;
                const ds = (f.detection_status || f.verification_status) as DetectionStatus;
                return (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setSelectedFindingId(f.id)}
                    className={`w-full text-left p-4 transition-colors cursor-pointer ${
                      active ? 'bg-[#131F38]' : 'hover:bg-[#111A2E]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <SeverityIndicator severity={f.severity} />
                      <span className={`text-[11px] font-mono ${DETECTION_STATUS_COLORS[ds] || 'text-slate-400'}`}>
                        {ds}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 leading-snug mb-1">{f.title}</div>
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {f.owasp_code} · {f.scanner_module} · Confidence: {f.confidence}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 bg-[#0D1424] border border-slate-800 rounded-md p-6">
          {!selectedFinding ? (
            <div className="py-20 text-center text-xs text-slate-500">
              Select an OWASP finding on the left to inspect HTTP evidence, expected vs actual behavior, and remediation guidance.
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400 mb-2">
                  <SeverityIndicator severity={selectedFinding.severity} />
                  <span>·</span>
                  <VerificationLabel status={selectedFinding.verification_status} />
                  {selectedFinding.detection_status && (
                    <>
                      <span>·</span>
                      <span className={DETECTION_STATUS_COLORS[selectedFinding.detection_status]}>
                        {selectedFinding.detection_status}
                      </span>
                    </>
                  )}
                  <span>·</span>
                  <span>Confidence: {selectedFinding.confidence}</span>
                  {selectedFinding.finding_uid && (
                    <>
                      <span>·</span>
                      <span className="text-cyan-300">{selectedFinding.finding_uid}</span>
                    </>
                  )}
                </div>
                <h3 className="font-display text-lg font-semibold text-slate-100 leading-snug">
                  {selectedFinding.title}
                </h3>
                <div className="text-xs text-slate-400 mt-1 font-mono">
                  {selectedFinding.owasp_code} · {selectedFinding.category} · {selectedFinding.http_method || 'GET'}
                  {selectedFinding.parameter ? ` · Param: ${selectedFinding.parameter}` : ''}
                </div>
              </div>

              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                  Affected URL / Component
                </div>
                <div className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded font-mono text-xs text-cyan-300 break-all">
                  {selectedFinding.affected_component}
                </div>
              </div>

              {selectedFinding.technical_description && (
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                    Technical Description
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{selectedFinding.technical_description}</p>
                </div>
              )}

              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                  Redacted Technical Evidence
                </div>
                <pre className="p-3 bg-[#070B14] border border-slate-800 rounded font-mono text-xs text-slate-200 whitespace-pre-wrap break-words">
                  {selectedFinding.evidence}
                </pre>
              </div>

              {(selectedFinding.expected_behavior || selectedFinding.actual_behavior) && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                      Expected Behavior
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {selectedFinding.expected_behavior || 'N/A'}
                    </p>
                  </div>
                  <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                      Actual Observed Behavior
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {selectedFinding.actual_behavior || 'N/A'}
                    </p>
                  </div>
                </div>
              )}

              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                  Potential Impact
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedFinding.impact}</p>
              </div>

              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                  Remediation Guidance
                </div>
                <p className="text-xs text-slate-200 leading-relaxed">{selectedFinding.remediation}</p>
              </div>

              <div className="p-3 bg-[#070B14] border border-slate-800 rounded flex items-start gap-2.5">
                <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div>
                  <div className="text-[11px] font-semibold text-amber-300 mb-0.5">Assessment Limitations</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{selectedFinding.limitations}</p>
                </div>
              </div>

              {parsedReferences.length > 0 && (
                <div className="text-[11px] text-slate-400 font-mono">
                  References: {parsedReferences.join(' · ')}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
