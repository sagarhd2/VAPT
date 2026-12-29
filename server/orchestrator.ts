import { buildAndPersistAssetInventory, type AssetInventorySummary } from './correlationEngine.ts';
import { computeScanCoverage, persistScanCoverage } from './coverageEngine.ts';
import { db } from './db.ts';
import { runDeepResearchSession } from './deepResearchEngine.ts';
import { logServerError, redactSensitiveText } from './errorLogger.ts';
import { runMultiAgentAnalysis } from './multiAgentAi.ts';
import { buildScanPdfBuffer } from './pdfReport.ts';
import { runDirectoryDiscovery } from './scanners/directoryScanner.ts';
import { runOwaspScan } from './scanners/owaspScanner.ts';
import { type OwaspSuiteMode, runOwaspOrchestratedAssessment } from './scanners/owasp/owaspOrchestrator.ts';
import { runPortScan } from './scanners/portScanner.ts';
import { runSubdomainScan } from './scanners/subdomainScanner.ts';
import { runTechnologyScan } from './scanners/techScanner.ts';
import { runTlsScan } from './scanners/tlsScanner.ts';
import { runWebReconScan } from './scanners/webReconScanner.ts';
import { runWebScan } from './scanners/webScanner.ts';
import { assertSafeOutboundUrl, recordAuditLog } from './security.ts';
import { ensureBaselineKnowledgeSeeded } from './skillIngestion.ts';
import { verifyAndNormalizeFindings } from './verificationEngine.ts';
import type {
  CustomScanEngine,
  FindingCorrelationRecord,
  FindingRecord,
  LlmAnalysisRecord,
  ScanAssetRecord,
  ScanCoverageRecord,
  ScanExecutionOptions,
  ScanProfile,
  ScanRecord,
  ScanSettingsConfig,
  ScanStageRecord,
  ScannerExecutionLogRecord,
  ScannerFindingInput,
  ScannerModuleResult,
  StandardizedModuleResult,
  StandardizedModuleStatus,
  TargetRecord,
} from './types.ts';

const MAX_CONCURRENT_SCANS = 2;
let activeScanCount = 0;

interface ProgressState {
  currentStep: string;
  completedModules: number;
  totalModules: number;
}

export class ScanCancelledError extends Error {
  constructor(message = 'Scan cancelled by operator') {
    super(message);
    this.name = 'ScanCancelledError';
  }
}

export class ScanDurationExceededError extends Error {
  constructor(seconds: number) {
    super(`Scan exceeded configured max_duration_sec budget (${seconds}s)`);
    this.name = 'ScanDurationExceededError';
  }
}

export class ModuleTimeoutError extends Error {
  constructor(moduleName: string, timeoutMs: number) {
    super(`${moduleName} exceeded ${timeoutMs}ms timeout`);
    this.name = 'ModuleTimeoutError';
  }
}

const activeProgressMap = new Map<number, ProgressState>();
const activeStagesMap = new Map<number, ScanStageRecord[]>();
const activeControllersMap = new Map<number, AbortController>();
const cancelledScanIds = new Set<number>();

export function getActiveScanCount(): number {
  return activeScanCount;
}

export function getMaxConcurrentScans(): number {
  return MAX_CONCURRENT_SCANS;
}

export function canStartNewScan(): boolean {
  return activeScanCount < MAX_CONCURRENT_SCANS;
}

export function getScanProgress(scanId: number): ProgressState | null {
  return activeProgressMap.get(scanId) || null;
}

export function getOrchestratorHealthMetrics(): {
  activeScans: number;
  maxConcurrentScans: number;
  availableSlots: number;
  activeScanIds: number[];
} {
  return {
    activeScans: activeScanCount,
    maxConcurrentScans: MAX_CONCURRENT_SCANS,
    availableSlots: Math.max(0, MAX_CONCURRENT_SCANS - activeScanCount),
    activeScanIds: Array.from(activeProgressMap.keys()),
  };
}

export function getScanStages(scanId: number): ScanStageRecord[] {
  const live = activeStagesMap.get(scanId);
  if (live) {
    return live.map((s) => ({ ...s }));
  }
  const row = db
    .prepare('SELECT stages_json, summary_json, status FROM scans WHERE id = ?')
    .get(scanId) as { stages_json?: string | null; summary_json: string | null; status: string } | undefined;

  if (row?.stages_json) {
    try {
      const parsedStages = JSON.parse(row.stages_json) as ScanStageRecord[];
      if (Array.isArray(parsedStages) && parsedStages.length > 0) {
        return parsedStages;
      }
    } catch {
      // Fall through to summary_json
    }
  }
  if (row?.summary_json) {
    try {
      const parsed = JSON.parse(row.summary_json) as { stages?: ScanStageRecord[] };
      if (Array.isArray(parsed.stages)) {
        return parsed.stages;
      }
    } catch {
      // Ignore malformed summary_json
    }
  }
  return [];
}

function persistStagesCheckpoint(scanId: number) {
  const stages = activeStagesMap.get(scanId);
  if (!stages) return;
  try {
    db.prepare('UPDATE scans SET stages_json = ? WHERE id = ?').run(JSON.stringify(stages), scanId);
  } catch {
    // Non-fatal checkpoint warning
  }
}

function buildInitialStages(
  engines: Set<CustomScanEngine>,
  options?: ScanExecutionOptions
): ScanStageRecord[] {
  const aiEnabled = options?.enableAiAnalysis !== false && (engines.has('llm') || engines.has('deep_research'));
  const reportEnabled = options?.reportEnabled !== false && options?.scanSettings?.report_enabled !== false;
  const now = new Date().toISOString();

  const defs: Array<{ key: string; label: string; engine: string; enabled: boolean }> = [
    { key: 'target_validation', label: 'Target validation', engine: 'TARGET_VALIDATION', enabled: true },
    { key: 'subdomain_discovery', label: 'Subdomain discovery', engine: 'SUBDOMAIN_RECON', enabled: engines.has('subdomain') },
    { key: 'host_verification', label: 'Host verification', engine: 'HOST_VERIFICATION', enabled: true },
    { key: 'endpoint_discovery', label: 'Endpoint discovery', engine: 'WEB_RECON', enabled: engines.has('web_recon') },
    { key: 'directory_discovery', label: 'Directory discovery', engine: 'SAFE_DIRECTORY_DISCOVERY', enabled: engines.has('directory') },
    {
      key: 'network_assessment',
      label: 'Network assessment',
      engine: 'TCP_PORT_SCAN',
      enabled: engines.has('network'),
    },
    {
      key: 'web_assessment',
      label: 'Web assessment',
      engine: 'HTTP_SECURITY',
      enabled: engines.has('http') || engines.has('tls') || engines.has('technology'),
    },
    { key: 'owasp_assessment', label: 'OWASP assessment', engine: 'OWASP_TOP10_SUITE', enabled: engines.has('owasp') },
    { key: 'gemini_ai_analysis', label: 'Gemini AI analysis', engine: 'MULTI_AGENT_LLM', enabled: aiEnabled },
    { key: 'report_generation', label: 'Report generation', engine: 'REPORT_GENERATION', enabled: reportEnabled },
  ];

  return defs.map((d) => ({
    stage_key: d.key,
    label: d.label,
    engine_name: d.engine,
    status: d.key === 'target_validation' ? 'completed' : d.enabled ? 'pending' : 'skipped',
    items_discovered: d.key === 'target_validation' ? 1 : 0,
    duration_ms: 0,
    error_message: d.enabled ? null : 'Not selected in scan configuration',
    started_at: d.key === 'target_validation' ? now : null,
    completed_at: d.key === 'target_validation' ? now : null,
  }));
}

function updateStageState(
  scanId: number,
  stageKey: string,
  patch: Partial<ScanStageRecord>
) {
  const list = activeStagesMap.get(scanId);
  if (!list) return;
  const stage = list.find((s) => s.stage_key === stageKey);
  if (!stage) return;
  Object.assign(stage, patch);
  persistStagesCheckpoint(scanId);
}

export function cancelScanExecution(scanId: number, userId: number): { cancelled: boolean; scan: ScanRecord } {
  const existing = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as ScanRecord | undefined;
  if (!existing) {
    throw new Error('Scan not found.');
  }
  if (existing.status !== 'running' && existing.status !== 'queued') {
    throw new Error(`Cannot cancel scan #${scanId} because its status is already "${existing.status}".`);
  }

  cancelledScanIds.add(scanId);
  const controller = activeControllersMap.get(scanId);
  if (controller && !controller.signal.aborted) {
    controller.abort(new ScanCancelledError());
  }

  const now = new Date().toISOString();
  const durationMs = Math.max(0, Date.now() - new Date(existing.started_at).getTime());

  const liveStages = activeStagesMap.get(scanId) || getScanStages(scanId);
  if (liveStages.length > 0) {
    for (const st of liveStages) {
      if (st.status === 'running') {
        st.status = 'cancelled';
        st.completed_at = now;
        st.error_message = 'Cancelled by operator';
      } else if (st.status === 'pending') {
        st.status = 'skipped';
        st.error_message = 'Skipped after scan cancellation';
      }
    }
  }

  const summaryPayload = {
    cancelled_at: now,
    duration_ms: durationMs,
    stages: liveStages.map((s) => ({ ...s })),
  };

  db.prepare(`
    UPDATE scans
    SET status = 'cancelled',
        completed_at = ?,
        cancelled_at = ?,
        duration_ms = ?,
        stages_json = ?,
        summary_json = COALESCE(summary_json, ?),
        error_message = COALESCE(error_message, 'Scan cancelled by operator')
    WHERE id = ? AND status IN ('queued', 'running')
  `).run(
    now,
    now,
    durationMs,
    JSON.stringify(liveStages),
    JSON.stringify(summaryPayload),
    scanId
  );

  db.prepare(`
    UPDATE scanner_execution_logs
    SET status = 'cancelled',
        error_message = COALESCE(error_message, 'Scan cancelled by operator'),
        completed_at = COALESCE(completed_at, ?)
    WHERE scan_id = ? AND status IN ('pending', 'running', 'retrying')
  `).run(now, scanId);

  recordAuditLog(userId, 'SCAN_CANCELLED', `scan:${scanId}`, `Cancelled scan #${scanId}`);

  const updated = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(scanId) as ScanRecord;

  return { cancelled: true, scan: updated };
}

function isPhase3OwaspProfile(profile: ScanProfile): profile is OwaspSuiteMode {
  return (
    profile === 'owasp-full' ||
    profile === 'owasp-sqli' ||
    profile === 'owasp-xss' ||
    profile === 'owasp-access-control' ||
    profile === 'owasp-auth' ||
    profile === 'owasp-misconfig'
  );
}

function resolveEnabledEngines(profile: ScanProfile, options?: ScanExecutionOptions): Set<CustomScanEngine> {
  if (profile === 'custom' && options?.selectedModules && options.selectedModules.length > 0) {
    return new Set(options.selectedModules);
  }
  if (options?.selectedModules && options.selectedModules.length > 0 && profile === 'full') {
    const out = new Set<CustomScanEngine>([
      'subdomain',
      'network',
      'web_recon',
      'technology',
      'directory',
      'http',
      'tls',
      'owasp',
      'llm',
    ]);
    if (options.selectedModules.includes('deep_research')) {
      out.add('deep_research');
    }
    return out;
  }
  switch (profile) {
    case 'full':
      return new Set(['subdomain', 'network', 'web_recon', 'technology', 'directory', 'http', 'tls', 'owasp', 'llm']);
    case 'network':
    case 'ports':
      return new Set(['network']);
    case 'recon':
      return new Set(['subdomain', 'web_recon', 'technology', 'directory', 'llm']);
    case 'web':
      return new Set(['web_recon', 'http', 'tls', 'technology', 'directory', 'owasp', 'llm']);
    case 'config':
      return new Set(['http', 'tls', 'directory', 'owasp', 'llm']);
    case 'tls':
      return new Set(['tls']);
    case 'technology':
      return new Set(['technology']);
    case 'directory':
      return new Set(['directory']);
    case 'owasp':
      return new Set(['web_recon', 'owasp', 'llm']);
    default:
      return new Set(['owasp']);
  }
}

function resolveEffectiveSettings(options?: ScanExecutionOptions): {
  intensity: 'conservative' | 'standard' | 'comprehensive';
  maxDurationMs: number;
  delayMs: number;
  portTimeoutMs: number;
  maxDirPaths: number;
  webReconMaxPages: number;
  owaspMaxRequests: number;
  concurrentLimit: number;
  followRedirects: boolean;
  aiAnalysisEnabled: boolean;
  reportEnabled: boolean;
} {
  const s: ScanSettingsConfig = options?.scanSettings || {};
  const intensity = s.intensity === 'conservative' || s.intensity === 'comprehensive' ? s.intensity : 'standard';

  const maxDurationSec = Math.min(3600, Math.max(30, Number(s.max_duration_sec) || 300));
  const rateLimitRps = Math.min(20, Math.max(1, Number(s.rate_limit_rps) || 5));
  const concurrentLimit = Math.min(3, Math.max(1, Number(s.concurrent_limit) || 2));

  const intensityPresets = {
    conservative: { portTimeoutMs: 800, maxDirPaths: 10, webReconMaxPages: 6, owaspMaxRequests: 25, baseDelay: 120 },
    standard: { portTimeoutMs: 1200, maxDirPaths: 16, webReconMaxPages: 12, owaspMaxRequests: 55, baseDelay: 45 },
    comprehensive: { portTimeoutMs: 1800, maxDirPaths: 26, webReconMaxPages: 18, owaspMaxRequests: 80, baseDelay: 25 },
  }[intensity];

  const rpsDelay = Math.max(25, Math.round(1000 / rateLimitRps));
  const delayMs = s.rate_limit_rps ? rpsDelay : intensityPresets.baseDelay;

  const aiAnalysisEnabled =
    s.ai_analysis_enabled !== undefined ? Boolean(s.ai_analysis_enabled) : options?.enableAiAnalysis !== false;
  const reportEnabled =
    s.report_enabled !== undefined ? Boolean(s.report_enabled) : options?.reportEnabled !== false;

  return {
    intensity,
    maxDurationMs: maxDurationSec * 1000,
    delayMs,
    portTimeoutMs: options?.portOptions?.timeoutMs || intensityPresets.portTimeoutMs,
    maxDirPaths: options?.directoryOptions?.maxPaths || intensityPresets.maxDirPaths,
    webReconMaxPages: options?.webReconOptions?.maxPages || intensityPresets.webReconMaxPages,
    owaspMaxRequests: options?.owaspOptions?.maxRequests || intensityPresets.owaspMaxRequests,
    concurrentLimit,
    followRedirects: Boolean(s.follow_redirects),
    aiAnalysisEnabled,
    reportEnabled,
  };
}

export function isTransientScannerError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (!msg) return false;
  if (
    msg.includes('ssrf') ||
    msg.includes('blocked ip') ||
    msg.includes('blocked destination') ||
    msg.includes('cross-origin') ||
    msg.includes('cancelled by operator') ||
    msg.includes('invalid') ||
    msg.includes('econnrefused')
  ) {
    return false;
  }
  return (
    msg.includes('timeout') ||
    msg.includes('timed out') ||
    msg.includes('econnreset') ||
    msg.includes('eai_again') ||
    msg.includes('socket') ||
    msg.includes('fetch failed') ||
    msg.includes('429') ||
    msg.includes('502') ||
    msg.includes('503') ||
    msg.includes('504')
  );
}

async function withTimeoutAndSignal<T>(
  moduleName: string,
  timeoutMs: number,
  parentSignal: AbortSignal,
  runner: (moduleSignal: AbortSignal) => Promise<T>
): Promise<T> {
  if (parentSignal.aborted) {
    throw parentSignal.reason instanceof Error ? parentSignal.reason : new ScanCancelledError();
  }
  const moduleController = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    moduleController.abort(new ModuleTimeoutError(moduleName, timeoutMs));
  }, timeoutMs);

  const onParentAbort = () => {
    moduleController.abort(parentSignal.reason || new ScanCancelledError());
  };
  parentSignal.addEventListener('abort', onParentAbort, { once: true });

  try {
    return await Promise.race([
      runner(moduleController.signal),
      new Promise<never>((_, reject) => {
        moduleController.signal.addEventListener(
          'abort',
          () => {
            if (timedOut) {
              reject(new ModuleTimeoutError(moduleName, timeoutMs));
            } else {
              reject(parentSignal.reason instanceof Error ? parentSignal.reason : new ScanCancelledError());
            }
          },
          { once: true }
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
    parentSignal.removeEventListener('abort', onParentAbort);
  }
}

function countDiscoveredItems(mod: ScannerModuleResult): number {
  const m = mod.metadata || {};
  if (Array.isArray(m.services)) return m.services.filter((s: { state?: string }) => s.state === 'OPEN').length;
  if (Array.isArray(m.subdomains)) return m.subdomains.filter((s: { dns_resolved?: boolean }) => s.dns_resolved).length;
  if (Array.isArray(m.endpoints)) return m.endpoints.length;
  if (Array.isArray(m.entries)) return m.entries.filter((e: { classification?: string }) => e.classification === 'accessible').length;
  if (Array.isArray(m.technologies)) return m.technologies.length;
  return mod.findings.length;
}

export async function runWithBoundedConcurrency<T>(
  tasks: Array<() => Promise<T>>,
  limit: number
): Promise<T[]> {
  if (tasks.length === 0) return [];
  const concurrency = Math.max(1, Math.min(limit, tasks.length));
  const results = new Array<T>(tasks.length);
  let nextIdx = 0;

  const worker = async () => {
    while (nextIdx < tasks.length) {
      const idx = nextIdx++;
      results[idx] = await tasks[idx]();
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return results;
}

export interface LoggedEngineExecution {
  moduleResult: ScannerModuleResult;
  standardized: StandardizedModuleResult;
}

export async function runLoggedEngine(
  scanId: number,
  engineName: string,
  stage: string,
  timeoutMs: number,
  targetLabel: string,
  parentSignal: AbortSignal,
  runner: (moduleSignal: AbortSignal) => Promise<ScannerModuleResult>
): Promise<LoggedEngineExecution> {
  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const insertLog = db
    .prepare(`
      INSERT INTO scanner_execution_logs (scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, started_at)
      VALUES (?, ?, ?, 'running', 1, 0, 0, ?)
    `)
    .run(scanId, engineName, stage, startedAt);
  const logId = Number(insertLog.lastInsertRowid);

  let lastError: unknown;
  let retryCount = 0;

  for (let attempt = 1; attempt <= 2; attempt++) {
    if (cancelledScanIds.has(scanId) || parentSignal.aborted) {
      const cancelReason = parentSignal.reason;
      if (cancelReason instanceof ScanDurationExceededError) {
        throw cancelReason;
      }
      db.prepare("UPDATE scanner_execution_logs SET status = 'cancelled', completed_at = ? WHERE id = ?").run(
        new Date().toISOString(),
        logId
      );
      throw new ScanCancelledError();
    }

    if (attempt > 1) {
      retryCount = attempt - 1;
      db.prepare("UPDATE scanner_execution_logs SET status = 'retrying', attempt = ? WHERE id = ?").run(attempt, logId);
    }

    try {
      const result = await withTimeoutAndSignal(engineName, timeoutMs, parentSignal, runner);
      const completedAt = new Date().toISOString();
      const durationMs = Date.now() - startMs;
      const items = countDiscoveredItems(result);
      const failed = result.status === 'failed';
      const normalizedStatus: StandardizedModuleStatus = failed ? 'FAILED' : 'COMPLETED';

      if (failed && result.error) {
        logServerError({
          scanId,
          moduleName: engineName,
          functionName: 'runLoggedEngine',
          errorCategory: /dns/i.test(result.error) ? 'dns_resolution_error' : 'scanner_failure',
          message: result.error,
          retryCount,
          recoveryStatus: 'module_failed_isolated',
        });
      }

      db.prepare(`
        UPDATE scanner_execution_logs
        SET status = ?, attempt = ?, duration_ms = ?, items_discovered = ?, error_message = ?, completed_at = ?
        WHERE id = ?
      `).run(
        failed ? 'failed' : 'completed',
        attempt,
        durationMs,
        items,
        result.error ? redactSensitiveText(result.error) : null,
        completedAt,
        logId
      );

      const enrichedResult: ScannerModuleResult = {
        ...result,
        metadata: {
          ...(result.metadata || {}),
          normalized_status: normalizedStatus,
          started_at: startedAt,
          completed_at: completedAt,
          retry_count: retryCount,
        },
      };

      return {
        moduleResult: enrichedResult,
        standardized: {
          module_name: engineName,
          status: normalizedStatus,
          started_at: startedAt,
          completed_at: completedAt,
          duration: durationMs,
          results: enrichedResult,
          error: result.error || null,
          retry_count: retryCount,
        },
      };
    } catch (err) {
      if (err instanceof ScanCancelledError || err instanceof ScanDurationExceededError) {
        throw err;
      }
      lastError = err;
      if (err instanceof ModuleTimeoutError || !isTransientScannerError(err) || attempt >= 2) {
        break;
      }
      // Bounded exponential backoff + jitter for transient errors only
      const backoff = 500 * attempt + Math.floor(Math.random() * 200);
      await new Promise((r) => setTimeout(r, backoff));
    }
  }

  const isTimeout = lastError instanceof ModuleTimeoutError;
  const errMsg = redactSensitiveText(lastError instanceof Error ? lastError.message : 'Engine execution failed');
  const completedAt = new Date().toISOString();
  const durationMs = Date.now() - startMs;
  const normalizedStatus: StandardizedModuleStatus = isTimeout ? 'TIMEOUT' : 'FAILED';

  logServerError({
    scanId,
    moduleName: engineName,
    functionName: 'runLoggedEngine',
    errorCategory: isTimeout ? 'scanner_timeout' : 'scanner_failure',
    error: lastError,
    message: errMsg,
    retryCount,
    recoveryStatus: 'module_failed_isolated',
  });

  db.prepare(`
    UPDATE scanner_execution_logs
    SET status = ?, attempt = ?, duration_ms = ?, error_message = ?, completed_at = ?
    WHERE id = ?
  `).run(isTimeout ? 'timeout' : 'failed', retryCount + 1, durationMs, errMsg, completedAt, logId);

  const failedResult: ScannerModuleResult = {
    target: targetLabel,
    scan_type: engineName,
    timestamp: completedAt,
    status: 'failed',
    duration_ms: durationMs,
    tool_used: engineName,
    error: errMsg,
    metadata: {
      normalized_status: normalizedStatus,
      started_at: startedAt,
      completed_at: completedAt,
      retry_count: retryCount,
    },
    findings: [],
  };

  return {
    moduleResult: failedResult,
    standardized: {
      module_name: engineName,
      status: normalizedStatus,
      started_at: startedAt,
      completed_at: completedAt,
      duration: durationMs,
      results: null,
      error: errMsg,
      retry_count: retryCount,
    },
  };
}

async function runHostVerificationCheck(
  target: TargetRecord,
  timeoutMs = 4500,
  externalSignal?: AbortSignal
): Promise<{ reachable: boolean; detail: string; statusCode?: number }> {
  try {
    if (externalSignal?.aborted) {
      return { reachable: false, detail: 'Aborted before host verification' };
    }
    await assertSafeOutboundUrl(target.base_url, target.normalized_host);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const signal = externalSignal ? AbortSignal.any([externalSignal, controller.signal]) : controller.signal;
    try {
      const res = await fetch(target.base_url, {
        method: 'GET',
        redirect: 'manual',
        signal,
        headers: { 'User-Agent': 'AegisVAPT-HostVerifier/1.0' },
      });
      return { reachable: true, detail: `HTTP ${res.status}`, statusCode: res.status };
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    return {
      reachable: false,
      detail: err instanceof Error ? err.message : 'Target host did not respond to HTTP verification probe',
    };
  }
}

export function enqueueAndRunScan(
  target: TargetRecord,
  profile: ScanProfile,
  userId: number,
  options?: ScanExecutionOptions
): number {
  if (!target.authorized) {
    throw new Error('Target is not marked as authorized in the allowlist.');
  }
  if (!canStartNewScan()) {
    throw new Error(`Maximum concurrent scan limit (${MAX_CONCURRENT_SCANS}) reached. Wait for active scans to complete.`);
  }

  // Prevent duplicate concurrent scan jobs on the same target and profile
  const duplicate = db
    .prepare("SELECT id FROM scans WHERE target_id = ? AND scan_profile = ? AND status IN ('queued', 'running')")
    .get(target.id, profile) as { id: number } | undefined;

  if (duplicate) {
    throw new Error(`A ${profile} scan (#${duplicate.id}) is already running for this target.`);
  }

  const startedAt = new Date().toISOString();
  const configJson = options ? JSON.stringify(options) : null;
  const selectedModulesJson = options?.rawSelectedModules
    ? JSON.stringify(options.rawSelectedModules)
    : options?.selectedModules
      ? JSON.stringify(options.selectedModules)
      : JSON.stringify([profile]);
  const scanSettingsJson = options?.scanSettings ? JSON.stringify(options.scanSettings) : null;

  const engines = resolveEnabledEngines(profile, options);
  const initialStages = buildInitialStages(engines, options);

  const insertScan = db.prepare(`
    INSERT INTO scans (
      project_id, project_name, scan_name, description, target_id, target_input_raw, target_type,
      scan_profile, status, started_at, tools_used, selected_modules_json, scan_settings_json,
      llm_status, configuration_json, stages_json, recovery_status, created_by
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, '[]', ?, ?, 'pending', ?, ?, 'none', ?)
  `);
  const res = insertScan.run(
    options?.projectId ?? null,
    options?.projectName ?? null,
    options?.scanName ?? null,
    options?.description ?? null,
    target.id,
    options?.targetInputRaw ?? target.target_input,
    options?.targetType ?? target.target_type,
    profile,
    startedAt,
    selectedModulesJson,
    scanSettingsJson,
    configJson,
    JSON.stringify(initialStages),
    userId
  );
  const scanId = Number(res.lastInsertRowid);

  recordAuditLog(
    userId,
    'SCAN_STARTED',
    `scan:${scanId}`,
    `Started ${profile} scan${options?.scanName ? ` "${options.scanName}"` : ''} on ${target.base_url}`
  );

  launchBackgroundPipeline(scanId, target, profile, startedAt, userId, engines, initialStages, options);
  return scanId;
}

export function recoverInterruptedScan(scanId: number, userId: number): { recovered: boolean; scanId: number; remainingModules: string[] } {
  if (!canStartNewScan()) {
    throw new Error(`Maximum concurrent scan limit (${MAX_CONCURRENT_SCANS}) reached. Wait for active scans to complete.`);
  }
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as ScanRecord | undefined;
  if (!scan) {
    throw new Error('Scan not found.');
  }
  if (scan.status === 'running' || scan.status === 'queued') {
    throw new Error(`Scan #${scanId} is already active (${scan.status}).`);
  }
  if (scan.status === 'completed') {
    throw new Error(`Scan #${scanId} is already completed and does not require recovery.`);
  }
  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord | undefined;
  if (!target || !target.authorized) {
    throw new Error('Associated target does not exist or is no longer authorized.');
  }

  let parsedOptions: ScanExecutionOptions | undefined;
  if (scan.configuration_json) {
    try {
      const rawCfg = JSON.parse(scan.configuration_json) as ScanExecutionOptions & { options?: ScanExecutionOptions };
      parsedOptions = rawCfg.options && typeof rawCfg.options === 'object' ? rawCfg.options : rawCfg;
    } catch {
      parsedOptions = undefined;
    }
  }
  if ((!parsedOptions?.selectedModules || parsedOptions.selectedModules.length === 0) && scan.selected_modules_json) {
    try {
      const rawMods = JSON.parse(scan.selected_modules_json);
      if (Array.isArray(rawMods) && rawMods.length > 0) {
        parsedOptions = { ...(parsedOptions || {}), selectedModules: rawMods };
      }
    } catch {
      // ignore malformed selected_modules_json
    }
  }

  const completedModsRows = db
    .prepare("SELECT module_name FROM scan_module_results WHERE scan_id = ? AND status IN ('completed', 'partial')")
    .all(scanId) as Array<{ module_name: string }>;
  const completedModuleNames = new Set(completedModsRows.map((r) => r.module_name));

  const originalEngines = resolveEnabledEngines(scan.scan_profile, parsedOptions);
  const remainingEngines = new Set<CustomScanEngine>();

  const engineModuleMap: Array<[CustomScanEngine, string]> = [
    ['subdomain', 'SUBDOMAIN_RECON'],
    ['web_recon', 'WEB_RECON'],
    ['directory', 'SAFE_DIRECTORY_DISCOVERY'],
    ['network', 'TCP_PORT_SCAN'],
    ['http', 'HTTP_SECURITY'],
    ['tls', 'SSL_TLS_ANALYSIS'],
    ['technology', 'TECHNOLOGY_DETECTION'],
  ];

  for (const [eng, modName] of engineModuleMap) {
    if (originalEngines.has(eng) && !completedModuleNames.has(modName)) {
      remainingEngines.add(eng);
    }
  }
  if (originalEngines.has('owasp') && !Array.from(completedModuleNames).some((m) => m.startsWith('OWASP'))) {
    remainingEngines.add('owasp');
  }
  if (originalEngines.has('llm')) {
    remainingEngines.add('llm');
  }
  if (originalEngines.has('deep_research')) {
    remainingEngines.add('deep_research');
  }

  // If all modules already completed or it was interrupted before persistence, run remaining or full set safely
  const enginesToRun = remainingEngines.size > 0 ? remainingEngines : originalEngines;
  const stages = buildInitialStages(enginesToRun, parsedOptions);

  const startedAt = new Date().toISOString();
  db.prepare(`
    UPDATE scans
    SET status = 'running',
        recovery_status = 'recovering',
        error_message = NULL,
        completed_at = NULL,
        stages_json = ?
    WHERE id = ?
  `).run(JSON.stringify(stages), scanId);

  recordAuditLog(
    userId,
    'SCAN_RECOVERED',
    `scan:${scanId}`,
    `Triggered recovery for scan #${scanId} (remaining engines: ${Array.from(enginesToRun).join(', ')})`
  );

  launchBackgroundPipeline(scanId, target, scan.scan_profile, startedAt, userId, enginesToRun, stages, parsedOptions, true);

  return {
    recovered: true,
    scanId,
    remainingModules: Array.from(enginesToRun),
  };
}

function launchBackgroundPipeline(
  scanId: number,
  target: TargetRecord,
  profile: ScanProfile,
  startedAt: string,
  userId: number,
  engines: Set<CustomScanEngine>,
  initialStages: ScanStageRecord[],
  options?: ScanExecutionOptions,
  isRecovery = false
) {
  const scanController = new AbortController();
  activeControllersMap.set(scanId, scanController);
  activeStagesMap.set(scanId, initialStages);

  const totalModules = isPhase3OwaspProfile(profile)
    ? profile === 'owasp-full'
      ? 9
      : 1
    : Math.max(1, engines.size);
  activeProgressMap.set(scanId, {
    currentStep: isRecovery ? 'Recovering Incomplete Scan Modules' : 'Initializing Multi-Engine Pipeline',
    completedModules: 0,
    totalModules,
  });

  const settings = resolveEffectiveSettings(options);
  const maxDurationTimer = setTimeout(() => {
    if (!scanController.signal.aborted) {
      scanController.abort(new ScanDurationExceededError(Math.round(settings.maxDurationMs / 1000)));
    }
  }, settings.maxDurationMs);

  activeScanCount += 1;
  void executeScanPipeline(scanId, target, profile, startedAt, userId, engines, scanController.signal, options, isRecovery).finally(() => {
    clearTimeout(maxDurationTimer);
    activeScanCount = Math.max(0, activeScanCount - 1);
    activeProgressMap.delete(scanId);
    activeStagesMap.delete(scanId);
    activeControllersMap.delete(scanId);
    cancelledScanIds.delete(scanId);
  });
}

async function executeScanPipeline(
  scanId: number,
  target: TargetRecord,
  profile: ScanProfile,
  startedAt: string,
  userId: number,
  engines: Set<CustomScanEngine>,
  scanSignal: AbortSignal,
  options?: ScanExecutionOptions,
  isRecovery = false
): Promise<void> {
  const startMs = Date.now();
  const settings = resolveEffectiveSettings(options);
  const moduleResults: ScannerModuleResult[] = [];
  const standardizedModules: StandardizedModuleResult[] = [];
  const toolsUsed = new Set<string>();
  const totalModules = isPhase3OwaspProfile(profile)
    ? profile === 'owasp-full'
      ? 9
      : 1
    : Math.max(1, engines.size);
  let deduplicatedOwaspFindings: ScannerFindingInput[] | null = null;
  let owaspCategoryCounts: Record<string, number> | null = null;
  let deepResearchSessionId: number | null = null;

  const checkControl = () => {
    if (cancelledScanIds.has(scanId)) {
      throw new ScanCancelledError();
    }
    if (scanSignal.aborted) {
      if (scanSignal.reason instanceof ScanDurationExceededError) {
        throw scanSignal.reason;
      }
      throw new ScanCancelledError();
    }
  };

  const updateStep = (stepName: string) => {
    activeProgressMap.set(scanId, {
      currentStep: stepName,
      completedModules: Math.min(moduleResults.length, totalModules),
      totalModules,
    });
  };

  try {
    // Stage: Host verification
    checkControl();
    updateStep('Host verification');
    const hostStart = Date.now();
    const hostStartIso = new Date().toISOString();
    updateStageState(scanId, 'host_verification', { status: 'running', started_at: hostStartIso });
    const hostCheck = await runHostVerificationCheck(target, 4000, scanSignal);
    const hostStageStatus = hostCheck.reachable ? 'completed' : 'failed';
    updateStageState(scanId, 'host_verification', {
      status: hostStageStatus,
      items_discovered: hostCheck.reachable ? 1 : 0,
      duration_ms: Date.now() - hostStart,
      error_message: hostCheck.reachable ? null : hostCheck.detail,
      completed_at: new Date().toISOString(),
    });
    db.prepare(`
      INSERT INTO scanner_execution_logs (scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, error_message, started_at, completed_at)
      VALUES (?, 'HOST_VERIFICATION', 'Host verification', ?, 1, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      hostStageStatus,
      Date.now() - hostStart,
      hostCheck.reachable ? 1 : 0,
      hostCheck.reachable ? null : redactSensitiveText(hostCheck.detail),
      hostStartIso,
      new Date().toISOString()
    );

    if (isPhase3OwaspProfile(profile)) {
      checkControl();
      updateStep(`Running ${profile.toUpperCase()} Assessment`);
      const owaspStart = Date.now();
      const owaspStartIso = new Date().toISOString();
      updateStageState(scanId, 'owasp_assessment', { status: 'running', started_at: owaspStartIso });
      const owaspReport = await runOwaspOrchestratedAssessment(
        target.base_url,
        target.normalized_host,
        profile,
        {
          ...(options?.owaspOptions || {}),
          delayMs: options?.owaspOptions?.delayMs ?? settings.delayMs,
          maxRequests: options?.owaspOptions?.maxRequests ?? settings.owaspMaxRequests,
          signal: scanSignal,
        }
      );
      for (const m of owaspReport.modules) {
        moduleResults.push(m);
        toolsUsed.add(m.tool_used);
        standardizedModules.push({
          module_name: m.scan_type,
          status: m.status === 'failed' ? 'FAILED' : 'COMPLETED',
          started_at: owaspStartIso,
          completed_at: m.timestamp,
          duration: m.duration_ms,
          results: m.status === 'failed' ? null : m,
          error: m.error || null,
          retry_count: 0,
        });
      }
      deduplicatedOwaspFindings = owaspReport.normalized_findings;
      owaspCategoryCounts = owaspReport.category_counts;
      const allOwaspFailed = owaspReport.modules.length > 0 && owaspReport.modules.every((m) => m.status === 'failed');
      updateStageState(scanId, 'owasp_assessment', {
        status: allOwaspFailed ? 'failed' : 'completed',
        items_discovered: owaspReport.normalized_findings.length,
        duration_ms: Date.now() - owaspStart,
        error_message: allOwaspFailed ? 'All OWASP assessment sub-engines failed' : null,
        completed_at: new Date().toISOString(),
      });
    } else {
      // Phase A: Reconnaissance & Asset Discovery (independent tasks with controlled concurrency)
      const phaseATasks: Array<() => Promise<void>> = [];

      if (engines.has('subdomain')) {
        phaseATasks.push(async () => {
          checkControl();
          updateStep('Subdomain discovery');
          const stStart = Date.now();
          updateStageState(scanId, 'subdomain_discovery', { status: 'running', started_at: new Date().toISOString() });
          const exec = await runLoggedEngine(
            scanId,
            'SUBDOMAIN_RECON',
            'Subdomain discovery',
            15000,
            target.base_url,
            scanSignal,
            (signal) => runSubdomainScan(target.base_url, target.normalized_host, { ...(options?.subdomainOptions || {}), signal })
          );
          moduleResults.push(exec.moduleResult);
          standardizedModules.push(exec.standardized);
          toolsUsed.add(exec.moduleResult.tool_used);
          updateStageState(scanId, 'subdomain_discovery', {
            status: exec.standardized.status === 'TIMEOUT' ? 'timeout' : exec.moduleResult.status === 'failed' ? 'failed' : 'completed',
            items_discovered: countDiscoveredItems(exec.moduleResult),
            duration_ms: Date.now() - stStart,
            error_message: exec.moduleResult.error || null,
            completed_at: new Date().toISOString(),
          });
        });
      }

      if (engines.has('web_recon')) {
        phaseATasks.push(async () => {
          checkControl();
          updateStep('Endpoint discovery');
          const stStart = Date.now();
          updateStageState(scanId, 'endpoint_discovery', { status: 'running', started_at: new Date().toISOString() });
          const exec = await runLoggedEngine(
            scanId,
            'WEB_RECON',
            'Endpoint discovery',
            20000,
            target.base_url,
            scanSignal,
            (signal) =>
              runWebReconScan(target.base_url, target.normalized_host, {
                maxPages: settings.webReconMaxPages,
                ...(options?.webReconOptions || {}),
                signal,
              })
          );
          moduleResults.push(exec.moduleResult);
          standardizedModules.push(exec.standardized);
          toolsUsed.add(exec.moduleResult.tool_used);
          updateStageState(scanId, 'endpoint_discovery', {
            status: exec.standardized.status === 'TIMEOUT' ? 'timeout' : exec.moduleResult.status === 'failed' ? 'failed' : 'completed',
            items_discovered: countDiscoveredItems(exec.moduleResult),
            duration_ms: Date.now() - stStart,
            error_message: exec.moduleResult.error || null,
            completed_at: new Date().toISOString(),
          });
        });
      }

      if (engines.has('directory')) {
        phaseATasks.push(async () => {
          checkControl();
          updateStep('Directory discovery');
          const stStart = Date.now();
          updateStageState(scanId, 'directory_discovery', { status: 'running', started_at: new Date().toISOString() });
          const exec = await runLoggedEngine(
            scanId,
            'SAFE_DIRECTORY_DISCOVERY',
            'Directory discovery',
            25000,
            target.base_url,
            scanSignal,
            (signal) =>
              runDirectoryDiscovery(target.base_url, target.normalized_host, {
                maxPaths: settings.maxDirPaths,
                delayMs: settings.delayMs,
                ...(options?.directoryOptions || {}),
                signal,
              })
          );
          moduleResults.push(exec.moduleResult);
          standardizedModules.push(exec.standardized);
          toolsUsed.add(exec.moduleResult.tool_used);
          updateStageState(scanId, 'directory_discovery', {
            status: exec.standardized.status === 'TIMEOUT' ? 'timeout' : exec.moduleResult.status === 'failed' ? 'failed' : 'completed',
            items_discovered: countDiscoveredItems(exec.moduleResult),
            duration_ms: Date.now() - stStart,
            error_message: exec.moduleResult.error || null,
            completed_at: new Date().toISOString(),
          });
        });
      }

      if (engines.has('network')) {
        phaseATasks.push(async () => {
          checkControl();
          updateStep('Network assessment');
          const stStart = Date.now();
          updateStageState(scanId, 'network_assessment', { status: 'running', started_at: new Date().toISOString() });
          const exec = await runLoggedEngine(
            scanId,
            'TCP_PORT_SCAN',
            'Network assessment',
            25000,
            target.normalized_host,
            scanSignal,
            (signal) =>
              runPortScan(target.normalized_host, target.base_url, {
                timeoutMs: settings.portTimeoutMs,
                ...(options?.portOptions || {}),
                signal,
              })
          );
          moduleResults.push(exec.moduleResult);
          standardizedModules.push(exec.standardized);
          toolsUsed.add(exec.moduleResult.tool_used);
          updateStageState(scanId, 'network_assessment', {
            status: exec.standardized.status === 'TIMEOUT' ? 'timeout' : exec.moduleResult.status === 'failed' ? 'failed' : 'completed',
            items_discovered: countDiscoveredItems(exec.moduleResult),
            duration_ms: Date.now() - stStart,
            error_message: exec.moduleResult.error || null,
            completed_at: new Date().toISOString(),
          });
        });
      }

      await runWithBoundedConcurrency(phaseATasks, settings.concurrentLimit);

      // Phase B: Asset Correlation & Eligible Endpoint Selection
      checkControl();
      updateStep('Asset Correlation');
      const preliminaryAssets = buildAndPersistAssetInventory(scanId, target, moduleResults);

      // Phase C: HTTP, TLS, Technology (independent controlled concurrency)
      if (engines.has('http') || engines.has('tls') || engines.has('technology')) {
        checkControl();
        updateStep('Web assessment');
        const stStart = Date.now();
        updateStageState(scanId, 'web_assessment', { status: 'running', started_at: new Date().toISOString() });

        const webTasks: Array<() => Promise<LoggedEngineExecution>> = [];
        const secondaryWebHosts = preliminaryAssets.eligible_web_urls
          .filter((u) => u !== target.base_url)
          .slice(0, 2);

        if (engines.has('http')) {
          webTasks.push(() =>
            runLoggedEngine(scanId, 'HTTP_SECURITY', 'Web assessment', 15000, target.base_url, scanSignal, (signal) =>
              runWebScan(target.base_url, target.normalized_host, signal)
            )
          );
          for (const subUrl of secondaryWebHosts) {
            let subHost = target.normalized_host;
            try {
              subHost = new URL(subUrl).hostname;
            } catch {
              // keep normalized_host
            }
            webTasks.push(() =>
              runLoggedEngine(scanId, `HTTP_SECURITY_${subHost}`, 'Web assessment', 12000, subUrl, scanSignal, (signal) =>
                runWebScan(subUrl, subHost, signal)
              )
            );
          }
        }
        if (engines.has('tls')) {
          webTasks.push(() =>
            runLoggedEngine(scanId, 'SSL_TLS_ANALYSIS', 'Web assessment', 12000, target.base_url, scanSignal, (signal) =>
              runTlsScan(target.base_url, signal)
            )
          );
        }
        if (engines.has('technology')) {
          webTasks.push(() =>
            runLoggedEngine(scanId, 'TECHNOLOGY_DETECTION', 'Web assessment', 15000, target.base_url, scanSignal, (signal) =>
              runTechnologyScan(target.base_url, target.normalized_host, signal, preliminaryAssets.eligible_endpoints)
            )
          );
        }

        const webOutcomes = await runWithBoundedConcurrency(webTasks, settings.concurrentLimit);
        let webItems = 0;
        let webFailed = true;
        let webTimedOut = false;
        let webErr: string | null = null;

        for (const outcome of webOutcomes) {
          moduleResults.push(outcome.moduleResult);
          standardizedModules.push(outcome.standardized);
          toolsUsed.add(outcome.moduleResult.tool_used);
          webItems += countDiscoveredItems(outcome.moduleResult);
          if (outcome.moduleResult.status !== 'failed') webFailed = false;
          if (outcome.standardized.status === 'TIMEOUT') webTimedOut = true;
          if (outcome.moduleResult.error && !webErr) webErr = outcome.moduleResult.error;
        }

        updateStageState(scanId, 'web_assessment', {
          status: webFailed ? (webTimedOut ? 'timeout' : 'failed') : 'completed',
          items_discovered: webItems,
          duration_ms: Date.now() - stStart,
          error_message: webFailed ? webErr : webErr ? `Partial warning: ${webErr}` : null,
          completed_at: new Date().toISOString(),
        });
      }

      if (engines.has('owasp')) {
        checkControl();
        const stStart = Date.now();
        updateStageState(scanId, 'owasp_assessment', { status: 'running', started_at: new Date().toISOString() });

        if (profile === 'owasp' || profile === 'full' || profile === 'web' || profile === 'config' || profile === 'custom') {
          updateStep('OWASP assessment');
          const mode: OwaspSuiteMode = profile === 'config' ? 'owasp-misconfig' : 'owasp-full';
          const owaspStart = Date.now();
          const owaspStartIso = new Date().toISOString();
          const owaspLog = db
            .prepare(`
              INSERT INTO scanner_execution_logs (scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, started_at)
              VALUES (?, 'OWASP_TOP10_SUITE', 'OWASP assessment', 'running', 1, 0, 0, ?)
            `)
            .run(scanId, owaspStartIso);
          const owaspLogId = Number(owaspLog.lastInsertRowid);

          try {
            const owaspReport = await withTimeoutAndSignal(
              'OWASP_TOP10_SUITE',
              45000,
              scanSignal,
              (signal) =>
                runOwaspOrchestratedAssessment(target.base_url, target.normalized_host, mode, {
                  maxRequests: settings.owaspMaxRequests,
                  delayMs: settings.delayMs,
                  ...(options?.owaspOptions || {}),
                  ...(preliminaryAssets.eligible_endpoints.length > 0
                    ? { seedEndpoints: preliminaryAssets.eligible_endpoints }
                    : {}),
                  signal,
                })
            );

            for (const m of owaspReport.modules) {
              moduleResults.push(m);
              toolsUsed.add(m.tool_used);
              standardizedModules.push({
                module_name: m.scan_type,
                status: m.status === 'failed' ? 'FAILED' : 'COMPLETED',
                started_at: owaspStartIso,
                completed_at: m.timestamp,
                duration: m.duration_ms,
                results: m.status === 'failed' ? null : m,
                error: m.error || null,
                retry_count: 0,
              });
            }
            owaspCategoryCounts = owaspReport.category_counts;
            db.prepare(`
              UPDATE scanner_execution_logs
              SET status = 'completed', duration_ms = ?, items_discovered = ?, completed_at = ?
              WHERE id = ?
            `).run(Date.now() - owaspStart, owaspReport.normalized_findings.length, new Date().toISOString(), owaspLogId);
            updateStageState(scanId, 'owasp_assessment', {
              status: 'completed',
              items_discovered: owaspReport.normalized_findings.length,
              duration_ms: Date.now() - stStart,
              completed_at: new Date().toISOString(),
            });
          } catch (owaspErr) {
            if (owaspErr instanceof ScanCancelledError || owaspErr instanceof ScanDurationExceededError) {
              throw owaspErr;
            }
            const isTimeout = owaspErr instanceof ModuleTimeoutError;
            const errMsg = redactSensitiveText(owaspErr instanceof Error ? owaspErr.message : 'OWASP suite failed');
            logServerError({
              scanId,
              moduleName: 'OWASP_TOP10_SUITE',
              functionName: 'executeScanPipeline',
              errorCategory: isTimeout ? 'scanner_timeout' : 'scanner_failure',
              error: owaspErr,
              message: errMsg,
              recoveryStatus: 'module_failed_isolated',
            });
            db.prepare(`
              UPDATE scanner_execution_logs
              SET status = ?, duration_ms = ?, error_message = ?, completed_at = ?
              WHERE id = ?
            `).run(isTimeout ? 'timeout' : 'failed', Date.now() - owaspStart, errMsg, new Date().toISOString(), owaspLogId);
            updateStageState(scanId, 'owasp_assessment', {
              status: isTimeout ? 'timeout' : 'failed',
              duration_ms: Date.now() - stStart,
              error_message: errMsg,
              completed_at: new Date().toISOString(),
            });
          }

          if (!engines.has('http')) {
            checkControl();
            const exec = await runLoggedEngine(
              scanId,
              'OWASP_SAFE_CHECKS',
              'OWASP Probes',
              12000,
              target.base_url,
              scanSignal,
              (signal) => runOwaspScan(target.base_url, target.normalized_host, signal)
            );
            moduleResults.push(exec.moduleResult);
            standardizedModules.push(exec.standardized);
            toolsUsed.add(exec.moduleResult.tool_used);
          }
        }
      }
    }

    checkControl();
    updateStep('Verifying Findings, Asset Inventory & Coverage');
    const persistNow = new Date().toISOString();

    await ensureBaselineKnowledgeSeeded();
    const finalAssets: AssetInventorySummary = buildAndPersistAssetInventory(scanId, target, moduleResults);
    const rawFindingsToVerify: ScannerFindingInput[] = deduplicatedOwaspFindings
      ? deduplicatedOwaspFindings
      : moduleResults.flatMap((m) => m.findings);
    const verificationReport = verifyAndNormalizeFindings(rawFindingsToVerify, moduleResults);
    const coverageRecord = computeScanCoverage({
      scanId,
      target,
      moduleResults,
      assetSummary: finalAssets,
      verifiedFindings: verificationReport.findings,
      expectedEnginesCount: totalModules,
    });

    const existingFindingKeys = new Set<string>();
    if (isRecovery) {
      const existingRows = db
        .prepare('SELECT finding_uid, title, affected_component FROM findings WHERE scan_id = ?')
        .all(scanId) as Array<{ finding_uid: string | null; title: string; affected_component: string }>;
      for (const r of existingRows) {
        existingFindingKeys.add(`${r.finding_uid || ''}::${r.title}::${r.affected_component}`);
      }
    }

    const insertModuleResult = db.prepare(`
      INSERT INTO scan_module_results (
        scan_id, module_name, status, duration_ms, tool_used, metadata_json, error_message,
        started_at, completed_at, retry_count, created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertFinding = db.prepare(`
      INSERT INTO findings (
        scan_id, target_id, finding_uid, title, category, owasp_code, scanner_module,
        severity, confidence, verification_status, detection_status, validation_status, remediation_status,
        remediation_priority, remediation_priority_rank, cvss_score, cvss_vector,
        cvss_v4_score, cvss_v4_vector, cve_id, cwe_id, cpe_uri, kev_listed, kev_notes,
        detection_source, finding_kind, phase6_status, asset_id, affected_component,
        http_method, parameter, technical_description, evidence, expected_behavior,
        actual_behavior, impact, business_impact, remediation, limitations,
        references_json, classification_rationale, verification_notes, raw_evidence_ref,
        corroborating_engines_json, evidence_completeness_score, knowledge_sources_json,
        first_detected_at, last_verified_at, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertKnowledgeLink = db.prepare(`
      INSERT INTO finding_knowledge_links (finding_id, knowledge_id, relevance_score, usage_context, created_at)
      VALUES (?, ?, ?, 'verification_pipeline', ?)
    `);

    const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

    const insertTx = db.transaction(() => {
      for (const modRes of moduleResults) {
        const meta = (modRes.metadata || {}) as Record<string, unknown>;
        if (isRecovery) {
          db.prepare('DELETE FROM scan_module_results WHERE scan_id = ? AND module_name = ?').run(scanId, modRes.scan_type);
        }
        insertModuleResult.run(
          scanId,
          modRes.scan_type,
          modRes.status,
          modRes.duration_ms,
          modRes.tool_used,
          modRes.metadata ? JSON.stringify(modRes.metadata) : null,
          modRes.error || null,
          typeof meta.started_at === 'string' ? meta.started_at : persistNow,
          typeof meta.completed_at === 'string' ? meta.completed_at : persistNow,
          typeof meta.retry_count === 'number' ? meta.retry_count : 0,
          persistNow
        );
      }

      for (const enriched of verificationReport.findings) {
        const dedupKey = `${enriched.finding_uid || ''}::${enriched.title}::${enriched.affected_component}`;
        if (isRecovery && existingFindingKeys.has(dedupKey)) {
          continue;
        }
        existingFindingKeys.add(dedupKey);
        severityCounts[enriched.severity] += 1;
        const fRes = insertFinding.run(
          scanId,
          target.id,
          enriched.finding_uid,
          enriched.title,
          enriched.category,
          enriched.owasp_code || null,
          enriched.scanner_module,
          enriched.severity,
          enriched.confidence,
          enriched.verification_status,
          enriched.detection_status,
          enriched.validation_status,
          enriched.remediation_priority,
          enriched.remediation_priority_rank,
          enriched.cvss_score,
          enriched.cvss_vector,
          enriched.cvss_v4_score,
          enriched.cvss_v4_vector,
          enriched.cve_id,
          enriched.cwe_id,
          enriched.cpe_uri,
          enriched.kev_listed ? 1 : 0,
          enriched.kev_notes,
          enriched.detection_source,
          enriched.finding_kind,
          enriched.phase6_status,
          enriched.asset_id,
          enriched.affected_component,
          enriched.http_method || null,
          enriched.parameter || null,
          enriched.technical_description || null,
          enriched.evidence,
          enriched.expected_behavior || null,
          enriched.actual_behavior || null,
          enriched.impact,
          enriched.business_impact,
          enriched.remediation,
          enriched.limitations,
          enriched.references ? JSON.stringify(enriched.references) : null,
          enriched.classification_rationale,
          enriched.verification_notes,
          enriched.raw_evidence_ref,
          JSON.stringify(enriched.corroborating_engines),
          enriched.evidence_completeness_score,
          enriched.knowledge_sources_json,
          persistNow,
          persistNow,
          persistNow,
          persistNow
        );
        const insertedFindingId = Number(fRes.lastInsertRowid);
        for (const ks of enriched.knowledge_sources || []) {
          insertKnowledgeLink.run(insertedFindingId, ks.knowledge_id, ks.relevance_score ?? 0.5, persistNow);
        }
      }

      persistScanCoverage(coverageRecord);
    });
    insertTx();

    // Stage: Gemini AI analysis (+ optional Deep Research)
    checkControl();
    const shouldRunLlm =
      settings.aiAnalysisEnabled &&
      (engines.has('llm') || engines.has('deep_research') || profile === 'custom');

    let llmStatus: 'completed' | 'skipped' | 'failed' = 'skipped';
    if (shouldRunLlm) {
      updateStep('Gemini AI analysis');
      const llmLogStart = Date.now();
      const llmStartedIso = new Date().toISOString();
      updateStageState(scanId, 'gemini_ai_analysis', { status: 'running', started_at: llmStartedIso });
      const llmLogRow = db
        .prepare(`
          INSERT INTO scanner_execution_logs (scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, started_at)
          VALUES (?, 'MULTI_AGENT_LLM', 'Gemini AI analysis', 'running', 1, 0, 0, ?)
        `)
        .run(scanId, llmStartedIso);
      const llmLogId = Number(llmLogRow.lastInsertRowid);

      const persistedScan = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as ScanRecord;
      const persistedFindings = db
        .prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC')
        .all(scanId) as FindingRecord[];

      try {
        const llmRes = await runMultiAgentAnalysis({
          scan: persistedScan,
          target,
          assetSummary: finalAssets,
          moduleResults,
          findings: persistedFindings,
        });
        llmStatus = llmRes.llmStatus === 'completed' ? 'completed' : llmRes.llmStatus === 'skipped' ? 'skipped' : 'failed';
        let aiItems = llmRes.agentOutputs.filter((a) => a.status === 'completed').length;

        if (engines.has('deep_research') && !cancelledScanIds.has(scanId) && !scanSignal.aborted) {
          const isLab = target.environment === 'lab' || target.base_url.includes('/lab');
          const drOut = await runDeepResearchSession({
            scanId,
            targetId: target.id,
            codebaseScope: isLab ? 'server/labRoutes.ts' : 'server',
            enableOsvLookup: false,
            enableBenignLocalHttp: isLab,
            enableAiReasoning: settings.aiAnalysisEnabled,
            createdBy: userId,
          });
          deepResearchSessionId = drOut.sessionId;
          toolsUsed.add('PHASE4_DEEP_RESEARCH');
          aiItems += 1;
        }

        const llmCompletedIso = new Date().toISOString();
        db.prepare(`
          UPDATE scanner_execution_logs
          SET status = ?, duration_ms = ?, items_discovered = ?, completed_at = ?
          WHERE id = ?
        `).run(
          llmStatus === 'skipped' ? 'skipped' : llmStatus === 'completed' ? 'completed' : 'failed',
          Date.now() - llmLogStart,
          aiItems,
          llmCompletedIso,
          llmLogId
        );
        updateStageState(scanId, 'gemini_ai_analysis', {
          status: llmStatus === 'skipped' ? 'skipped' : llmStatus === 'completed' ? 'completed' : 'failed',
          items_discovered: aiItems,
          duration_ms: Date.now() - llmLogStart,
          completed_at: llmCompletedIso,
        });
      } catch (llmErr) {
        llmStatus = 'failed';
        const errMsg = redactSensitiveText(llmErr instanceof Error ? llmErr.message : 'Multi-agent LLM analysis failed');
        logServerError({
          scanId,
          moduleName: 'MULTI_AGENT_LLM',
          functionName: 'executeScanPipeline',
          errorCategory: 'gemini_error',
          error: llmErr,
          message: errMsg,
          recoveryStatus: 'deterministic_findings_preserved',
        });
        db.prepare(`
          UPDATE scanner_execution_logs
          SET status = 'failed', duration_ms = ?, error_message = ?, completed_at = ?
          WHERE id = ?
        `).run(Date.now() - llmLogStart, errMsg, new Date().toISOString(), llmLogId);
        updateStageState(scanId, 'gemini_ai_analysis', {
          status: 'failed',
          duration_ms: Date.now() - llmLogStart,
          error_message: errMsg,
          completed_at: new Date().toISOString(),
        });
      }
    } else {
      db.prepare('UPDATE scans SET llm_status = ? WHERE id = ?').run('skipped', scanId);
      updateStageState(scanId, 'gemini_ai_analysis', {
        status: 'skipped',
        error_message: 'Gemini AI analysis disabled in configuration',
      });
    }

    // Stage: Report generation
    checkControl();
    let reportReference: string | null = null;
    if (settings.reportEnabled) {
      updateStep('Report generation');
      const repStart = Date.now();
      const repStartIso = new Date().toISOString();
      updateStageState(scanId, 'report_generation', { status: 'running', started_at: repStartIso });
      try {
        const persistedScan = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as ScanRecord;
        const persistedFindings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(scanId) as FindingRecord[];
        const persistedAssets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(scanId) as ScanAssetRecord[];
        const persistedLogs = db.prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC').all(scanId) as ScannerExecutionLogRecord[];
        const persistedLlm = db.prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC').all(scanId) as LlmAnalysisRecord[];
        const persistedCorr = db.prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC').all(scanId) as FindingCorrelationRecord[];
        const persistedCov = db.prepare('SELECT * FROM scan_coverage WHERE scan_id = ?').get(scanId) as ScanCoverageRecord | undefined;

        await buildScanPdfBuffer(persistedScan, target, persistedFindings, {
          assets: persistedAssets,
          executionLogs: persistedLogs,
          llmAnalyses: persistedLlm,
          correlations: persistedCorr,
          coverage: persistedCov || null,
        });
        reportReference = `/api/reports/scan/${scanId}/pdf`;

        db.prepare(`
          INSERT INTO scanner_execution_logs (scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, started_at, completed_at)
          VALUES (?, 'REPORT_GENERATION', 'Report generation', 'completed', 1, ?, 1, ?, ?)
        `).run(scanId, Date.now() - repStart, repStartIso, new Date().toISOString());

        updateStageState(scanId, 'report_generation', {
          status: 'completed',
          items_discovered: 1,
          duration_ms: Date.now() - repStart,
          completed_at: new Date().toISOString(),
        });
      } catch (repErr) {
        const repErrMsg = repErr instanceof Error ? repErr.message : 'PDF verification failed';
        logServerError({
          scanId,
          moduleName: 'REPORT_GENERATION',
          functionName: 'executeScanPipeline',
          errorCategory: 'pdf_export_error',
          error: repErr,
          message: repErrMsg,
          recoveryStatus: 'scan_data_preserved',
        });
        updateStageState(scanId, 'report_generation', {
          status: 'failed',
          duration_ms: Date.now() - repStart,
          error_message: repErrMsg,
          completed_at: new Date().toISOString(),
        });
      }
    } else {
      updateStageState(scanId, 'report_generation', {
        status: 'skipped',
        error_message: 'Report generation disabled in configuration',
      });
    }

    checkControl();
    const completedAt = new Date().toISOString();
    const durationMs = Date.now() - startMs;
    const allModulesFailed = moduleResults.length > 0 && moduleResults.every((m) => m.status === 'failed');
    const finalStatus = allModulesFailed ? 'failed' : 'completed';
    const combinedError = allModulesFailed
      ? moduleResults.map((m) => `${m.scan_type}: ${m.error || 'failed'}`).join('; ')
      : null;

    const finalStages = (activeStagesMap.get(scanId) || []).map((s) => ({ ...s }));
    const summaryObj = {
      started_at: startedAt,
      completed_at: completedAt,
      duration_ms: durationMs,
      severity_counts: severityCounts,
      owasp_category_counts: owaspCategoryCounts,
      asset_inventory: finalAssets,
      deep_research_session_id: deepResearchSessionId,
      report_reference: reportReference,
      stages: finalStages,
      standardized_modules: standardizedModules.map((s) => ({
        module_name: s.module_name,
        status: s.status,
        started_at: s.started_at,
        completed_at: s.completed_at,
        duration: s.duration,
        error: s.error,
        retry_count: s.retry_count,
      })),
      verification_summary: {
        raw_count: verificationReport.raw_count,
        verified_count: verificationReport.verified_count,
        duplicates_merged: verificationReport.duplicates_merged,
        downgraded_count: verificationReport.downgraded_count,
        confirmed_count: verificationReport.confirmed_count,
        potential_count: verificationReport.potential_count,
        manual_review_count: verificationReport.manual_review_count,
      },
      scan_coverage: coverageRecord,
      llm_status: llmStatus,
      modules: moduleResults.map((m) => ({
        scan_type: m.scan_type,
        status: m.status,
        duration_ms: m.duration_ms,
        tool_used: m.tool_used,
        findings_count: m.findings.length,
        metadata: m.metadata || null,
        error: m.error || null,
      })),
    };

    db.prepare(`
      UPDATE scans
      SET status = ?,
          completed_at = ?,
          duration_ms = ?,
          tools_used = ?,
          stages_json = ?,
          summary_json = ?,
          llm_status = ?,
          report_reference = ?,
          recovery_status = ?,
          error_message = ?
      WHERE id = ? AND status IN ('queued', 'running')
    `).run(
      finalStatus,
      completedAt,
      durationMs,
      JSON.stringify(Array.from(toolsUsed)),
      JSON.stringify(finalStages),
      JSON.stringify(summaryObj),
      llmStatus,
      reportReference,
      isRecovery ? 'recovered' : 'none',
      combinedError,
      scanId
    );

    db.prepare('UPDATE targets SET last_scanned_at = ? WHERE id = ?').run(completedAt, target.id);
  } catch (err) {
    if (err instanceof ScanCancelledError || cancelledScanIds.has(scanId)) {
      return;
    }
    const now = new Date().toISOString();
    const isDurationTimeout = err instanceof ScanDurationExceededError;
    const msg = redactSensitiveText(err instanceof Error ? err.message : 'Unexpected scan execution error');
    logServerError({
      scanId,
      moduleName: 'orchestrator',
      functionName: 'executeScanPipeline',
      errorCategory: isDurationTimeout ? 'scanner_timeout' : 'scanner_failure',
      error: err,
      message: msg,
      recoveryStatus: 'recoverable_scan_failed',
    });

    const liveStages = activeStagesMap.get(scanId) || [];
    for (const st of liveStages) {
      if (st.status === 'running') {
        st.status = isDurationTimeout ? 'timeout' : 'failed';
        st.error_message = msg;
        st.completed_at = now;
      } else if (st.status === 'pending') {
        st.status = 'skipped';
        st.error_message = 'Skipped due to scan termination';
      }
    }
    db.prepare(`
      UPDATE scans
      SET status = 'failed',
          completed_at = ?,
          duration_ms = ?,
          stages_json = ?,
          summary_json = COALESCE(summary_json, ?),
          recovery_status = 'failed_recoverable',
          error_message = ?
      WHERE id = ? AND status IN ('queued', 'running')
    `).run(now, Date.now() - startMs, JSON.stringify(liveStages), JSON.stringify({ stages: liveStages }), msg, scanId);
  }
}
