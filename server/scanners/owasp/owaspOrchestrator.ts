import type { OwaspScanOptions, ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import { runAccessControlAssessment } from './accessControlEngine.ts';
import { runAuthSessionAssessment } from './authSessionEngine.ts';
import { discoverTargetSurface } from './discovery.ts';
import { deduplicateFindings } from './evidenceEngine.ts';
import { ControlledHttpClient } from './httpClient.ts';
import { runMisconfigurationAssessment } from './misconfigEngine.ts';
import {
  runExceptionHandlingAssessment,
  runInsecureDesignAssessment,
  runIntegrityAssessment,
  runLoggingAssessment,
  runSupplyChainAssessment,
} from './owaspSuiteEngines.ts';
import { runSqliAssessment } from './sqliEngine.ts';
import { runXssAssessment } from './xssEngine.ts';

export type OwaspSuiteMode =
  | 'owasp-full'
  | 'owasp-sqli'
  | 'owasp-xss'
  | 'owasp-access-control'
  | 'owasp-auth'
  | 'owasp-misconfig';

export interface OwaspOrchestratedReport {
  mode: OwaspSuiteMode;
  target: string;
  duration_ms: number;
  requests_used: number;
  modules: ScannerModuleResult[];
  normalized_findings: ScannerFindingInput[];
  category_counts: Record<string, number>;
  severity_counts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO', number>;
}

export async function runOwaspOrchestratedAssessment(
  baseUrl: string,
  allowedHost: string,
  mode: OwaspSuiteMode,
  options?: OwaspScanOptions & { signal?: AbortSignal; seedEndpoints?: string[] }
): Promise<OwaspOrchestratedReport> {
  const started = Date.now();
  const signal = options?.signal;
  const client = new ControlledHttpClient({
    allowedHost,
    maxRequests: options?.maxRequests ?? (mode === 'owasp-full' ? 65 : 30),
    delayMs: options?.delayMs ?? 25,
    timeoutMs: options?.timeoutMs ?? 4500,
    signal,
  });

  const seedEndpoints = options?.seedEndpoints || [];
  const surface = await discoverTargetSurface(
    baseUrl,
    client,
    seedEndpoints.length > 0 ? Math.min(12, 5 + seedEndpoints.length) : 5,
    seedEndpoints
  );
  const modules: ScannerModuleResult[] = [];

  const shouldRun = (key: string) => {
    if (mode === 'owasp-full') {
      if (options?.modules && options.modules.length > 0) {
        return options.modules.includes(key as never);
      }
      return true;
    }
    return false;
  };

  const runIsolatedSubEngine = async (engineType: string, runner: () => Promise<ScannerModuleResult>) => {
    if (signal?.aborted) {
      modules.push({
        target: baseUrl,
        scan_type: engineType,
        timestamp: new Date().toISOString(),
        status: 'failed',
        duration_ms: 0,
        tool_used: engineType,
        error: 'Aborted by scan cancellation or timeout',
        findings: [],
      });
      return;
    }
    const subStart = Date.now();
    try {
      modules.push(await runner());
    } catch (err) {
      modules.push({
        target: baseUrl,
        scan_type: engineType,
        timestamp: new Date().toISOString(),
        status: 'failed',
        duration_ms: Date.now() - subStart,
        tool_used: engineType,
        error: err instanceof Error ? err.message : `${engineType} failed`,
        findings: [],
      });
    }
  };

  if (mode === 'owasp-access-control' || shouldRun('A01')) {
    await runIsolatedSubEngine('OWASP_A01_ACCESS_CONTROL', () => runAccessControlAssessment(surface, client, options));
  }
  if (mode === 'owasp-misconfig' || shouldRun('A02') || shouldRun('A04')) {
    await runIsolatedSubEngine('OWASP_A02_A04_MISCONFIG', () => runMisconfigurationAssessment(surface, client, allowedHost));
  }
  if (shouldRun('A03')) {
    await runIsolatedSubEngine('OWASP_A03_SUPPLY_CHAIN', () => runSupplyChainAssessment(surface, allowedHost));
  }
  if (mode === 'owasp-sqli' || shouldRun('A05') || shouldRun('sqli')) {
    await runIsolatedSubEngine('OWASP_A05_SQLI', () => runSqliAssessment(surface, client));
  }
  if (mode === 'owasp-xss' || shouldRun('A05') || shouldRun('xss')) {
    await runIsolatedSubEngine('OWASP_A05_XSS', () => runXssAssessment(surface, client));
  }
  if (shouldRun('A06')) {
    await runIsolatedSubEngine('OWASP_A06_INSECURE_DESIGN', () => runInsecureDesignAssessment(surface, client));
  }
  if (mode === 'owasp-auth' || shouldRun('A07')) {
    await runIsolatedSubEngine('OWASP_A07_AUTH_SESSION', () => runAuthSessionAssessment(surface, client, options));
  }
  if (shouldRun('A08')) {
    await runIsolatedSubEngine('OWASP_A08_INTEGRITY', () => runIntegrityAssessment(surface));
  }
  if (shouldRun('A09')) {
    await runIsolatedSubEngine('OWASP_A09_LOGGING', () => runLoggingAssessment(surface));
  }
  if (shouldRun('A10')) {
    await runIsolatedSubEngine('OWASP_A10_EXCEPTION_HANDLING', () => runExceptionHandlingAssessment(surface, client));
  }

  const combinedFindings = modules.flatMap((m) => m.findings);
  const normalized_findings = deduplicateFindings(combinedFindings);

  const category_counts: Record<string, number> = {};
  const severity_counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

  for (const f of normalized_findings) {
    const code = f.owasp_code || 'OTHER';
    category_counts[code] = (category_counts[code] || 0) + 1;
    severity_counts[f.severity] += 1;
  }

  return {
    mode,
    target: baseUrl,
    duration_ms: Date.now() - started,
    requests_used: client.getRequestsUsed(),
    modules,
    normalized_findings,
    category_counts,
    severity_counts,
  };
}
