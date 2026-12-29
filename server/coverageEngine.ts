import type { AssetInventorySummary } from './correlationEngine.ts';
import { db } from './db.ts';
import type {
  AssessmentOutcome,
  ScanCoverageRecord,
  ScannerFindingInput,
  ScannerModuleResult,
  TargetRecord,
} from './types.ts';

export interface CoverageComputationInput {
  scanId: number;
  target: TargetRecord;
  moduleResults: ScannerModuleResult[];
  assetSummary: AssetInventorySummary;
  verifiedFindings: ScannerFindingInput[];
  expectedEnginesCount: number;
}

export function computeScanCoverage(input: CoverageComputationInput): ScanCoverageRecord {
  const { scanId, target, moduleResults, assetSummary, verifiedFindings, expectedEnginesCount } = input;
  const now = new Date().toISOString();

  const totalHosts = Math.max(1, assetSummary.subdomains + 1);
  const completedMods = moduleResults.filter((m) => m.status === 'completed' || m.status === 'partial');
  const failedMods = moduleResults.filter((m) => m.status === 'failed' || m.status === 'unavailable');
  const skippedCount = Math.max(0, expectedEnginesCount - moduleResults.length);

  // Determine whether the primary host was unreachable across executed modules
  const connectionErrors = failedMods
    .map((m) => `${m.scan_type}: ${m.error || 'Execution error'}`)
    .filter(Boolean);

  const portMod = moduleResults.find((m) => m.scan_type === 'TCP_PORT_SCAN');
  const hostReachableFlag = portMod?.metadata?.host_reachable;
  const targetUnreachable =
    completedMods.length === 0 &&
    (hostReachableFlag === false ||
      connectionErrors.some((e) => /ECONNREFUSED|ENOTFOUND|ETIMEDOUT|timeout|unreachable/i.test(e)));

  const hostsAssessed = targetUnreachable ? 0 : Math.min(totalHosts, Math.max(1, assetSummary.live_hosts));
  const hostsUnavailable = Math.max(0, totalHosts - hostsAssessed);

  // Endpoint & parameter testing coverage
  const discoveredEndpoints = Math.max(assetSummary.endpoints, 1);
  const testedEndpointSet = new Set<string>();
  const testedParamSet = new Set<string>();

  for (const mod of completedMods) {
    const meta = mod.metadata || {};
    if (Array.isArray(meta.outcomes)) {
      for (const o of meta.outcomes as Array<{ endpoint?: string; parameter?: string }>) {
        if (o.endpoint) testedEndpointSet.add(o.endpoint.toLowerCase());
        if (o.parameter) testedParamSet.add(o.parameter.toLowerCase());
      }
    }
    for (const f of mod.findings) {
      if (f.affected_component && f.detection_status !== 'NOT_TESTED') {
        testedEndpointSet.add(f.affected_component.split('?')[0].toLowerCase());
      }
      if (f.parameter) {
        for (const p of f.parameter.split(',')) {
          const trimmed = p.trim().toLowerCase();
          if (trimmed) testedParamSet.add(trimmed);
        }
      }
    }
  }

  // Account for root URL checks if HTTP/TLS/Misconfig completed
  if (completedMods.some((m) => ['HTTP_SECURITY', 'SSL_TLS_ANALYSIS', 'MISCONFIG_ENGINE'].includes(m.scan_type))) {
    testedEndpointSet.add(target.base_url.toLowerCase());
  }

  const endpointsTested = Math.min(discoveredEndpoints, Math.max(completedMods.length > 0 ? 1 : 0, testedEndpointSet.size));
  const endpointsNotTested = Math.max(0, discoveredEndpoints - endpointsTested);

  const parametersDiscovered = assetSummary.parameters;
  const parametersAssessed = Math.min(parametersDiscovered, testedParamSet.size);

  // Untested items inventory (explicit transparency against false negatives)
  const untestedAssets: string[] = [];
  for (const f of verifiedFindings) {
    if (f.detection_status === 'NOT_TESTED' || f.validation_status === 'NOT_TESTED') {
      untestedAssets.push(`${f.scanner_module}: ${f.title}`);
    }
  }
  if (endpointsNotTested > 0) {
    untestedAssets.push(`${endpointsNotTested} discovered endpoint(s) exceeded module probe budget or required authentication.`);
  }
  if (parametersDiscovered > parametersAssessed) {
    untestedAssets.push(`${parametersDiscovered - parametersAssessed} discovered parameter(s) were not actively probed in this profile.`);
  }
  if (skippedCount > 0) {
    untestedAssets.push(`${skippedCount} planned engine(s) skipped by profile or configuration.`);
  }

  const totalChecksPlanned = Math.max(1, expectedEnginesCount, completedMods.length + failedMods.length + skippedCount);
  const checkRatio = completedMods.length / totalChecksPlanned;
  const endpointRatio = discoveredEndpoints > 0 ? endpointsTested / discoveredEndpoints : checkRatio;
  const coveragePercentage = targetUnreachable
    ? 0
    : Math.min(100, Math.max(0, Math.round((checkRatio * 0.7 + endpointRatio * 0.3) * 100)));

  const actionableFindings = verifiedFindings.filter(
    (f) => f.severity !== 'INFO' && f.detection_status !== 'NOT_TESTED' && f.detection_status !== 'ERROR'
  );

  let assessmentOutcome: AssessmentOutcome;
  if (targetUnreachable) {
    assessmentOutcome = 'TARGET_UNAVAILABLE';
  } else if (completedMods.length === 0 && failedMods.length > 0) {
    assessmentOutcome = 'SCAN_FAILED';
  } else if (completedMods.length === 0) {
    assessmentOutcome = 'NOT_TESTED';
  } else if (actionableFindings.length > 0) {
    assessmentOutcome = 'VULNERABILITIES_OBSERVED';
  } else {
    assessmentOutcome = 'NO_VULNERABILITY_DETECTED';
  }

  const notes =
    assessmentOutcome === 'NO_VULNERABILITY_DETECTED'
      ? `Completed ${completedMods.length}/${totalChecksPlanned} module(s) covering ${coveragePercentage}% of planned checks/endpoints with zero actionable findings observed. Absence of automated findings does NOT guarantee complete security; authenticated business logic and zero-day flaws remain out of scope.`
      : assessmentOutcome === 'TARGET_UNAVAILABLE'
        ? `Target host (${target.normalized_host}) was unreachable during assessment; security posture could not be determined.`
        : `Completed ${completedMods.length}/${totalChecksPlanned} module(s); ${failedMods.length} failed, ${skippedCount} skipped. Assessed ${endpointsTested}/${discoveredEndpoints} endpoints and ${parametersAssessed}/${parametersDiscovered} parameters.`;

  return {
    scan_id: scanId,
    total_in_scope_hosts: totalHosts,
    hosts_assessed: hostsAssessed,
    hosts_unavailable: hostsUnavailable,
    endpoints_discovered: discoveredEndpoints,
    endpoints_tested: endpointsTested,
    endpoints_not_tested: endpointsNotTested,
    parameters_discovered: parametersDiscovered,
    parameters_assessed: parametersAssessed,
    checks_completed: completedMods.length,
    checks_failed: failedMods.length,
    checks_skipped: skippedCount,
    coverage_percentage: coveragePercentage,
    assessment_outcome: assessmentOutcome,
    untested_assets_json: JSON.stringify(untestedAssets),
    scanner_errors_json: JSON.stringify(connectionErrors),
    notes,
    created_at: now,
  };
}

export function persistScanCoverage(record: ScanCoverageRecord): void {
  db.prepare(`
    INSERT INTO scan_coverage (
      scan_id, total_in_scope_hosts, hosts_assessed, hosts_unavailable,
      endpoints_discovered, endpoints_tested, endpoints_not_tested,
      parameters_discovered, parameters_assessed,
      checks_completed, checks_failed, checks_skipped,
      coverage_percentage, assessment_outcome, untested_assets_json, scanner_errors_json, notes, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(scan_id) DO UPDATE SET
      total_in_scope_hosts = excluded.total_in_scope_hosts,
      hosts_assessed = excluded.hosts_assessed,
      hosts_unavailable = excluded.hosts_unavailable,
      endpoints_discovered = excluded.endpoints_discovered,
      endpoints_tested = excluded.endpoints_tested,
      endpoints_not_tested = excluded.endpoints_not_tested,
      parameters_discovered = excluded.parameters_discovered,
      parameters_assessed = excluded.parameters_assessed,
      checks_completed = excluded.checks_completed,
      checks_failed = excluded.checks_failed,
      checks_skipped = excluded.checks_skipped,
      coverage_percentage = excluded.coverage_percentage,
      assessment_outcome = excluded.assessment_outcome,
      untested_assets_json = excluded.untested_assets_json,
      scanner_errors_json = excluded.scanner_errors_json,
      notes = excluded.notes
  `).run(
    record.scan_id,
    record.total_in_scope_hosts,
    record.hosts_assessed,
    record.hosts_unavailable,
    record.endpoints_discovered,
    record.endpoints_tested,
    record.endpoints_not_tested,
    record.parameters_discovered,
    record.parameters_assessed,
    record.checks_completed,
    record.checks_failed,
    record.checks_skipped,
    record.coverage_percentage,
    record.assessment_outcome,
    record.untested_assets_json,
    record.scanner_errors_json,
    record.notes,
    record.created_at
  );
}
