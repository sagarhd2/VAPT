import crypto from 'node:crypto';
import { inferCweId } from './cveIntelligence.ts';
import { retrieveKnowledgeForFindingSync, toKnowledgeAttributions } from './knowledgeRag.ts';
import type {
  Confidence,
  DetectionStatus,
  FindingKind,
  FindingRecord,
  KnowledgeSourceAttribution,
  Phase6VerificationStatus,
  ScannerFindingInput,
  ScannerModuleResult,
  Severity,
  ValidationStatus,
  VerificationStatus,
} from './types.ts';

export interface VerifiedFindingOutput extends ScannerFindingInput {
  finding_uid: string;
  asset_id: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  detection_status: DetectionStatus;
  validation_status: ValidationStatus;
  phase6_status: Phase6VerificationStatus;
  finding_kind: FindingKind;
  classification_rationale: string;
  verification_notes: string;
  raw_evidence_ref: string;
  corroborating_engines: string[];
  evidence_completeness_score: number;
  remediation_priority: string;
  remediation_priority_rank: number;
  business_impact: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_v4_score: number | null;
  cvss_v4_vector: string | null;
  cve_id: string | null;
  cwe_id: string;
  cpe_uri: string | null;
  kev_listed: boolean;
  kev_notes: string | null;
  detection_source: string;
  knowledge_sources: KnowledgeSourceAttribution[];
  knowledge_sources_json: string | null;
}

export interface VerificationPipelineReport {
  raw_count: number;
  verified_count: number;
  duplicates_merged: number;
  downgraded_count: number;
  confirmed_count: number;
  potential_count: number;
  manual_review_count: number;
  findings: VerifiedFindingOutput[];
}

export function redactSensitiveEvidence(input: string): string {
  if (!input) return '';
  return input
    .replace(/(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED_TOKEN]')
    .replace(/((?:password|passwd|pwd|secret|api_key|apikey|token|session_id|connect\.sid)=)([^;\s&"']+)/gi, '$1[REDACTED]')
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '[REDACTED_JWT]');
}

const VULNERABILITY_CLAIM_MODULES = new Set([
  'SQLI_ENGINE',
  'XSS_ENGINE',
  'ACCESS_CONTROL_ENGINE',
  'AUTH_SESSION_ENGINE',
  'EXCEPTION_HANDLING_ENGINE',
]);

const CONFIG_OBSERVATION_MODULES = new Set([
  'HTTP_SECURITY',
  'SSL_TLS_ANALYSIS',
  'TCP_PORT_SCAN',
  'PORT_SCANNER',
  'SUBDOMAIN_RECON',
  'WEB_RECON',
  'TECH_DETECTOR',
  'DIRECTORY_DISCOVERY',
  'MISCONFIG_ENGINE',
  'INSECURE_DESIGN_ENGINE',
  'DESIGN_ENGINE',
  'INTEGRITY_ENGINE',
  'LOGGING_ENGINE',
  'SUPPLY_CHAIN_ENGINE',
  'OWASP_SAFE_CHECKS',
]);

function normalizeComponentKey(component: string): string {
  try {
    const u = new URL(component);
    return `${u.origin}${u.pathname}`.toLowerCase();
  } catch {
    return component.split('?')[0].trim().toLowerCase();
  }
}

export function deriveAssetIdentifier(affectedComponent: string): string {
  if (!affectedComponent) return 'unknown-asset';
  try {
    const u = new URL(affectedComponent);
    return u.host.toLowerCase();
  } catch {
    return affectedComponent.split('/')[0].split('?')[0].trim().toLowerCase() || 'unknown-asset';
  }
}

function normalizeTopicKey(f: ScannerFindingInput): string {
  if (f.cve_id) return `cve::${f.cve_id.toLowerCase()}`;
  const lower = `${f.title} ${f.category}`.toLowerCase();
  if (lower.includes('content-security-policy') || lower.includes('csp')) return 'missing_csp';
  if (lower.includes('x-frame-options')) return 'missing_xfo';
  if (lower.includes('strict-transport-security') || lower.includes('hsts')) return 'missing_hsts';
  if (lower.includes('x-content-type-options')) return 'missing_nosniff';
  if (lower.includes('cookie')) return 'insecure_cookie';
  if (lower.includes('cors')) return 'permissive_cors';
  if (lower.includes('cleartext') || lower.includes('unencrypted http')) return 'cleartext_http';
  if (lower.includes('sql')) return `sqli::${f.parameter || 'none'}`;
  if (lower.includes('xss') || lower.includes('reflection')) return `xss::${f.parameter || 'none'}`;
  if (lower.includes('directory listing')) return 'dir_listing';
  if (lower.includes('stack trace') || lower.includes('unhandled server error')) return 'error_disclosure';
  return `${f.owasp_code || f.category}::${f.title.slice(0, 48).toLowerCase()}`;
}

export function computeEvidenceCompletenessScore(f: ScannerFindingInput): number {
  let score = 0;
  if (f.title && f.title.trim().length >= 8) score += 10;
  if (f.affected_component && f.affected_component.trim().length >= 4) score += 15;
  if (f.scanner_module) score += 10;
  if (f.evidence && f.evidence.trim().length >= 24) score += 25;
  else if (f.evidence && f.evidence.trim().length >= 8) score += 10;
  if (f.expected_behavior && f.expected_behavior.trim().length >= 10) score += 10;
  if (f.actual_behavior && f.actual_behavior.trim().length >= 10) score += 10;
  if (f.http_method || f.parameter !== undefined) score += 5;
  if (f.remediation && f.remediation.trim().length >= 12) score += 10;
  if (f.limitations && f.limitations.trim().length >= 10) score += 5;
  return Math.min(100, score);
}

function buildDeterministicUid(f: ScannerFindingInput): string {
  if (f.finding_uid && f.finding_uid.trim().length > 0) return f.finding_uid.trim();
  const digest = crypto
    .createHash('sha256')
    .update(`${f.scanner_module}::${f.title}::${f.affected_component}::${f.parameter || ''}::${f.cve_id || ''}`)
    .digest('hex')
    .slice(0, 8)
    .toUpperCase();
  return `AV-${digest}`;
}

function inferDefaultsForBehaviors(f: ScannerFindingInput): { expected: string; actual: string } {
  const expected =
    f.expected_behavior ||
    (f.severity === 'INFO'
      ? 'Component behaves within expected operational baseline.'
      : 'Security control or validation rule prevents unsafe response or configuration exposure.');
  const actual =
    f.actual_behavior ||
    (f.evidence ? redactSensitiveEvidence(f.evidence).slice(0, 220) : 'Observed during automated passive/controlled probe.');
  return { expected, actual };
}

function hasBaselineComparisonProof(evidence: string): boolean {
  return /baseline/i.test(evidence) && /(probe|syntax|marker|http\s*\d{3})/i.test(evidence);
}

export function calculateRemediationPriority(input: {
  severity: Severity;
  confidence: Confidence;
  phase6Status: Phase6VerificationStatus;
  kevListed: boolean;
  affectedComponent: string;
  category: string;
}): { rank: number; label: string } {
  const { severity, confidence, phase6Status, kevListed, category } = input;
  if (
    severity === 'INFO' ||
    phase6Status === 'INFORMATIONAL' ||
    phase6Status === 'NOT_TESTED' ||
    phase6Status === 'FALSE_POSITIVE'
  ) {
    return { rank: 5, label: 'Priority 5 — Informational / Tracked' };
  }

  const isConfirmedOrStrong = phase6Status === 'CONFIRMED' && (confidence === 'VERY_HIGH' || confidence === 'HIGH');
  const isWeakConfidence = confidence === 'LOW' || phase6Status === 'UNVERIFIED';
  const isDirectExposure = /injection|xss|access control|secret|sensitive|\.env|\.git|cleartext|cve|sql/i.test(category);

  // Priority 1: Confirmed Critical OR Confirmed/High-Confidence KEV exposure
  if ((severity === 'CRITICAL' && isConfirmedOrStrong) || (kevListed && (severity === 'CRITICAL' || severity === 'HIGH') && !isWeakConfidence)) {
    return { rank: 1, label: 'Priority 1 — Immediate (24h)' };
  }
  // Priority 2: Confirmed High OR Potential Critical (non-low confidence) OR Confirmed High-Exposure Medium
  if (
    (severity === 'HIGH' && isConfirmedOrStrong) ||
    (severity === 'CRITICAL' && !isWeakConfidence) ||
    (severity === 'HIGH' && isDirectExposure && !isWeakConfidence)
  ) {
    return { rank: 2, label: 'Priority 2 — Urgent (72h)' };
  }
  // Priority 3: Medium Confirmed/Potential OR Low-confidence Critical/High requiring validation
  if (
    (severity === 'MEDIUM' && !isWeakConfidence) ||
    ((severity === 'HIGH' || severity === 'CRITICAL') && isWeakConfidence)
  ) {
    return { rank: 3, label: 'Priority 3 — Scheduled (14d)' };
  }
  // Priority 4: Low severity or Low-confidence Medium
  return { rank: 4, label: 'Priority 4 — Backlog (30d)' };
}

function evaluateConfidenceAndStatus(
  f: ScannerFindingInput,
  corroboratingEngines: string[],
  completenessScore: number,
  targetHasStrictCsp: boolean
): {
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  detection_status: DetectionStatus;
  validation_status: ValidationStatus;
  phase6_status: Phase6VerificationStatus;
  finding_kind: FindingKind;
  classification_rationale: string;
  verification_notes: string;
  downgraded: boolean;
} {
  const evidence = f.evidence || '';
  const isNotTested =
    f.detection_status === 'NOT_TESTED' ||
    f.observation_status === 'NOT_TESTED' ||
    f.phase6_status === 'NOT_TESTED';
  const isError = f.detection_status === 'ERROR' || f.observation_status === 'ERROR';
  const isVulnClaim =
    f.severity !== 'INFO' &&
    (VULNERABILITY_CLAIM_MODULES.has(f.scanner_module) ||
      /sql injection|xss|idor|access control|auth bypass|csrf/i.test(`${f.title} ${f.category}`));

  if (isError) {
    return {
      severity: 'INFO',
      confidence: 'LOW',
      verification_status: 'INFORMATIONAL',
      detection_status: 'ERROR',
      validation_status: 'ERROR',
      phase6_status: 'UNVERIFIED',
      finding_kind: 'scanner_observation',
      classification_rationale: 'Scanner module encountered an execution error before completing checks.',
      verification_notes: 'Classified as ERROR rather than negative or confirmed result.',
      downgraded: false,
    };
  }

  if (isNotTested) {
    return {
      severity: 'INFO',
      confidence: f.confidence || 'HIGH',
      verification_status: 'INFORMATIONAL',
      detection_status: 'NOT_TESTED',
      validation_status: 'NOT_TESTED',
      phase6_status: 'NOT_TESTED',
      finding_kind: 'scanner_observation',
      classification_rationale: 'Target lacked required inputs, credentials, or reachable vector for this check.',
      verification_notes: 'Recorded explicitly as NOT_TESTED to avoid false-negative silence.',
      downgraded: false,
    };
  }

  if (f.severity === 'INFO') {
    const isObs =
      f.verification_status === 'OBSERVED' ||
      f.detection_status === 'OBSERVATION' ||
      f.observation_status === 'CONFIRMED_OBSERVATION';
    return {
      severity: 'INFO',
      confidence: corroboratingEngines.length >= 2 ? 'VERY_HIGH' : f.confidence || 'HIGH',
      verification_status: isObs ? 'OBSERVED' : 'INFORMATIONAL',
      detection_status: isObs ? 'OBSERVATION' : 'INFORMATIONAL',
      validation_status: isObs ? 'CONFIRMED' : 'POTENTIAL',
      phase6_status: 'INFORMATIONAL',
      finding_kind: 'scanner_observation',
      classification_rationale:
        corroboratingEngines.length >= 2
          ? `Informational/inventory observation corroborated by ${corroboratingEngines.length} engines (${corroboratingEngines.join(', ')}).`
          : 'Informational asset or negative/safe check observation recorded directly from target response.',
      verification_notes: 'Informational baseline entry.',
      downgraded: false,
    };
  }

  // Strict Phase 6 guard: Explicit UNVERIFIED / low-confidence Critical/High or banner-only CVE must NEVER be CONFIRMED
  if (f.phase6_status === 'UNVERIFIED' || f.confidence === 'LOW') {
    return {
      severity: f.severity,
      confidence: f.confidence || 'LOW',
      verification_status: 'SUSPECTED',
      detection_status: 'POTENTIAL',
      validation_status: 'NEEDS_MANUAL_REVIEW',
      phase6_status: 'UNVERIFIED',
      finding_kind: 'potential_vulnerability',
      classification_rationale:
        f.limitations ||
        `Low-confidence or precondition-dependent finding from ${f.scanner_module}; requires manual verification before confirmation.`,
      verification_notes: 'Severity and confidence tracked independently; marked UNVERIFIED pending manual confirmation.',
      downgraded: f.verification_status === 'CONFIRMED' || f.detection_status === 'CONFIRMED',
    };
  }

  // Rule 1: Incomplete evidence cannot be CONFIRMED
  if (completenessScore < 50) {
    return {
      severity: f.severity,
      confidence: 'LOW',
      verification_status: 'SUSPECTED',
      detection_status: 'POTENTIAL',
      validation_status: 'NEEDS_MANUAL_REVIEW',
      phase6_status: 'UNVERIFIED',
      finding_kind: 'potential_vulnerability',
      classification_rationale: `Evidence completeness score is ${completenessScore}/100 (<50 threshold); insufficient technical evidence to confirm.`,
      verification_notes: 'Downgraded to UNVERIFIED / NEEDS_MANUAL_REVIEW pending fuller request/response proof.',
      downgraded: f.verification_status === 'CONFIRMED' || f.detection_status === 'CONFIRMED',
    };
  }

  // Rule 2: Single-source active vulnerability claim (SQLi, XSS, Access Control, Auth, Exception)
  const hasSecondaryCorroboration = corroboratingEngines.length >= 2;
  const hasDifferentialProof = hasBaselineComparisonProof(evidence);

  if (isVulnClaim && !hasSecondaryCorroboration) {
    const isXssWithStrictCsp =
      targetHasStrictCsp && /xss|reflection/i.test(`${f.title} ${f.category}`);

    let adjustedSeverity = f.severity;
    let calibratedConfidence: Confidence = f.confidence === 'HIGH' && hasDifferentialProof ? 'HIGH' : 'MEDIUM';
    let finalValidation: ValidationStatus = hasDifferentialProof ? 'POTENTIAL' : 'NEEDS_MANUAL_REVIEW';
    let finalPhase6: Phase6VerificationStatus = hasDifferentialProof ? 'POTENTIAL' : 'UNVERIFIED';
    let rationale = hasDifferentialProof
      ? `Single-engine observation (${f.scanner_module}) with baseline-vs-test differential evidence; requires manual exploit/code verification before promotion to CONFIRMED.`
      : `Single-source scanner indicator (${f.scanner_module}) lacking secondary corroboration or baseline comparison; downgraded from auto-confirmed to prevent false positives.`;

    if (isXssWithStrictCsp) {
      calibratedConfidence = 'LOW';
      finalValidation = 'NEEDS_MANUAL_REVIEW';
      finalPhase6 = 'UNVERIFIED';
      if (adjustedSeverity === 'HIGH') adjustedSeverity = 'MEDIUM';
      rationale += ' Contradiction detected: strict Content-Security-Policy header observed in HTTP security analysis mitigates inline execution.';
    }

    const wasConfirmed = f.verification_status === 'CONFIRMED' || f.detection_status === 'CONFIRMED';
    return {
      severity: adjustedSeverity,
      confidence: calibratedConfidence,
      verification_status: 'SUSPECTED',
      detection_status: 'POTENTIAL',
      validation_status: finalValidation,
      phase6_status: finalPhase6,
      finding_kind: 'potential_vulnerability',
      classification_rationale: rationale,
      verification_notes: isXssWithStrictCsp
        ? 'Mitigating CSP signal detected across engines.'
        : 'Single-engine heuristic indicator; manual verification required.',
      downgraded: wasConfirmed,
    };
  }

  // Rule 3: Corroborated or direct deterministic header/TLS/port observation
  const isDirectDeterministicConfig =
    CONFIG_OBSERVATION_MODULES.has(f.scanner_module) &&
    (f.verification_status === 'CONFIRMED' ||
      f.verification_status === 'OBSERVED' ||
      f.detection_status === 'CONFIRMED' ||
      f.observation_status === 'CONFIRMED_OBSERVATION');

  if (hasSecondaryCorroboration) {
    return {
      severity: f.severity,
      confidence: completenessScore >= 80 ? 'VERY_HIGH' : 'HIGH',
      verification_status: 'CONFIRMED',
      detection_status: 'CONFIRMED',
      validation_status: 'CONFIRMED',
      phase6_status: 'CONFIRMED',
      finding_kind: 'verified_vulnerability',
      classification_rationale: `Corroborated independently across ${corroboratingEngines.length} engines (${corroboratingEngines.join(', ')}) with ${completenessScore}/100 evidence completeness.`,
      verification_notes: `Multi-engine agreement (${corroboratingEngines.join(' + ')}).`,
      downgraded: false,
    };
  }

  if (isDirectDeterministicConfig && completenessScore >= 65) {
    const isHeuristicConfig =
      f.detection_status === 'POTENTIAL' ||
      f.observation_status === 'POTENTIAL_FINDING' ||
      f.verification_status === 'SUSPECTED' ||
      f.phase6_status === 'POTENTIAL';
    if (isHeuristicConfig) {
      return {
        severity: f.severity,
        confidence: f.confidence || 'MEDIUM',
        verification_status: 'SUSPECTED',
        detection_status: 'POTENTIAL',
        validation_status: 'POTENTIAL',
        phase6_status: 'POTENTIAL',
        finding_kind: 'potential_vulnerability',
        classification_rationale: `Deterministic heuristic observation from ${f.scanner_module} (${completenessScore}/100 evidence); context-dependent impact requires analyst review.`,
        verification_notes: 'Classified as POTENTIAL pending application-context review.',
        downgraded: false,
      };
    }

    return {
      severity: f.severity,
      confidence: completenessScore >= 80 && f.confidence === 'HIGH' ? 'HIGH' : f.confidence || 'HIGH',
      verification_status: f.verification_status === 'OBSERVED' ? 'OBSERVED' : 'CONFIRMED',
      detection_status: 'CONFIRMED',
      validation_status: 'CONFIRMED',
      phase6_status: 'CONFIRMED',
      finding_kind: 'verified_vulnerability',
      classification_rationale: `Directly observed deterministic response/protocol property from ${f.scanner_module} with ${completenessScore}/100 completeness.`,
      verification_notes: 'Verified in raw HTTP/TLS/TCP response telemetry.',
      downgraded: false,
    };
  }

  return {
    severity: f.severity,
    confidence: f.confidence || 'MEDIUM',
    verification_status: 'SUSPECTED',
    detection_status: 'POTENTIAL',
    validation_status: f.phase6_status === 'POTENTIAL' ? 'POTENTIAL' : 'NEEDS_MANUAL_REVIEW',
    phase6_status: f.phase6_status || 'POTENTIAL',
    finding_kind: 'potential_vulnerability',
    classification_rationale: `Observation from ${f.scanner_module} lacks full confirmation criteria; retained as ${f.phase6_status || 'POTENTIAL'} for analyst verification.`,
    verification_notes: 'Requires manual confirmation.',
    downgraded: f.verification_status === 'CONFIRMED',
  };
}

export function verifyAndNormalizeFindings(
  rawFindings: ScannerFindingInput[],
  moduleResults: ScannerModuleResult[] = []
): VerificationPipelineReport {
  const severityRank: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

  const targetHasStrictCsp = moduleResults.some((m) => {
    const metaStr = JSON.stringify(m.metadata || {}).toLowerCase();
    return (
      (m.scan_type === 'HTTP_SECURITY' || m.scan_type === 'MISCONFIG_ENGINE') &&
      metaStr.includes('content-security-policy') &&
      !rawFindings.some((f) => /missing content-security-policy/i.test(f.title))
    );
  });

  // Group duplicates across modules by normalized component + semantic topic
  const clusters = new Map<string, { primary: ScannerFindingInput; engines: Set<string>; evidences: string[] }>();

  for (const raw of rawFindings) {
    const compKey = normalizeComponentKey(raw.affected_component);
    const topicKey = normalizeTopicKey(raw);
    const clusterKey = `${compKey}::${topicKey}`;
    const existing = clusters.get(clusterKey);

    if (!existing) {
      clusters.set(clusterKey, {
        primary: { ...raw },
        engines: new Set([raw.scanner_module]),
        evidences: [redactSensitiveEvidence(raw.evidence)],
      });
    } else {
      existing.engines.add(raw.scanner_module);
      const cleanEv = redactSensitiveEvidence(raw.evidence);
      if (cleanEv && !existing.evidences.includes(cleanEv)) {
        existing.evidences.push(cleanEv);
      }
      if (severityRank[raw.severity] > severityRank[existing.primary.severity]) {
        existing.primary.severity = raw.severity;
      }
      if (!existing.primary.owasp_code && raw.owasp_code) existing.primary.owasp_code = raw.owasp_code;
      if (!existing.primary.cve_id && raw.cve_id) existing.primary.cve_id = raw.cve_id;
      if (!existing.primary.cwe_id && raw.cwe_id) existing.primary.cwe_id = raw.cwe_id;
      if (!existing.primary.cpe_uri && raw.cpe_uri) existing.primary.cpe_uri = raw.cpe_uri;
      if (!existing.primary.cvss_v4_score && raw.cvss_v4_score) {
        existing.primary.cvss_v4_score = raw.cvss_v4_score;
        existing.primary.cvss_v4_vector = raw.cvss_v4_vector;
      }
      if (!existing.primary.kev_listed && raw.kev_listed) {
        existing.primary.kev_listed = raw.kev_listed;
        existing.primary.kev_notes = raw.kev_notes;
      }
      if (!existing.primary.technical_description && raw.technical_description) {
        existing.primary.technical_description = raw.technical_description;
      }
      if ((raw.references?.length || 0) > (existing.primary.references?.length || 0)) {
        existing.primary.references = raw.references;
      }
    }
  }

  const businessImpactBySeverity: Record<Severity, string> = {
    CRITICAL: 'Potential immediate compromise of confidentiality, integrity, or system availability.',
    HIGH: 'Significant exposure that could enable unauthorized access, credential theft, or data tampering if validated.',
    MEDIUM: 'Moderate security weakness that degrades defense-in-depth or enables conditional attack vectors.',
    LOW: 'Minor hardening gap with limited standalone impact; recommended for security hygiene.',
    INFO: 'No direct exploit impact identified; useful for attack-surface inventory.',
  };

  const verified: VerifiedFindingOutput[] = [];
  let downgradedCount = 0;
  let confirmedCount = 0;
  let potentialCount = 0;
  let manualReviewCount = 0;

  for (const cluster of clusters.values()) {
    const engines = Array.from(cluster.engines);
    const base = cluster.primary;
    const { expected, actual } = inferDefaultsForBehaviors(base);
    const mergedEvidence =
      cluster.evidences.length > 1
        ? `${cluster.evidences[0]} [Corroborated by ${engines.join(', ')}: ${cluster.evidences.slice(1).join(' | ').slice(0, 300)}]`
        : cluster.evidences[0];

    const uid = buildDeterministicUid(base);
    const candidate: ScannerFindingInput = {
      ...base,
      finding_uid: uid,
      evidence: mergedEvidence,
      expected_behavior: expected,
      actual_behavior: actual,
      raw_evidence_ref: `ev:${uid}:${base.scanner_module}`,
    };

    const completenessScore = computeEvidenceCompletenessScore(candidate);
    const verdict = evaluateConfidenceAndStatus(candidate, engines, completenessScore, targetHasStrictCsp);

    if (verdict.downgraded) downgradedCount += 1;
    if (verdict.validation_status === 'CONFIRMED') confirmedCount += 1;
    else if (verdict.validation_status === 'POTENTIAL') potentialCount += 1;
    else if (verdict.validation_status === 'NEEDS_MANUAL_REVIEW') manualReviewCount += 1;

    // Preserve CVSS only when explicitly deterministically provided; never invent scores
    const cvssScore = typeof base.cvss_score === 'number' ? base.cvss_score : null;
    const cvssVector = cvssScore !== null && base.cvss_vector ? base.cvss_vector : null;
    const cvssV4Score = typeof base.cvss_v4_score === 'number' ? base.cvss_v4_score : null;
    const cvssV4Vector = cvssV4Score !== null && base.cvss_v4_vector ? base.cvss_v4_vector : null;
    const kevListed = Boolean(base.kev_listed);
    const cweId = base.cwe_id || inferCweId(base.category, base.title, base.owasp_code);
    const priority = calculateRemediationPriority({
      severity: verdict.severity,
      confidence: verdict.confidence,
      phase6Status: verdict.phase6_status,
      kevListed,
      affectedComponent: base.affected_component,
      category: base.category,
    });

    const knowledgeHits = retrieveKnowledgeForFindingSync(candidate, 2);
    const knowledgeSources = toKnowledgeAttributions(knowledgeHits);
    const primaryKnowledge = knowledgeHits[0];
    const enhancedVerificationNotes =
      primaryKnowledge && verdict.phase6_status !== 'INFORMATIONAL' && verdict.phase6_status !== 'NOT_TESTED'
        ? `${verdict.verification_notes} | Knowledge Verification Guide (${primaryKnowledge.category_name}): ${primaryKnowledge.verification_recommendations.slice(0, 180)} | Watch False-Positives: ${primaryKnowledge.false_positive_conditions.slice(0, 160)}`
        : verdict.verification_notes;

    verified.push({
      ...candidate,
      finding_uid: uid,
      asset_id: base.asset_id || deriveAssetIdentifier(base.affected_component),
      severity: verdict.severity,
      confidence: verdict.confidence,
      verification_status: verdict.verification_status,
      detection_status: verdict.detection_status,
      validation_status: verdict.validation_status,
      phase6_status: verdict.phase6_status,
      finding_kind: verdict.finding_kind,
      classification_rationale: verdict.classification_rationale,
      verification_notes: enhancedVerificationNotes,
      raw_evidence_ref: `ev:${uid}:${base.scanner_module}`,
      corroborating_engines: engines,
      evidence_completeness_score: completenessScore,
      remediation_priority: priority.label,
      remediation_priority_rank: priority.rank,
      business_impact: `${businessImpactBySeverity[verdict.severity]} (${verdict.classification_rationale})`,
      cvss_score: cvssScore,
      cvss_vector: cvssVector,
      cvss_v4_score: cvssV4Score,
      cvss_v4_vector: cvssV4Vector,
      cve_id: base.cve_id || null,
      cwe_id: cweId,
      cpe_uri: base.cpe_uri || null,
      kev_listed: kevListed,
      kev_notes: base.kev_notes || null,
      detection_source: base.detection_source || engines.join(' + '),
      knowledge_sources: knowledgeSources,
      knowledge_sources_json: knowledgeSources.length > 0 ? JSON.stringify(knowledgeSources) : null,
    });
  }

  return {
    raw_count: rawFindings.length,
    verified_count: verified.length,
    duplicates_merged: Math.max(0, rawFindings.length - verified.length),
    downgraded_count: downgradedCount,
    confirmed_count: confirmedCount,
    potential_count: potentialCount,
    manual_review_count: manualReviewCount,
    findings: verified,
  };
}

export function verifySingleFindingStandalone(raw: ScannerFindingInput | FindingRecord): VerifiedFindingOutput {
  return verifyAndNormalizeFindings([raw]).findings[0];
}
