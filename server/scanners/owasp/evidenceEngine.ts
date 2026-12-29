import crypto from 'node:crypto';
import type {
  Confidence,
  DetectionStatus,
  ScannerFindingInput,
  Severity,
  VerificationStatus,
} from '../../types.ts';

const SENSITIVE_PATTERNS: Array<{ pattern: RegExp; replacement: string }> = [
  // Authorization headers (Bearer, Basic, Token)
  {
    pattern: /(Authorization:\s*(?:Bearer|Basic|Token)\s+)[^\s;,"'\r\n]+/gi,
    replacement: '$1[REDACTED]',
  },
  // Set-Cookie values for sensitive session cookies
  {
    pattern: /((?:session|sid|token|jwt|auth|csrftoken|xsrf|lab_session_id|connect\.sid|phpsessid|jsessionid)[=:])\s*[^;\s,"'\r\n]+/gi,
    replacement: '$1[REDACTED]',
  },
  // Password fields in JSON, query strings, or headers
  {
    pattern: /((?:password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token)["']?\s*[:=]\s*["']?)[^&\s"',}\r\n]+/gi,
    replacement: '$1[REDACTED]',
  },
  // Private key blocks
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED PRIVATE KEY]',
  },
];

export function redactSensitiveData(input: string): string {
  if (!input) return input;
  let output = input;
  for (const rule of SENSITIVE_PATTERNS) {
    output = output.replace(rule.pattern, rule.replacement);
  }
  return output;
}

export function mapDetectionToVerification(status: DetectionStatus): VerificationStatus {
  switch (status) {
    case 'CONFIRMED':
      return 'CONFIRMED';
    case 'POTENTIAL':
      return 'SUSPECTED';
    case 'OBSERVATION':
      return 'OBSERVED';
    case 'INFORMATIONAL':
    case 'NOT_TESTED':
    case 'ERROR':
    default:
      return 'INFORMATIONAL';
  }
}

export interface EvidenceFindingParams {
  owasp_code: string;
  category: string;
  title: string;
  scanner_module: string;
  affected_url: string;
  http_method?: string;
  parameter?: string | null;
  severity: Severity;
  confidence: Confidence;
  detection_status: DetectionStatus;
  technical_description: string;
  evidence: string;
  expected_behavior: string;
  actual_behavior: string;
  impact: string;
  remediation: string;
  limitations: string;
  references?: string[];
  cvss_score?: number | null;
  cvss_vector?: string | null;
  cve_id?: string | null;
  cwe_id?: string | null;
  cpe_uri?: string | null;
  cvss_v4_score?: number | null;
  cvss_v4_vector?: string | null;
  kev_listed?: boolean;
  kev_notes?: string | null;
  phase6_status?: ScannerFindingInput['phase6_status'];
}

export function buildEvidenceFinding(params: EvidenceFindingParams): ScannerFindingInput {
  const shortCode = params.owasp_code.split(':')[0] || 'OWASP';
  const digest = crypto
    .createHash('sha256')
    .update(
      `${params.owasp_code}|${params.scanner_module}|${params.title}|${params.affected_url}|${params.http_method || 'GET'}|${params.parameter || ''}`
    )
    .digest('hex')
    .slice(0, 8)
    .toUpperCase();

  const finding_uid = `AEGIS-${shortCode}-${digest}`;
  const verification_status = mapDetectionToVerification(params.detection_status);

  // Strict accuracy rule: never assign arbitrary CVSS scores unless explicitly justified
  const cvss_score = typeof params.cvss_score === 'number' ? params.cvss_score : null;
  const cvss_vector = cvss_score !== null && params.cvss_vector ? params.cvss_vector : null;
  const cvss_v4_score = typeof params.cvss_v4_score === 'number' ? params.cvss_v4_score : null;
  const cvss_v4_vector = cvss_v4_score !== null && params.cvss_v4_vector ? params.cvss_v4_vector : null;

  return {
    finding_uid,
    title: params.title,
    category: params.category,
    owasp_code: params.owasp_code,
    scanner_module: params.scanner_module,
    severity: params.severity,
    confidence: params.confidence,
    verification_status,
    detection_status: params.detection_status,
    cvss_score,
    cvss_vector,
    cve_id: params.cve_id || null,
    cwe_id: params.cwe_id || null,
    cpe_uri: params.cpe_uri || null,
    cvss_v4_score,
    cvss_v4_vector,
    kev_listed: Boolean(params.kev_listed),
    kev_notes: params.kev_notes || null,
    phase6_status: params.phase6_status || null,
    affected_component: redactSensitiveData(params.affected_url),
    http_method: (params.http_method || 'GET').toUpperCase(),
    parameter: params.parameter || null,
    technical_description: redactSensitiveData(params.technical_description),
    evidence: redactSensitiveData(params.evidence),
    expected_behavior: redactSensitiveData(params.expected_behavior),
    actual_behavior: redactSensitiveData(params.actual_behavior),
    impact: params.impact,
    remediation: params.remediation,
    limitations: params.limitations,
    references: params.references || [`https://owasp.org/Top10/`],
  };
}

export function deduplicateFindings(findings: ScannerFindingInput[]): ScannerFindingInput[] {
  const seen = new Map<string, ScannerFindingInput>();
  const rank: Record<DetectionStatus, number> = {
    CONFIRMED: 5,
    POTENTIAL: 4,
    OBSERVATION: 3,
    INFORMATIONAL: 2,
    NOT_TESTED: 1,
    ERROR: 0,
  };

  for (const f of findings) {
    const key = [
      f.owasp_code || '',
      f.title.trim().toLowerCase(),
      f.affected_component.trim().toLowerCase(),
      (f.http_method || 'GET').toUpperCase(),
      (f.parameter || '').trim().toLowerCase(),
    ].join('::');

    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, f);
      continue;
    }

    const currRank = rank[f.detection_status || 'INFORMATIONAL'] ?? 0;
    const prevRank = rank[existing.detection_status || 'INFORMATIONAL'] ?? 0;
    if (currRank > prevRank || (currRank === prevRank && f.evidence.length > existing.evidence.length)) {
      seen.set(key, f);
    }
  }

  return Array.from(seen.values());
}
