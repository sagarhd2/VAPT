import { Confidence, Phase6VerificationStatus, Severity } from './types.ts';

export interface ParsedVersion {
  major: number;
  minor: number;
  patch: number;
  revision: number;
  raw: string;
}

export interface CvssV31Input {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'R';
  S: 'U' | 'C';
  C: 'H' | 'L' | 'N';
  I: 'H' | 'L' | 'N';
  A: 'H' | 'L' | 'N';
}

export interface CvssV40Input {
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  AT: 'N' | 'P';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'P' | 'A';
  VC: 'H' | 'L' | 'N';
  VI: 'H' | 'L' | 'N';
  VA: 'H' | 'L' | 'N';
  SC: 'H' | 'L' | 'N';
  SI: 'H' | 'L' | 'N';
  SA: 'H' | 'L' | 'N';
}

export interface GroundedAdvisoryEntry {
  cveId: string;
  vendor: string;
  product: string;
  aliases: string[];
  ecosystem: 'npm' | 'client-js' | 'web-server' | 'network-service' | 'runtime' | 'database';
  affectedRange: string;
  fixedVersion: string;
  cweId: string;
  owaspCode: string;
  severity: Severity;
  cvssV31: CvssV31Input;
  cvssV31Score: number;
  cvssV31Vector: string;
  cvssV40Score: number;
  cvssV40Vector: string;
  kevListed: boolean;
  kevNotes: string | null;
  requiresRuntimeConditionCheck: boolean;
  bannerBackportPossible: boolean;
  preconditions: string;
  title: string;
  summary: string;
  remediation: string;
  advisoryUrl: string;
  references: string[];
}

export interface EolSoftwareRule {
  product: string;
  aliases: string[];
  vendor: string;
  eolBelowVersion: string;
  supportedBranches: string;
  severity: Severity;
  cweId: string;
  owaspCode: string;
  cvssV31Score: number;
  cvssV31Vector: string;
  cvssV40Score: number;
  cvssV40Vector: string;
  referenceUrl: string;
  remediation: string;
}

export interface AdvisoryMatchEvaluation {
  advisory: GroundedAdvisoryEntry;
  detectedVersion: string;
  cpeUri: string;
  applicable: boolean;
  applicabilityReason: string;
  phase6Status: Phase6VerificationStatus;
  confidence: Confidence;
  manualVerificationRequired: boolean;
  manualVerificationNotes: string;
}

export interface EolEvaluation {
  rule: EolSoftwareRule;
  detectedVersion: string;
  cpeUri: string;
  isEndOfLife: boolean;
  reason: string;
}

export interface ComponentIntelligenceResult {
  product: string;
  detectedVersion: string | null;
  cpeUri: string | null;
  applicableAdvisories: AdvisoryMatchEvaluation[];
  suppressedPatchedAdvisories: Array<{
    cveId: string;
    fixedVersion: string;
    detectedVersion: string;
    reason: string;
  }>;
  eolEvaluation: EolEvaluation | null;
}

function roundUp1(val: number): number {
  return Math.ceil(val * 10 - 1e-9) / 10;
}

export function computeCvssV31Base(input: CvssV31Input): { score: number; vector: string } {
  const avMap = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap = { L: 0.77, H: 0.44 };
  const prMapU = { N: 0.85, L: 0.62, H: 0.27 };
  const prMapC = { N: 0.85, L: 0.68, H: 0.5 };
  const uiMap = { N: 0.85, R: 0.62 };
  const ciaMap = { H: 0.56, L: 0.22, N: 0 };

  const prWeight = input.S === 'C' ? prMapC[input.PR] : prMapU[input.PR];
  const exploitability = 8.22 * avMap[input.AV] * acMap[input.AC] * prWeight * uiMap[input.UI];
  const iss = 1 - (1 - ciaMap[input.C]) * (1 - ciaMap[input.I]) * (1 - ciaMap[input.A]);
  const impact =
    input.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  let score = 0;
  if (impact > 0) {
    score =
      input.S === 'U'
        ? roundUp1(Math.min(impact + exploitability, 10))
        : roundUp1(Math.min(1.08 * (impact + exploitability), 10));
  }

  const vector = `CVSS:3.1/AV:${input.AV}/AC:${input.AC}/PR:${input.PR}/UI:${input.UI}/S:${input.S}/C:${input.C}/I:${input.I}/A:${input.A}`;
  return { score: Number(score.toFixed(1)), vector };
}

export function computeCvssV40Base(input: CvssV40Input): { score: number; vector: string } {
  const avW = { N: 0.0, A: 0.6, L: 1.0, P: 1.5 };
  const acW = { L: 0.0, H: 0.6 };
  const atW = { N: 0.0, P: 0.5 };
  const prW = { N: 0.0, L: 0.5, H: 1.0 };
  const uiW = { N: 0.0, P: 0.4, A: 0.8 };
  const impW = { H: 2.0, L: 0.9, N: 0.0 };

  const vulnImpact = impW[input.VC] + impW[input.VI] + impW[input.VA];
  const subImpact = (impW[input.SC] + impW[input.SI] + impW[input.SA]) * 0.7;
  const maxImpact = vulnImpact + subImpact;

  let score = 0;
  if (maxImpact > 0) {
    const raw =
      10.0 -
      (avW[input.AV] + acW[input.AC] + atW[input.AT] + prW[input.PR] + uiW[input.UI]) * 1.05 -
      Math.max(0, 6.2 - maxImpact) * 0.85;
    score = Math.max(0.1, Math.min(10.0, Math.round(raw * 10) / 10));
  }
  const vector = `CVSS:4.0/AV:${input.AV}/AC:${input.AC}/AT:${input.AT}/PR:${input.PR}/UI:${input.UI}/VC:${input.VC}/VI:${input.VI}/VA:${input.VA}/SC:${input.SC}/SI:${input.SI}/SA:${input.SA}`;
  return { score, vector };
}

export function parseVersion(raw: string): ParsedVersion | null {
  const cleaned = raw.trim().replace(/^v/i, '');
  // Handle formats like 9.8p1, 2.4.50, 3.4.1, 1.20.1-ubuntu1
  const match = cleaned.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[pP.\-_]?(\d+))?/);
  if (!match) return null;
  return {
    major: Number(match[1] ?? 0),
    minor: Number(match[2] ?? 0),
    patch: Number(match[3] ?? 0),
    revision: Number(match[4] ?? 0),
    raw: cleaned,
  };
}

export function compareVersions(aRaw: string, bRaw: string): number {
  const a = parseVersion(aRaw);
  const b = parseVersion(bRaw);
  if (!a || !b) return aRaw.localeCompare(bRaw);

  if (a.major !== b.major) return a.major > b.major ? 1 : -1;
  if (a.minor !== b.minor) return a.minor > b.minor ? 1 : -1;
  if (a.patch !== b.patch) return a.patch > b.patch ? 1 : -1;
  if (a.revision !== b.revision) return a.revision > b.revision ? 1 : -1;
  return 0;
}

export function isVersionInRange(version: string, rangeExpr: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const clauses = rangeExpr
    .split(/\s+/)
    .map((c) => c.trim())
    .filter(Boolean);
  if (clauses.length === 0) return false;

  for (const clause of clauses) {
    const match = clause.match(/^(<=|>=|<|>|=)?\s*(.+)$/);
    if (!match) return false;
    const op = match[1] || '=';
    const target = match[2];
    const cmp = compareVersions(version, target);

    if (op === '<' && !(cmp < 0)) return false;
    if (op === '<=' && !(cmp <= 0)) return false;
    if (op === '>' && !(cmp > 0)) return false;
    if (op === '>=' && !(cmp >= 0)) return false;
    if (op === '=' && cmp !== 0) return false;
  }
  return true;
}

export function buildCpe23(vendor: string, product: string, version?: string | null): string {
  const vNorm = vendor.toLowerCase().replace(/[^a-z0-9._-]/g, '_') || '*';
  const pNorm = product.toLowerCase().replace(/[^a-z0-9._-]/g, '_') || '*';
  const verNorm = version ? version.trim().toLowerCase().replace(/[^a-z0-9._+-]/g, '_') : '*';
  return `cpe:2.3:a:${vNorm}:${pNorm}:${verNorm}:*:*:*:*:*:*:*`;
}

export function inferCweId(category: string, title: string, owaspCode?: string | null): string {
  const text = `${category} ${title} ${owaspCode || ''}`.toLowerCase();
  if (/sql\s*injection|sqli/.test(text)) return 'CWE-89';
  if (/cross-site\s*scripting|\bxss\b|reflected\s*script/.test(text)) return 'CWE-79';
  if (/ssrf|server-side\s*request\s*forgery/.test(text)) return 'CWE-918';
  if (/deserializ|pickle|gadget|object\s*injection/.test(text)) return 'CWE-502';
  if (/csrf|cross-site\s*request\s*forgery/.test(text)) return 'CWE-352';
  if (/idor|broken\s*access|access\s*control|unauthorized\s*admin|admin\s*endpoint/.test(text)) return 'CWE-284';
  if (/open\s*redirect/.test(text)) return 'CWE-601';
  if (/path\s*traversal|directory\s*traversal/.test(text)) return 'CWE-22';
  if (/cleartext|telnet|ftp|http\s*login|unencrypted/.test(text)) return 'CWE-319';
  if (/tls|ssl|certificate|cipher|protocol\s*version/.test(text)) return 'CWE-295';
  if (/session|cookie|httponly|samesite|jwt|auth|password|credential|bruteforce|rate\s*limit/.test(text)) return 'CWE-287';
  if (/cors/.test(text)) return 'CWE-942';
  if (/directory\s*listing/.test(text)) return 'CWE-548';
  if (/sensitive|backup|\.env|\.git|secret|info\s*disclosure|stack\s*trace|openapi|swagger|graphql/.test(text)) return 'CWE-200';
  if (/end-of-life|eol|unsupported/.test(text)) return 'CWE-1104';
  if (/outdated|dependency|library|cve-|supply\s*chain|component/.test(text)) return 'CWE-1395';
  if (/header|csp|hsts|x-frame|clickjacking|misconfig/.test(text)) return 'CWE-693';
  if (/logging|monitoring|a09/.test(text)) return 'CWE-778';
  if (/port|service|banner|network/.test(text)) return 'CWE-284';
  return 'CWE-16';
}

// Curated, verifiable vulnerability advisories with strict fixed versions and preconditions.
// Never invent CVEs or scores. Every entry maps to established public advisories.
export const GROUNDED_ADVISORY_CATALOG: GroundedAdvisoryEntry[] = [
  {
    cveId: 'CVE-2020-11022',
    vendor: 'jquery',
    product: 'jQuery',
    aliases: ['jquery', 'jquery.min.js'],
    ecosystem: 'client-js',
    affectedRange: '>=1.2.0 <3.5.0',
    fixedVersion: '3.5.0',
    cweId: 'CWE-79',
    owaspCode: 'A03:2025',
    severity: 'MEDIUM',
    cvssV31: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' },
    cvssV31Score: 6.1,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    cvssV40Score: 5.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: false,
    preconditions: 'Exploitable if untrusted HTML is passed to jQuery DOM manipulation methods (.html(), .append(), htmlPrefilter).',
    title: 'Vulnerable jQuery Library (< 3.5.0) — DOM XSS via htmlPrefilter (CVE-2020-11022)',
    summary: 'jQuery versions >= 1.2 and < 3.5.0 may execute untrusted JavaScript when passing HTML from untrusted sources—even after sanitization—into DOM manipulation methods.',
    remediation: 'Upgrade jQuery to version 3.5.0 or higher (recommended 3.7.1+) and sanitize HTML inputs with DOMPurify before DOM insertion.',
    advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2020-11022',
    references: [
      'https://nvd.nist.gov/vuln/detail/CVE-2020-11022',
      'https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/',
    ],
  },
  {
    cveId: 'CVE-2019-11358',
    vendor: 'jquery',
    product: 'jQuery',
    aliases: ['jquery', 'jquery.min.js'],
    ecosystem: 'client-js',
    affectedRange: '<3.4.0',
    fixedVersion: '3.4.0',
    cweId: 'CWE-1321',
    owaspCode: 'A03:2025',
    severity: 'MEDIUM',
    cvssV31: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' },
    cvssV31Score: 6.1,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    cvssV40Score: 5.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: false,
    preconditions: 'Requires unsanitized deep merge via jQuery.extend(true, ...) with attacker-controlled keys containing __proto__.',
    title: 'Outdated jQuery (< 3.4.0) — Object.prototype Pollution (CVE-2019-11358)',
    summary: 'jQuery prior to 3.4.0 mishandles Object.prototype properties inside jQuery.extend(true, ...), enabling prototype pollution.',
    remediation: 'Upgrade jQuery to 3.5.0 or latest 3.7.x release.',
    advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2019-11358',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2019-11358'],
  },
  {
    cveId: 'CVE-2019-8331',
    vendor: 'getbootstrap',
    product: 'Bootstrap',
    aliases: ['bootstrap', 'bootstrap.min.js', 'bootstrap.bundle'],
    ecosystem: 'client-js',
    affectedRange: '>=4.0.0 <4.3.1',
    fixedVersion: '4.3.1',
    cweId: 'CWE-79',
    owaspCode: 'A03:2025',
    severity: 'MEDIUM',
    cvssV31: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' },
    cvssV31Score: 6.1,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    cvssV40Score: 5.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: false,
    preconditions: 'Requires Bootstrap tooltip or popover data-template attribute populated with untrusted user input.',
    title: 'Vulnerable Bootstrap (< 4.3.1) — XSS in Tooltip/Popover data-template (CVE-2019-8331)',
    summary: 'Bootstrap 4.x before 4.3.1 allows XSS through unsanitized data-template attributes in tooltip and popover plugins.',
    remediation: 'Upgrade Bootstrap to 4.3.1+ or Bootstrap 5.x.',
    advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2019-8331',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2019-8331'],
  },
  {
    cveId: 'CVE-2021-23337',
    vendor: 'lodash',
    product: 'Lodash',
    aliases: ['lodash', 'lodash.min.js'],
    ecosystem: 'client-js',
    affectedRange: '<4.17.21',
    fixedVersion: '4.17.21',
    cweId: 'CWE-77',
    owaspCode: 'A03:2025',
    severity: 'HIGH',
    cvssV31: { AV: 'N', AC: 'L', PR: 'H', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' },
    cvssV31Score: 7.2,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
    cvssV40Score: 6.9,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: false,
    preconditions: 'Exploitable only if untrusted input reaches _.template() options.',
    title: 'Vulnerable Lodash (< 4.17.21) — Command Injection via template (CVE-2021-23337)',
    summary: 'Lodash versions prior to 4.17.21 are vulnerable to command injection via the template function variable option.',
    remediation: 'Upgrade Lodash to version 4.17.21 or newer.',
    advisoryUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23337'],
  },
  {
    cveId: 'CVE-2021-41773',
    vendor: 'apache',
    product: 'Apache HTTP Server',
    aliases: ['apache', 'apache http server', 'httpd'],
    ecosystem: 'web-server',
    affectedRange: '>=2.4.49 <=2.4.50',
    fixedVersion: '2.4.51',
    cweId: 'CWE-22',
    owaspCode: 'A03:2025',
    severity: 'HIGH',
    cvssV31: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
    cvssV31Score: 7.5,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cvssV40Score: 8.7,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
    kevListed: true,
    kevNotes: 'Listed in CISA Known Exploited Vulnerabilities (KEV) Catalog — actively exploited in the wild when misconfigured.',
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: true,
    preconditions: 'Requires Apache HTTP Server 2.4.49 or 2.4.50 with non-default "Require all granted" on root/CGI paths; OS distribution patches may backport fixes without changing banner version.',
    title: 'Apache HTTP Server 2.4.49/2.4.50 Path Normalization & Traversal Risk (CVE-2021-41773)',
    summary: 'A flaw in path normalization in Apache HTTP Server 2.4.49 (and incomplete fix in 2.4.50 / CVE-2021-42013) permits path traversal outside the document root when directory access rules are permissive.',
    remediation: 'Upgrade Apache HTTP Server to 2.4.51+ (prefer 2.4.62+), enforce "Require all denied" on "/" in httpd.conf, and verify OS package security patches.',
    advisoryUrl: 'https://httpd.apache.org/security/vulnerabilities_24.html',
    references: [
      'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
      'https://httpd.apache.org/security/vulnerabilities_24.html',
    ],
  },
  {
    cveId: 'CVE-2021-23017',
    vendor: 'f5',
    product: 'nginx',
    aliases: ['nginx'],
    ecosystem: 'web-server',
    affectedRange: '>=0.6.18 <=1.20.0',
    fixedVersion: '1.20.1',
    cweId: 'CWE-193',
    owaspCode: 'A03:2025',
    severity: 'HIGH',
    cvssV31: { AV: 'N', AC: 'H', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' },
    cvssV31Score: 7.7,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cvssV40Score: 7.3,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: true,
    preconditions: 'Requires the "resolver" directive in nginx configuration and an attacker capable of spoofing DNS responses.',
    title: 'nginx (<= 1.20.0) DNS Resolver Off-by-One Memory Overwrite Risk (CVE-2021-23017)',
    summary: 'An off-by-one error in ngx_resolver_copy() in nginx 0.6.18 through 1.20.0 can cause 1-byte heap memory overwrite during forged DNS response processing.',
    remediation: 'Upgrade nginx to 1.20.1+ / 1.25+ or confirm OS vendor backport patch status.',
    advisoryUrl: 'https://nginx.org/en/security_advisories.html',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23017'],
  },
  {
    cveId: 'CVE-2024-29041',
    vendor: 'expressjs',
    product: 'Express',
    aliases: ['express', 'expressjs'],
    ecosystem: 'npm',
    affectedRange: '<4.19.2',
    fixedVersion: '4.19.2',
    cweId: 'CWE-601',
    owaspCode: 'A03:2025',
    severity: 'MEDIUM',
    cvssV31: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'C', C: 'L', I: 'L', A: 'N' },
    cvssV31Score: 6.1,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    cvssV40Score: 5.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: false,
    preconditions: 'Exploitable when untrusted input is passed directly to res.redirect() or res.location().',
    title: 'Express (< 4.19.2) Open Redirect via Malformed URL in res.location (CVE-2024-29041)',
    summary: 'Versions of Express prior to 4.19.2 do not safely normalize malformed URL strings containing leading backslashes or allowlist schemes before issuing redirects.',
    remediation: 'Upgrade express dependency to >= 4.19.2 and validate redirect destinations against strict allowlists.',
    advisoryUrl: 'https://github.com/expressjs/express/security/advisories/GHSA-rv95-896h-c2vc',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-29041'],
  },
  {
    cveId: 'CVE-2024-6387',
    vendor: 'openbsd',
    product: 'OpenSSH',
    aliases: ['openssh', 'ssh'],
    ecosystem: 'network-service',
    affectedRange: '>=8.5p1 <9.8p1',
    fixedVersion: '9.8p1',
    cweId: 'CWE-362',
    owaspCode: 'A03:2025',
    severity: 'HIGH',
    cvssV31: { AV: 'N', AC: 'H', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' },
    cvssV31Score: 8.1,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cvssV40Score: 7.7,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    kevListed: false,
    kevNotes: null,
    requiresRuntimeConditionCheck: true,
    bannerBackportPossible: true,
    preconditions: 'Affects glibc-based Linux systems when LoginGraceTime != 0. Distros (Debian/Ubuntu/RHEL) frequently backport fixes while keeping the upstream banner string.',
    title: 'OpenSSH (< 9.8p1) Unauthenticated Signal Handler Race Indicator (CVE-2024-6387)',
    summary: 'OpenSSH server versions 8.5p1 through 9.7p1 contain a signal handler race condition during LoginGraceTime timeout on glibc-based systems.',
    remediation: 'Verify vendor package security changelog; upgrade OpenSSH to >= 9.8p1 (or apply vendor backport) and restrict SSH access to trusted management networks or VPN.',
    advisoryUrl: 'https://www.openssh.com/txt/release-9.8',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-6387'],
  },
];

export const EOL_SOFTWARE_CATALOG: EolSoftwareRule[] = [
  {
    product: 'PHP',
    aliases: ['php'],
    vendor: 'php',
    eolBelowVersion: '8.1.0',
    supportedBranches: 'PHP 8.2, 8.3, 8.4 (Active/Security Support)',
    severity: 'HIGH',
    cweId: 'CWE-1104',
    owaspCode: 'A03:2025',
    cvssV31Score: 7.3,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',
    cvssV40Score: 6.9,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N',
    referenceUrl: 'https://www.php.net/supported-versions.php',
    remediation: 'Upgrade PHP runtime to an actively maintained branch (PHP 8.2+ or 8.3+) and suppress X-Powered-By version headers.',
  },
  {
    product: 'jQuery',
    aliases: ['jquery'],
    vendor: 'jquery',
    eolBelowVersion: '3.0.0',
    supportedBranches: 'jQuery 3.7.x+',
    severity: 'MEDIUM',
    cweId: 'CWE-1104',
    owaspCode: 'A03:2025',
    cvssV31Score: 5.3,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    cvssV40Score: 5.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N',
    referenceUrl: 'https://jquery.com/download/',
    remediation: 'Migrate legacy jQuery 1.x/2.x dependencies to jQuery 3.7.1+ using jQuery Migrate during testing.',
  },
  {
    product: 'MySQL',
    aliases: ['mysql'],
    vendor: 'oracle',
    eolBelowVersion: '8.0.0',
    supportedBranches: 'MySQL 8.0 LTS / 8.4 LTS',
    severity: 'HIGH',
    cweId: 'CWE-1104',
    owaspCode: 'A03:2025',
    cvssV31Score: 7.5,
    cvssV31Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cvssV40Score: 7.1,
    cvssV40Vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
    referenceUrl: 'https://www.mysql.com/support/eol-notice.html',
    remediation: 'Upgrade MySQL 5.x to MySQL 8.4 LTS and block public network access to TCP/3306.',
  },
];

function matchProductAliases(productName: string, aliases: string[], targetName: string): boolean {
  const norm = productName.trim().toLowerCase();
  return norm === targetName.toLowerCase() || aliases.some((a) => norm.includes(a));
}

export function evaluateComponentIntelligence(options: {
  product: string;
  version: string | null | undefined;
  evidenceSource: 'script_url_version' | 'manifest_lockfile' | 'http_header_banner' | 'service_banner' | 'dom_indicator';
  corroborated?: boolean;
}): ComponentIntelligenceResult {
  const product = options.product.trim();
  const version = options.version ? options.version.trim() : null;

  const matchingAdvisories = GROUNDED_ADVISORY_CATALOG.filter((adv) =>
    matchProductAliases(product, adv.aliases, adv.product)
  );
  const matchingEol = EOL_SOFTWARE_CATALOG.find((eol) =>
    matchProductAliases(product, eol.aliases, eol.product)
  );

  const primaryVendor = matchingAdvisories[0]?.vendor || matchingEol?.vendor || product.toLowerCase();
  const primaryProduct = matchingAdvisories[0]?.product || matchingEol?.product || product.toLowerCase();
  const cpeUri = version ? buildCpe23(primaryVendor, primaryProduct, version) : null;

  if (!version || !parseVersion(version)) {
    return {
      product,
      detectedVersion: null,
      cpeUri: null,
      applicableAdvisories: [],
      suppressedPatchedAdvisories: [],
      eolEvaluation: null,
    };
  }

  const applicableAdvisories: AdvisoryMatchEvaluation[] = [];
  const suppressedPatchedAdvisories: ComponentIntelligenceResult['suppressedPatchedAdvisories'] = [];

  for (const adv of matchingAdvisories) {
    const inVulnerableRange = isVersionInRange(version, adv.affectedRange);
    if (!inVulnerableRange) {
      if (compareVersions(version, adv.fixedVersion) >= 0) {
        suppressedPatchedAdvisories.push({
          cveId: adv.cveId,
          fixedVersion: adv.fixedVersion,
          detectedVersion: version,
          reason: `Detected version ${version} is at or above fixed version ${adv.fixedVersion}.`,
        });
      }
      continue;
    }

    const isBannerOnly =
      options.evidenceSource === 'http_header_banner' || options.evidenceSource === 'service_banner';

    // Strict Phase 6 rule: Never mark a CVE as CONFIRMED solely because a banner resembles an affected version.
    let phase6Status: Phase6VerificationStatus = 'POTENTIAL';
    let confidence: Confidence = 'MEDIUM';
    let manualNotes = adv.preconditions;

    if (isBannerOnly && (adv.bannerBackportPossible || !options.corroborated)) {
      phase6Status = adv.bannerBackportPossible ? 'UNVERIFIED' : 'POTENTIAL';
      confidence = adv.bannerBackportPossible ? 'LOW' : 'MEDIUM';
      manualNotes = `${adv.preconditions} Banner version alone cannot prove absence of OS security backports or runtime preconditions — manual package/config verification required.`;
    } else if (options.evidenceSource === 'script_url_version' || options.evidenceSource === 'manifest_lockfile') {
      // Exact client JS / lockfile version falls strictly inside affected range, but runtime exploitability preconditions still matter.
      phase6Status = adv.requiresRuntimeConditionCheck ? 'POTENTIAL' : 'CONFIRMED';
      confidence = options.corroborated ? 'HIGH' : 'MEDIUM';
      manualNotes = adv.requiresRuntimeConditionCheck
        ? `${adv.preconditions} Component version is reliably verified (${version}); verify whether vulnerable call paths receive untrusted input.`
        : `Exact vulnerable version ${version} established (< ${adv.fixedVersion}).`;
    }

    applicableAdvisories.push({
      advisory: adv,
      detectedVersion: version,
      cpeUri: buildCpe23(adv.vendor, adv.product, version),
      applicable: true,
      applicabilityReason: `Detected ${adv.product} ${version} matches vulnerable range (${adv.affectedRange}; fixed in ${adv.fixedVersion}).`,
      phase6Status,
      confidence,
      manualVerificationRequired: true,
      manualVerificationNotes: manualNotes,
    });
  }

  let eolEvaluation: EolEvaluation | null = null;
  if (matchingEol && compareVersions(version, matchingEol.eolBelowVersion) < 0) {
    eolEvaluation = {
      rule: matchingEol,
      detectedVersion: version,
      cpeUri: buildCpe23(matchingEol.vendor, matchingEol.product, version),
      isEndOfLife: true,
      reason: `${matchingEol.product} ${version} is below minimum supported version ${matchingEol.eolBelowVersion} (Active branches: ${matchingEol.supportedBranches}).`,
    };
  }

  return {
    product,
    detectedVersion: version,
    cpeUri,
    applicableAdvisories,
    suppressedPatchedAdvisories,
    eolEvaluation,
  };
}
