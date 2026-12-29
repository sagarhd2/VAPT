import type { ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import { runTlsScan } from '../tlsScanner.ts';
import { runWebScan } from '../webScanner.ts';
import type { TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

const DIRECTORY_LISTING_PATTERNS: RegExp[] = [
  /<title>\s*Index of \//i,
  /<h1>\s*Index of \//i,
  /\[To Parent Directory\]/i,
];

const UNSAFE_HTTP_METHODS = ['TRACE', 'TRACK', 'PUT', 'DELETE', 'CONNECT'];

export async function runMisconfigurationAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient,
  allowedHost: string
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  // 1. Integrate HTTP & SSL/TLS analyzers cleanly
  const [webRes, tlsRes] = await Promise.all([
    runWebScan(surface.baseUrl, allowedHost),
    runTlsScan(surface.baseUrl),
  ]);

  for (const wf of webRes.findings) {
    const isCrypto = wf.owasp_code === 'A02:2021' || wf.category.includes('Cryptographic');
    const mappedCode = isCrypto ? 'A04:2025' : wf.owasp_code === 'A07:2021' ? 'A07:2025' : 'A02:2025';
    findings.push(
      buildEvidenceFinding({
        owasp_code: mappedCode,
        category: wf.category,
        title: wf.title,
        scanner_module: 'MISCONFIG_ENGINE',
        affected_url: wf.affected_component,
        http_method: 'GET',
        parameter: null,
        severity: wf.severity,
        confidence: wf.confidence,
        detection_status:
          wf.verification_status === 'CONFIRMED'
            ? 'CONFIRMED'
            : wf.verification_status === 'SUSPECTED'
              ? 'POTENTIAL'
              : wf.severity === 'INFO'
                ? 'INFORMATIONAL'
                : 'OBSERVATION',
        technical_description: `Integrated HTTP Security Analyzer observation: ${wf.title}.`,
        evidence: wf.evidence,
        expected_behavior: 'Hardened HTTP security headers and transport settings should be present.',
        actual_behavior: wf.evidence,
        impact: wf.impact,
        remediation: wf.remediation,
        limitations: wf.limitations,
        references: ['https://owasp.org/Top10/', 'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html'],
      })
    );
  }

  for (const tf of tlsRes.findings) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A04:2025',
        category: tf.category,
        title: tf.title,
        scanner_module: 'MISCONFIG_ENGINE',
        affected_url: tf.affected_component,
        http_method: 'TLS',
        parameter: null,
        severity: tf.severity,
        confidence: tf.confidence,
        detection_status: tf.severity === 'INFO' ? 'INFORMATIONAL' : tf.verification_status === 'CONFIRMED' ? 'CONFIRMED' : 'OBSERVATION',
        cvss_score: tf.cvss_score ?? null,
        cvss_vector: tf.cvss_vector ?? null,
        technical_description: `Integrated SSL/TLS Analyzer observation: ${tf.title}.`,
        evidence: tf.evidence,
        expected_behavior: 'Modern TLS 1.2/1.3 with valid, trusted X.509 certificate matching hostname.',
        actual_behavior: tf.evidence,
        impact: tf.impact,
        remediation: tf.remediation,
        limitations: tf.limitations,
        references: ['https://owasp.org/Top10/', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
      })
    );
  }

  // 2. Non-destructive HTTP OPTIONS inspection for advertised unsafe methods
  try {
    const optRes = await client.request(surface.baseUrl, { method: 'OPTIONS' });
    const allowHeader = optRes.headers['allow'] || optRes.headers['access-control-allow-methods'] || '';
    if (allowHeader) {
      const advertised = allowHeader
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter(Boolean);
      const unsafeFound = advertised.filter((m) => UNSAFE_HTTP_METHODS.includes(m));
      if (unsafeFound.length > 0) {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A02:2025',
            category: 'Security Misconfiguration',
            title: `HTTP OPTIONS Advertises Potentially Unsafe Methods (${unsafeFound.join(', ')})`,
            scanner_module: 'MISCONFIG_ENGINE',
            affected_url: surface.baseUrl,
            http_method: 'OPTIONS',
            parameter: 'Allow',
            severity: unsafeFound.includes('TRACE') || unsafeFound.includes('TRACK') ? 'MEDIUM' : 'LOW',
            confidence: 'MEDIUM',
            detection_status: 'OBSERVATION',
            cwe_id: 'CWE-650',
            technical_description:
              'Non-destructive HTTP OPTIONS request reported methods such as TRACE/PUT/DELETE in Allow headers.',
            evidence: `OPTIONS ${surface.baseUrl} returned HTTP ${optRes.status} with Allow/Methods: "${allowHeader}".`,
            expected_behavior: 'Only required HTTP methods (GET, HEAD, POST, OPTIONS) are enabled.',
            actual_behavior: `Advertised methods include ${unsafeFound.join(', ')}.`,
            impact: 'TRACE can facilitate cross-site tracing in legacy clients; unauthenticated PUT/DELETE can modify resources if not authorization-gated.',
            remediation: 'Disable TRACE/TRACK and restrict PUT/DELETE methods at the web server or router layer.',
            limitations: 'Inspected OPTIONS response headers only; did not execute PUT, DELETE, or TRACE requests.',
            references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/650.html'],
          })
        );
      }
    }
  } catch {
    // Ignore OPTIONS timeout/unsupported
  }

  // 3. Directory Listing & Debug / Diagnostic Header Exposure across crawled pages
  for (const page of surface.pages) {
    if (DIRECTORY_LISTING_PATTERNS.some((p) => p.test(page.response.body))) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A02:2025',
          category: 'Security Misconfiguration',
          title: 'Directory Listing Enabled on Web Endpoint',
          scanner_module: 'MISCONFIG_ENGINE',
          affected_url: page.url,
          http_method: 'GET',
          parameter: null,
          severity: 'MEDIUM',
          confidence: 'HIGH',
          detection_status: 'CONFIRMED',
          cwe_id: 'CWE-548',
          technical_description: 'Response HTML matches auto-generated web server directory index signatures.',
          evidence: `GET ${page.url} returned HTTP ${page.response.status} containing directory index markup.`,
          expected_behavior: 'Web servers disable directory indexing (Options -Indexes / autoindex off).',
          actual_behavior: 'Directory listing HTML was served.',
          impact: 'Exposes file structure and unlisted assets to unauthenticated visitors.',
          remediation: 'Disable directory auto-indexing in the web server configuration.',
          limitations: 'Inspected crawled HTML responses only.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/548.html'],
        })
      );
    }

    const debugHeaders = Object.keys(page.response.headers).filter((h) =>
      /^(x-debug|x-symfony-profiler|x-aspnetmvc-version|x-sourcefiles)/i.test(h)
    );
    if (debugHeaders.length > 0) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A02:2025',
          category: 'Security Misconfiguration',
          title: `Debug / Diagnostic Headers Exposed (${debugHeaders.join(', ')})`,
          scanner_module: 'MISCONFIG_ENGINE',
          affected_url: page.url,
          http_method: 'GET',
          parameter: debugHeaders.join(', '),
          severity: 'LOW',
          confidence: 'HIGH',
          detection_status: 'CONFIRMED',
          cwe_id: 'CWE-215',
          technical_description: 'HTTP response includes framework debugging or profiler headers.',
          evidence: debugHeaders.map((h) => `${h}: ${page.response.headers[h]}`).join('; '),
          expected_behavior: 'Production environments disable developer profiler and debug headers.',
          actual_behavior: `Exposed headers: ${debugHeaders.join(', ')}.`,
          impact: 'Debug headers may leak internal routing, timing, or stack diagnostics.',
          remediation: 'Disable debug/profiler mode in production configuration.',
          limitations: 'Passive response header inspection only.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/215.html'],
        })
      );
    }
  }

  // 4. API Specification & Sensitive Config/VCS Exposure Checks (with soft-404 guard)
  const baseParsed = new URL(surface.baseUrl);
  const basePathPrefix = baseParsed.pathname.replace(/\/$/, '').startsWith('/lab') ? '/lab' : '';
  const sensitiveProbePaths: Array<{
    path: string;
    kind: 'env' | 'git' | 'api_spec' | 'graphql';
    validator: (body: string, contentType: string) => boolean;
    title: string;
    severity: 'HIGH' | 'MEDIUM';
    cweId: string;
    impact: string;
    remediation: string;
  }> = [
    {
      path: `${basePathPrefix}/.env`,
      kind: 'env',
      validator: (b, ct) => !ct.includes('html') && /(?:DB_HOST|DB_PASS|API_KEY|SECRET_KEY|DATABASE_URL)\s*=/.test(b),
      title: 'Exposed Environment Configuration File (.env)',
      severity: 'HIGH',
      cweId: 'CWE-200',
      impact: 'Publicly readable .env files frequently leak database credentials, API keys, and signing secrets.',
      remediation: 'Block access to hidden dotfiles (.* ) at the reverse proxy/web server and move secrets out of web root.',
    },
    {
      path: `${basePathPrefix}/.git/HEAD`,
      kind: 'git',
      validator: (b, ct) => !ct.includes('html') && /^ref:\s*refs\//m.test(b.trim()),
      title: 'Exposed Git Repository Metadata (.git/HEAD)',
      severity: 'HIGH',
      cweId: 'CWE-200',
      impact: 'Exposed .git metadata allows reconstruction of application source code and historical commits.',
      remediation: 'Deny access to /.git/* paths in web server rules and exclude .git directories from deployment artifacts.',
    },
    {
      path: `${basePathPrefix}/api-docs.json`,
      kind: 'api_spec',
      validator: (b, ct) => !ct.includes('html') && (ct.includes('json') || b.trim().startsWith('{')) && /"(?:openapi|swagger|paths)"\s*:/.test(b),
      title: 'Unauthenticated OpenAPI / Swagger Specification Exposed',
      severity: 'MEDIUM',
      cweId: 'CWE-200',
      impact: 'Public API schemas enumerate internal endpoints, parameters, and authentication models to external attackers.',
      remediation: 'Restrict OpenAPI/Swagger documentation endpoints to authenticated developers or internal networks in production.',
    },
    {
      path: `${basePathPrefix}/graphql`,
      kind: 'graphql',
      validator: (b, ct) => (ct.includes('json') || b.includes('__schema') || b.includes('GraphQL')) && /introspection|__schema|queryType/i.test(b),
      title: 'GraphQL Endpoint / Introspection Exposure Observed',
      severity: 'MEDIUM',
      cweId: 'CWE-200',
      impact: 'Unrestricted GraphQL introspection reveals full query/mutation schemas, object fields, and sensitive admin operations.',
      remediation: 'Disable GraphQL introspection in production environments and enforce query depth/complexity limits and authorization.',
    },
  ];

  for (const probe of sensitiveProbePaths) {
    try {
      const targetProbeUrl = `${baseParsed.origin}${probe.path}`;
      const res = await client.request(targetProbeUrl, { method: 'GET' });
      const ct = (res.headers['content-type'] || '').toLowerCase();
      if (res.status === 200 && probe.validator(res.body, ct)) {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A02:2025',
            category: probe.kind === 'api_spec' || probe.kind === 'graphql' ? 'API Security & Exposure' : 'Sensitive Information Exposure',
            title: probe.title,
            scanner_module: 'MISCONFIG_ENGINE',
            affected_url: targetProbeUrl,
            http_method: 'GET',
            parameter: null,
            severity: probe.severity,
            confidence: 'HIGH',
            detection_status: 'CONFIRMED',
            phase6_status: 'CONFIRMED',
            cwe_id: probe.cweId,
            cvss_score: probe.severity === 'HIGH' ? 7.5 : 5.3,
            cvss_vector:
              probe.severity === 'HIGH'
                ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
                : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
            cvss_v4_score: probe.severity === 'HIGH' ? 6.9 : 5.3,
            cvss_v4_vector:
              probe.severity === 'HIGH'
                ? 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
                : 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N',
            technical_description: `Probed ${targetProbeUrl} and verified structural signature (non-HTML ${ct || 'text/json'} HTTP 200 response matching ${probe.kind} format).`,
            evidence: `GET ${targetProbeUrl} returned HTTP 200 (${res.body.length} bytes, Content-Type: ${ct || 'unknown'}).`,
            expected_behavior: 'Sensitive configuration files and internal API schemas are not publicly exposed without authentication.',
            actual_behavior: `Resource ${probe.path} is publicly accessible and matched structural validation.`,
            impact: probe.impact,
            remediation: probe.remediation,
            limitations: 'Verified response structure and status code; secret tokens are automatically redacted in evidence.',
            references: ['https://owasp.org/Top10/', `https://cwe.mitre.org/data/definitions/${probe.cweId.replace('CWE-', '')}.html`],
          })
        );
      }
    } catch {
      // Ignore unreachable probe path
    }
  }

  // 5. Safe check for robots.txt non-sensitive diagnostic exposure
  try {
    const robotsUrl = new URL('/robots.txt', surface.baseUrl).toString();
    const basePath = new URL(surface.baseUrl).pathname.replace(/\/$/, '');
    const labRobotsUrl = basePath.startsWith('/lab') ? `${new URL(surface.baseUrl).origin}/lab/robots.txt` : robotsUrl;
    const rRes = await client.request(labRobotsUrl, { method: 'GET' });
    if (rRes.status === 200 && /disallow:\s*\//i.test(rRes.body) && rRes.body.length < 4096) {
      const disallows = rRes.body
        .split('\n')
        .filter((l) => /^disallow:/i.test(l.trim()))
        .slice(0, 5)
        .map((l) => l.trim());
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A02:2025',
          category: 'Security Misconfiguration',
          title: 'robots.txt Disallow Directives Observed (Path Enumeration Review)',
          scanner_module: 'MISCONFIG_ENGINE',
          affected_url: labRobotsUrl,
          http_method: 'GET',
          parameter: null,
          severity: 'INFO',
          confidence: 'HIGH',
          detection_status: 'INFORMATIONAL',
          cwe_id: 'CWE-200',
          technical_description:
            'robots.txt is publicly readable and lists Disallow paths. Sensitive routes should be access-controlled rather than hidden via robots.txt.',
          evidence: `GET ${labRobotsUrl} returned HTTP 200. Sample directives: ${disallows.join(' | ')}`,
          expected_behavior: 'Restricted paths require authentication regardless of robots.txt entries.',
          actual_behavior: `Publicly lists ${disallows.length} Disallow rule(s).`,
          impact: 'Informational disclosure of path names intended to be excluded from search crawlers.',
          remediation: 'Verify every disallowed path enforces server-side authorization; avoid listing sensitive filenames in robots.txt.',
          limitations: 'Did not automatically fetch or download disallowed confidential files.',
          references: ['https://owasp.org/Top10/'],
        })
      );
    }
  } catch {
    // Ignore missing robots.txt
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_MISCONFIGURATION',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Security Misconfiguration & API/Config Analyzer (HTTP + TLS Integrated)',
    metadata: {
      http_metadata: webRes.metadata || null,
      tls_metadata: tlsRes.metadata || null,
    },
    findings,
  };
}
