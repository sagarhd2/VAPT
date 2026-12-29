import type { ScannerFindingInput, ScannerModuleResult, TechnologyObservation } from '../../types.ts';
import { runTechnologyScan } from '../techScanner.ts';
import type { TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

const STACK_TRACE_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: 'Node.js / V8 Stack Frame', pattern: /\bat\s+[A-Za-z0-9_$.]+\s+\([^\n)]+:\d+:\d+\)/ },
  { label: 'Python Traceback', pattern: /Traceback \(most recent call last\):/ },
  { label: 'Java / Spring Exception', pattern: /(?:java\.lang\.|javax\.servlet\.|org\.springframework\.)[A-Za-z]+Exception/ },
  { label: 'PHP Fatal / Warning', pattern: /(?:Fatal error|Warning|Parse error):\s+.*\sin\s+.*\son line\s+\d+/i },
  { label: 'Database Stack / Error Text', pattern: /SQLITE_ERROR|pg_query\(\)|You have an error in your SQL syntax/i },
];

const DESERIALIZATION_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: 'Java ObjectInputStream Base64 Header (rO0AB)', pattern: /\brO0AB[A-Za-z0-9+/=]{6,}/ },
  { label: 'PHP Serialized Object Format', pattern: /(?:^|[;=&"'\s])O:\d+:"[A-Za-z0-9_\\]+":\d+:\{/ },
  { label: 'Polymorphic JSON Type Marker ($type / @class)', pattern: /"(?:\$type|@class)"\s*:\s*"[^"]+"/ },
  { label: 'Python Pickle Base64 Header Indicator', pattern: /\bgASV[A-Za-z0-9+/=]{8,}/ },
];

export async function runSupplyChainAssessment(
  surface: TargetAttackSurface,
  allowedHost: string
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  const extraUrls = surface.pages.map((p) => p.url).filter((u) => u !== surface.baseUrl);
  const techRes = await runTechnologyScan(surface.baseUrl, allowedHost, undefined, extraUrls);
  const technologies = ((techRes.metadata?.technologies as TechnologyObservation[]) || []).slice(0, 25);

  // Propagate verified CVE & EOL version findings with full provenance
  for (const tf of techRes.findings) {
    if (tf.cve_id || /end-of-life/i.test(tf.title)) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: tf.owasp_code || 'A03:2025',
          category: tf.category,
          title: tf.title,
          scanner_module: 'SUPPLY_CHAIN_ENGINE',
          affected_url: tf.affected_component,
          http_method: 'GET',
          parameter: null,
          severity: tf.severity,
          confidence: tf.confidence,
          detection_status: tf.detection_status || 'POTENTIAL',
          cvss_score: tf.cvss_score ?? null,
          cvss_vector: tf.cvss_vector ?? null,
          cve_id: tf.cve_id ?? null,
          cwe_id: tf.cwe_id ?? 'CWE-1395',
          cpe_uri: tf.cpe_uri ?? null,
          cvss_v4_score: tf.cvss_v4_score ?? null,
          cvss_v4_vector: tf.cvss_v4_vector ?? null,
          kev_listed: Boolean(tf.kev_listed),
          kev_notes: tf.kev_notes ?? null,
          phase6_status: tf.phase6_status ?? 'POTENTIAL',
          technical_description: tf.technical_description || tf.impact,
          evidence: tf.evidence,
          expected_behavior: tf.expected_behavior || 'Components are upgraded to patched, non-EOL versions.',
          actual_behavior: tf.actual_behavior || tf.evidence,
          impact: tf.impact,
          remediation: tf.remediation,
          limitations: tf.limitations,
          references: tf.references || ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/1395.html'],
        })
      );
    }
  }

  if (technologies.length > 0) {
    const versioned = technologies.filter((t) => Boolean(t.version));
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A03:2025',
        category: 'Software Supply Chain Failures',
        title: `Observable Software Components Identified (${technologies.length} Total, ${versioned.length} With Version Banners)`,
        scanner_module: 'SUPPLY_CHAIN_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'OBSERVATION',
        cwe_id: 'CWE-1395',
        technical_description:
          'Recorded observable component names and versions from HTTP headers, cookies, and DOM markers across inspected pages. CVE matches are reported separately only when version ranges deterministically match grounded advisories.',
        evidence: technologies
          .map((t) => `${t.name}${t.version ? ` v${t.version}` : ' (version unverified)'} [${t.method}: ${t.evidence}]`)
          .join(' | '),
        expected_behavior: 'Third-party components are tracked via SBOM/lockfiles and kept patched against vendor advisories.',
        actual_behavior: `Observed ${technologies.length} component indicator(s) externally.`,
        impact: 'Outdated third-party libraries may introduce known vulnerabilities; external banners alone cannot audit internal package trees.',
        remediation: 'Audit lockfiles (package-lock.json, requirements.txt) with automated SCA tools and suppress unneeded version headers.',
        limitations: 'Transitive dependencies, backend packages, and SBOM verification cannot be inspected over HTTP.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/1395.html'],
      })
    );
  }

  findings.push(
    buildEvidenceFinding({
      owasp_code: 'A03:2025',
      category: 'Software Supply Chain Failures',
      title: 'Lockfile, SBOM & CI/CD Provenance Checks Require Internal Repository Audit',
      scanner_module: 'SUPPLY_CHAIN_ENGINE',
      affected_url: surface.baseUrl,
      http_method: 'N/A',
      parameter: null,
      severity: 'INFO',
      confidence: 'HIGH',
      detection_status: 'NOT_TESTED',
      cwe_id: 'CWE-1395',
      technical_description:
        'Dynamic black-box HTTP scanning cannot verify package lockfiles, dependency pinning, or build pipeline signatures.',
      evidence: 'External HTTP probes cannot access repository lockfiles or CI/CD attestations.',
      expected_behavior: 'Dependencies are pinned, signed, and scanned continuously in CI/CD.',
      actual_behavior: 'Internal supply chain controls marked NOT_TESTED over HTTP.',
      impact: 'Unverified dependency chains risk upstream tampering or vulnerable packages.',
      remediation: 'Run SCA (npm audit / pip-audit / CycloneDX SBOM) in CI and verify package checksums.',
      limitations: 'Requires source repository or container image inspection.',
      references: ['https://owasp.org/Top10/'],
    })
  );

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_A03_SUPPLY_CHAIN',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Software Supply Chain & CVE Analyzer',
    metadata: { observed_components: technologies, cve_evaluations: techRes.metadata?.cve_evaluations || [] },
    findings,
  };
}

export async function runInsecureDesignAssessment(
  surface: TargetAttackSurface,
  client?: ControlledHttpClient
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  for (const form of surface.forms) {
    if (form.method === 'POST' && !form.hasCsrfToken) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A06:2025',
          category: 'Insecure Design',
          title: 'State-Changing POST Form Lacks Hidden Anti-CSRF Token Field',
          scanner_module: 'DESIGN_ENGINE',
          affected_url: form.action,
          http_method: 'POST',
          parameter: form.inputs.map((i) => i.name).join(', ') || null,
          severity: 'MEDIUM',
          confidence: 'MEDIUM',
          detection_status: 'POTENTIAL',
          cwe_id: 'CWE-352',
          technical_description:
            'Inspected HTML form structure and observed a POST action without a recognizable anti-CSRF hidden input.',
          evidence: `Page ${form.pageUrl} renders <form action="${form.action}" method="POST"> with fields [${form.inputs.map((i) => i.name).join(', ')}].`,
          expected_behavior: 'State-changing forms enforce anti-CSRF synchronizer tokens or SameSite=Strict + custom request headers.',
          actual_behavior: 'No hidden CSRF token field detected in HTML.',
          impact: 'If cookie-authenticated without CSRF validation, attackers could forge cross-origin state changes.',
          remediation: 'Implement server-validated anti-CSRF tokens alongside SameSite cookie attributes.',
          limitations: 'Cannot detect custom JavaScript fetch headers added dynamically.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/352.html'],
        })
      );
    }
  }

  const ssrfParams = surface.parameters.filter((p) =>
    /^(url|uri|target|dest|redirect|next|callback|fetch|feed|src|webhook)$/i.test(p.param)
  );
  for (const sp of ssrfParams) {
    let ssrfElevated = false;
    if (client && sp.method === 'GET') {
      try {
        const probeVal = 'https://aegis-ssrf-canary.invalid/probe';
        const res = await client.request(`${sp.endpoint}?${encodeURIComponent(sp.param)}=${encodeURIComponent(probeVal)}`, {
          method: 'GET',
        });
        const loc = res.headers['location'] || '';
        const reflectsTarget = loc.includes('aegis-ssrf-canary.invalid') || res.body.includes('aegis-ssrf-canary.invalid');
        const triggersFetchError = /(?:outbound|fetch|ssrf|enotfound|econnrefused|destination_accepted)/i.test(res.body);
        if (reflectsTarget || triggersFetchError) {
          ssrfElevated = true;
          findings.push(
            buildEvidenceFinding({
              owasp_code: 'A06:2025',
              category: 'SSRF & Unvalidated URL Handling',
              title: `Server-Side URL/Redirect Parameter Reflects Unvalidated External Destination (${sp.param})`,
              scanner_module: 'DESIGN_ENGINE',
              affected_url: `${sp.endpoint}?${sp.param}=`,
              http_method: 'GET',
              parameter: sp.param,
              severity: triggersFetchError ? 'HIGH' : 'MEDIUM',
              confidence: 'MEDIUM',
              detection_status: 'POTENTIAL',
              phase6_status: 'POTENTIAL',
              cwe_id: triggersFetchError ? 'CWE-918' : 'CWE-601',
              cvss_score: triggersFetchError ? 7.5 : 6.1,
              cvss_vector: triggersFetchError
                ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'
                : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
              technical_description:
                'Supplied an unresolvable `.invalid` test URL to a URL-accepting parameter and observed either server fetch handling feedback or unvalidated Location/response reflection.',
              evidence: `Baseline vs benign probe GET ${sp.endpoint}?${sp.param}=${encodeURIComponent(probeVal)} returned HTTP ${res.status}${loc ? ` with Location: ${loc}` : ''}.`,
              expected_behavior: 'Server strictly allowlists permitted hosts/schemes and rejects arbitrary external URLs before server-side fetching or redirecting.',
              actual_behavior: 'Arbitrary external `.invalid` destination was accepted or reflected without allowlist rejection.',
              impact: 'Without strict egress allowlists and metadata IP blocking, SSRF parameters may allow internal network probing or cloud metadata access.',
              remediation: 'Validate destination URLs against an explicit host/path allowlist, block RFC1918/link-local/loopback IP ranges after DNS resolution, and disable HTTP redirects on server-side fetchers.',
              limitations: 'Used a safe `.invalid` canary URL; no actual outbound request or internal network access was performed.',
              references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/918.html'],
            })
          );
        }
      } catch {
        // Ignore probe network error
      }
    }

    if (!ssrfElevated) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A06:2025',
          category: 'Insecure Design',
          title: `URL-Accepting Parameter Identified for SSRF/Open-Redirect Review (${sp.param})`,
          scanner_module: 'DESIGN_ENGINE',
          affected_url: `${sp.endpoint}?${sp.param}=`,
          http_method: sp.method,
          parameter: sp.param,
          severity: 'INFO',
          confidence: 'LOW',
          detection_status: 'OBSERVATION',
          cwe_id: 'CWE-918',
          technical_description:
            'Discovered a query/form parameter whose name matches common URL or redirect destination patterns.',
          evidence: `Discovered parameter "${sp.param}" via ${sp.source} on ${sp.endpoint}.`,
          expected_behavior: 'Server strictly allowlists permitted redirect paths and outbound URL hosts.',
          actual_behavior: 'URL/redirect parameter name observed; requires design validation.',
          impact: 'Unvalidated URL parameters may allow open redirects or Server-Side Request Forgery.',
          remediation: 'Enforce strict destination allowlists and block private/metadata IP ranges.',
          limitations: 'Heuristic parameter name observation only; no outbound SSRF payload sent.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/918.html'],
        })
      );
    }
  }

  findings.push(
    buildEvidenceFinding({
      owasp_code: 'A06:2025',
      category: 'Insecure Design',
      title: 'Business-Logic Threat Modeling & Abuse-Case Controls Require Manual Assessment',
      scanner_module: 'DESIGN_ENGINE',
      affected_url: surface.baseUrl,
      http_method: 'N/A',
      parameter: null,
      severity: 'INFO',
      confidence: 'HIGH',
      detection_status: 'NOT_TESTED',
      technical_description:
        'Architectural threat modeling, multi-step workflow abuse cases, and race conditions cannot be verified purely by automated scanners.',
      evidence: 'Automated checks cover static CSRF/parameter design indicators only.',
      expected_behavior: 'Design reviews validate trust boundaries, rate budgets, and workflow invariants.',
      actual_behavior: 'Manual architecture review required.',
      impact: 'Business logic flaws can bypass technical controls if workflows lack invariant checks.',
      remediation: 'Conduct threat modeling and manual design review for critical business workflows.',
      limitations: 'Design intent cannot be inferred automatically over HTTP.',
      references: ['https://owasp.org/Top10/'],
    })
  );

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_A06_INSECURE_DESIGN',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Design, SSRF & Workflow Indicator Analyzer',
    metadata: { forms_checked: surface.forms.length, ssrf_candidates: ssrfParams.length },
    findings,
  };
}

export async function runIntegrityAssessment(surface: TargetAttackSurface): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  const scriptsNoSri = surface.externalScripts.filter((s) => !s.hasIntegrity);
  const stylesNoSri = surface.externalStylesheets.filter((s) => !s.hasIntegrity);
  const mixedScripts = surface.externalScripts.filter((s) => s.isHttpOnHttps);

  // Check crawled responses/forms/cookies for insecure deserialization indicators (passive only)
  for (const page of surface.pages) {
    const cookieHeader = page.response.headers['set-cookie'] || '';
    const combinedText = `${cookieHeader}\n${page.response.body.slice(0, 12000)}`;
    const matchedPattern = DESERIALIZATION_PATTERNS.find((p) => p.pattern.test(combinedText));
    if (matchedPattern) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A08:2025',
          category: 'Insecure Deserialization Indicators',
          title: `Potential Serialized Object Pattern Observed (${matchedPattern.label})`,
          scanner_module: 'INTEGRITY_ENGINE',
          affected_url: page.url,
          http_method: 'GET',
          parameter: 'Response / Cookie / Form Payload',
          severity: 'HIGH',
          confidence: 'LOW',
          detection_status: 'POTENTIAL',
          phase6_status: 'UNVERIFIED',
          cwe_id: 'CWE-502',
          cvss_score: null,
          cvss_vector: null,
          technical_description:
            'Observed serialized object or polymorphic type marker in HTTP response, form value, or cookie. Deserializing untrusted client-modifiable objects can cause arbitrary code execution or state tampering.',
          evidence: `Matched ${matchedPattern.label} on ${page.url} (passive observation; no exploit gadget sent).`,
          expected_behavior: 'Applications exchange pure data formats (strict JSON schemas) without native object serialization or unauthenticated polymorphic type bindings.',
          actual_behavior: `Detected ${matchedPattern.label} marker in application output.`,
          impact: 'If client-submitted serialized blobs are deserialized without HMAC verification or strict type allowlisting, remote code execution or privilege escalation may be possible.',
          remediation: 'Replace native binary/object deserialization with strict schema-validated JSON and enforce HMAC signatures on any server-issued state tokens.',
          limitations: 'Passive pattern observation only; server-side deserialization sink must be confirmed via code review.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/502.html'],
        })
      );
    }
  }

  if (scriptsNoSri.length > 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A08:2025',
        category: 'Software or Data Integrity Failures',
        title: `External Script Tags Missing Subresource Integrity (SRI) (${scriptsNoSri.length})`,
        scanner_module: 'INTEGRITY_ENGINE',
        affected_url: scriptsNoSri[0].pageUrl,
        http_method: 'GET',
        parameter: 'script[src]',
        severity: 'LOW',
        confidence: 'HIGH',
        detection_status: 'CONFIRMED',
        cwe_id: 'CWE-353',
        technical_description: 'External third-party scripts are included without cryptographic integrity="sha..." attributes.',
        evidence: `Scripts without integrity attribute: ${scriptsNoSri.slice(0, 5).map((s) => s.src).join(', ')}`,
        expected_behavior: 'Third-party scripts include SRI hashes and crossorigin="anonymous" or are self-hosted.',
        actual_behavior: `${scriptsNoSri.length} external script tag(s) lack SRI attributes.`,
        impact: 'If an external CDN is compromised, tampered scripts execute with full origin privileges.',
        remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" or vendor third-party scripts locally.',
        limitations: 'Static HTML inspection only; dynamically loaded scripts are not evaluated.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/353.html'],
      })
    );
  }

  if (stylesNoSri.length > 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A08:2025',
        category: 'Software or Data Integrity Failures',
        title: `External Stylesheets Missing Subresource Integrity (SRI) (${stylesNoSri.length})`,
        scanner_module: 'INTEGRITY_ENGINE',
        affected_url: stylesNoSri[0].pageUrl,
        http_method: 'GET',
        parameter: 'link[href]',
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'OBSERVATION',
        cwe_id: 'CWE-353',
        technical_description: 'External CSS stylesheets lack Subresource Integrity verification.',
        evidence: `Stylesheets without integrity: ${stylesNoSri.slice(0, 5).map((s) => s.href).join(', ')}`,
        expected_behavior: 'External CSS assets include SRI hashes.',
        actual_behavior: `${stylesNoSri.length} external stylesheet(s) lack integrity attribute.`,
        impact: 'Tampered external stylesheets can alter UI or exfiltrate certain DOM attributes.',
        remediation: 'Add SRI integrity hashes or bundle stylesheets locally.',
        limitations: 'Static HTML inspection only.',
        references: ['https://owasp.org/Top10/'],
      })
    );
  }

  if (mixedScripts.length > 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A08:2025',
        category: 'Software or Data Integrity Failures',
        title: `Mixed-Content Cleartext Script Referenced on HTTPS Page (${mixedScripts.length})`,
        scanner_module: 'INTEGRITY_ENGINE',
        affected_url: mixedScripts[0].pageUrl,
        http_method: 'GET',
        parameter: 'script[src]',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        detection_status: 'CONFIRMED',
        cwe_id: 'CWE-319',
        technical_description: 'An HTTPS page references an external JavaScript file over unencrypted http://.',
        evidence: `Cleartext script URLs: ${mixedScripts.map((s) => s.src).join(', ')}`,
        expected_behavior: 'All scripts loaded on HTTPS pages use HTTPS.',
        actual_behavior: 'Active script loaded via http://.',
        impact: 'Active mixed content allows network tampering with page JavaScript unless blocked by browser.',
        remediation: 'Upgrade all script URLs to HTTPS or self-host over HTTPS.',
        limitations: 'Static DOM check.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/319.html'],
      })
    );
  }

  if (findings.length === 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A08:2025',
        category: 'Software or Data Integrity Failures',
        title: 'No Unverified External Scripts, Deserialization Markers, or Mixed-Content Issues Observed',
        scanner_module: 'INTEGRITY_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'INFORMATIONAL',
        technical_description:
          'Inspected HTML script/stylesheet references and HTTP payloads; no external scripts lacking SRI, mixed-content scripts, or serialized object signatures were found.',
        evidence: `Inspected ${surface.pages.length} page(s); external scripts without SRI: 0, mixed-content scripts: 0.`,
        expected_behavior: 'External scripts use HTTPS and SRI hashes.',
        actual_behavior: 'No unverified external scripts observed.',
        impact: 'Server-side deserialization sinks require separate source code inspection.',
        remediation: 'Continue enforcing SRI on third-party subresources and signed deployments.',
        limitations: 'Does not inspect internal backend deserialization routines or CI/CD pipeline integrity.',
        references: ['https://owasp.org/Top10/'],
      })
    );
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_A08_INTEGRITY',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Subresource, Deserialization & Data Integrity Analyzer',
    metadata: {
      external_scripts: surface.externalScripts.length,
      external_stylesheets: surface.externalStylesheets.length,
    },
    findings,
  };
}

export async function runLoggingAssessment(surface: TargetAttackSurface): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();

  const correlationHeader =
    surface.rootResponse.headers['x-request-id'] ||
    surface.rootResponse.headers['x-correlation-id'] ||
    surface.rootResponse.headers['traceparent'] ||
    null;

  const findings: ScannerFindingInput[] = [
    buildEvidenceFinding({
      owasp_code: 'A09:2025',
      category: 'Security Logging and Alerting Failures',
      title: correlationHeader
        ? 'Request Traceability Header Observed; Server-Side Logging & SIEM Alerting Marked NOT_TESTED'
        : 'Security Logging, Audit Trail & SIEM Alerting Marked NOT_TESTED (Cannot Be Verified Externally)',
      scanner_module: 'LOGGING_ENGINE',
      affected_url: surface.baseUrl,
      http_method: 'GET',
      parameter: correlationHeader ? 'X-Request-Id / Traceparent' : null,
      severity: 'INFO',
      confidence: 'HIGH',
      detection_status: 'NOT_TESTED',
      cwe_id: 'CWE-778',
      technical_description:
        'External HTTP scanners cannot verify whether login failures, access-control denials, or injection attempts are logged centrally or trigger security alerts.',
      evidence: correlationHeader
        ? `Observed correlation header on root response (${correlationHeader}); internal audit log pipeline cannot be verified over HTTP.`
        : 'No request correlation header observed; server-side logging and alerting telemetry cannot be assessed via black-box HTTP probes.',
      expected_behavior:
        'Authentication events, authorization denials, and input errors are logged centrally without sensitive secrets and monitored with alerting rules.',
      actual_behavior: 'Server-side logging and alerting posture cannot be confirmed externally (NOT_TESTED).',
      impact: 'Blind spots in security logging delay detection and incident containment.',
      remediation:
        'Review internal application logging config, verify structured audit logs for auth/RBAC events, and test SIEM alert thresholds.',
      limitations: 'Requires access to server logs, SIEM rules, or approved operational documentation.',
      references: ['https://owasp.org/Top10/', 'https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html'],
    }),
  ];

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_A09_LOGGING',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Logging & Alerting Boundary Checker',
    metadata: { correlation_header_observed: Boolean(correlationHeader) },
    findings,
  };
}

export async function runExceptionHandlingAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  const testUrls: Array<{ url: string; param: string; note: string }> = [];
  for (const p of surface.parameters.slice(0, 4)) {
    testUrls.push({
      url: `${p.endpoint}?${encodeURIComponent(p.param)}=aegis_invalid_99999999999999999`,
      param: p.param,
      note: 'malformed/oversized benign token',
    });
  }

  const baseParsed = new URL(surface.baseUrl);
  if (baseParsed.pathname.replace(/\/$/, '').startsWith('/lab')) {
    testUrls.push({
      url: `${baseParsed.origin}/lab/error-demo?mode=invalid_probe`,
      param: 'mode',
      note: 'lab exception-handling fixture',
    });
  }

  let stackTracesDetected = 0;

  for (const probe of testUrls) {
    try {
      const res = await client.request(probe.url, { method: 'GET' });
      const matchedTrace = STACK_TRACE_PATTERNS.find((st) => st.pattern.test(res.body));
      const pathLeakMatch = res.body.match(/(?:\/app\/[^\s<)"']+|\/var\/www\/[^\s<)"']+|[A-Za-z]:\\[^\s<)"']+)/);

      if (matchedTrace || pathLeakMatch) {
        stackTracesDetected += 1;
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A10:2025',
            category: 'Mishandling of Exceptional Conditions',
            title: `Verbose Error / Stack Trace Disclosure on Malformed Input (${probe.param})`,
            scanner_module: 'EXCEPTION_ENGINE',
            affected_url: probe.url.split('?')[0],
            http_method: 'GET',
            parameter: probe.param,
            severity: 'MEDIUM',
            confidence: 'HIGH',
            detection_status: 'CONFIRMED',
            cwe_id: 'CWE-209',
            technical_description:
              'Sending a harmless malformed parameter value triggered a verbose technical error message disclosing stack trace or internal file path details.',
            evidence:
              `GET ${probe.url} (${probe.note}) returned HTTP ${res.status}. ` +
              `${matchedTrace ? `Matched ${matchedTrace.label}. ` : ''}` +
              `${pathLeakMatch ? `Disclosed internal path "${pathLeakMatch[0]}".` : ''}`,
            expected_behavior: 'Unhandled exceptions are caught cleanly and return generic error messages with a reference ID.',
            actual_behavior: `Returned HTTP ${res.status} containing internal stack trace/path details.`,
            impact: 'Stack traces and internal paths disclose implementation structure and aid further reconnaissance.',
            remediation: 'Enable centralized exception handling, suppress stack traces in HTTP responses, and log full diagnostics server-side only.',
            limitations: 'Tested harmless malformed GET inputs only.',
            references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/209.html'],
          })
        );
      } else if (res.status >= 500) {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A10:2025',
            category: 'Mishandling of Exceptional Conditions',
            title: `Unhandled HTTP ${res.status} Error on Malformed Input (${probe.param})`,
            scanner_module: 'EXCEPTION_ENGINE',
            affected_url: probe.url.split('?')[0],
            http_method: 'GET',
            parameter: probe.param,
            severity: 'LOW',
            confidence: 'MEDIUM',
            detection_status: 'POTENTIAL',
            cwe_id: 'CWE-755',
            technical_description: 'Endpoint responded with HTTP 5xx to a harmless malformed query parameter without stack leakage.',
            evidence: `GET ${probe.url} returned HTTP ${res.status} (${res.body.length} bytes).`,
            expected_behavior: 'Invalid inputs return structured HTTP 400 validation errors rather than HTTP 5xx failures.',
            actual_behavior: `Returned HTTP ${res.status}.`,
            impact: 'Unhandled edge-case exceptions can cause degraded reliability or inconsistent fail-open/fail-closed behavior.',
            remediation: 'Validate query parameters strictly and wrap handlers in consistent error middleware.',
            limitations: 'Tested GET query parameters only.',
            references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/755.html'],
          })
        );
      }
    } catch {
      // Skip unreachable endpoint
    }
  }

  if (findings.length === 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A10:2025',
        category: 'Mishandling of Exceptional Conditions',
        title: 'No Verbose Stack Traces Observed on Malformed Input Probes',
        scanner_module: 'EXCEPTION_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'MEDIUM',
        detection_status: 'INFORMATIONAL',
        technical_description:
          'Tested malformed benign query values and inspected responses for stack traces or internal file paths.',
        evidence: `Checked ${testUrls.length} malformed input probe(s); 0 verbose stack traces detected.`,
        expected_behavior: 'Errors return generic client messages without internal stack frames.',
        actual_behavior: 'No stack trace disclosures observed on probed endpoints.',
        impact: 'No verbose error leakage observed in tested GET paths.',
        remediation: 'Verify fail-closed exception handling across authenticated POST/API routes as well.',
        limitations: 'External GET probe only; fail-open dependency behavior requires internal fault-injection testing.',
        references: ['https://owasp.org/Top10/'],
      })
    );
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_A10_EXCEPTIONS',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Exception & Error Handling Analyzer',
    metadata: { probes_run: testUrls.length, stack_traces_detected: stackTracesDetected },
    findings,
  };
}
