import type { OwaspScanOptions, ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import type { TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

export async function runAuthSessionAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient,
  options?: OwaspScanOptions
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];
  const isHttps = surface.baseUrl.startsWith('https://');

  // 1. Cookie Security Attributes Inspection (Secure, HttpOnly, SameSite, Max-Age/Expires)
  const observedCookies = new Map<string, { url: string; raw: string }>();
  for (const page of surface.pages) {
    for (const rawCookie of page.response.setCookies) {
      const name = rawCookie.split('=')[0]?.trim() || 'unnamed_cookie';
      if (!observedCookies.has(name)) {
        observedCookies.set(name, { url: page.url, raw: rawCookie });
      }
    }
  }

  for (const [cookieName, info] of observedCookies.entries()) {
    const lower = info.raw.toLowerCase();
    const missingFlags: string[] = [];
    if (!lower.includes('httponly')) missingFlags.push('HttpOnly');
    if (!lower.includes('secure')) missingFlags.push('Secure');
    if (!lower.includes('samesite')) missingFlags.push('SameSite');
    const hasExplicitExpiry = lower.includes('max-age=') || lower.includes('expires=');

    if (missingFlags.length > 0) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A07:2025',
          category: 'Authentication & Session Security',
          title: `Cookie "${cookieName}" Missing Security Attributes (${missingFlags.join(', ')})`,
          scanner_module: 'AUTH_SESSION_ENGINE',
          affected_url: info.url,
          http_method: 'GET',
          parameter: `Cookie:${cookieName}`,
          severity: missingFlags.includes('HttpOnly') ? 'MEDIUM' : 'LOW',
          confidence: 'HIGH',
          detection_status: 'CONFIRMED',
          technical_description:
            `Set-Cookie header for "${cookieName}" lacked recommended session hardening attributes: ${missingFlags.join(', ')}. ` +
            `Explicit expiration attribute present: ${hasExplicitExpiry ? 'Yes' : 'No (session cookie)'}.`,
          evidence: `Observed Set-Cookie on ${info.url}: "${info.raw}" (token value redacted). Missing: ${missingFlags.join(', ')}.`,
          expected_behavior: 'Session/auth cookies set HttpOnly, Secure, SameSite=Lax/Strict, and bounded lifetime.',
          actual_behavior: `Cookie omitted ${missingFlags.join(', ')}.`,
          impact:
            'Missing HttpOnly exposes cookies to script access if XSS occurs; missing Secure permits cleartext transmission; missing SameSite weakens CSRF defense.',
          remediation:
            'Configure HttpOnly, Secure (over HTTPS), SameSite=Lax or Strict, and explicit Max-Age/Expires session limits.',
          limitations: 'Evaluated cookies issued during unauthenticated GET crawl.',
          references: [
            'https://owasp.org/Top10/',
            'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html',
            'https://cwe.mitre.org/data/definitions/614.html',
          ],
        })
      );
    } else {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A07:2025',
          category: 'Authentication & Session Security',
          title: `Cookie "${cookieName}" Enforces HttpOnly, Secure, and SameSite`,
          scanner_module: 'AUTH_SESSION_ENGINE',
          affected_url: info.url,
          http_method: 'GET',
          parameter: `Cookie:${cookieName}`,
          severity: 'INFO',
          confidence: 'HIGH',
          detection_status: 'OBSERVATION',
          technical_description: `Cookie "${cookieName}" sets core transport and script isolation attributes.`,
          evidence: `Set-Cookie on ${info.url}: "${info.raw}" (value redacted). Explicit expiry: ${hasExplicitExpiry}.`,
          expected_behavior: 'Session cookies include HttpOnly, Secure, and SameSite.',
          actual_behavior: 'All three core attributes observed.',
          impact: 'Strong baseline browser protection for cookie handling.',
          remediation: 'No action required beyond verifying server-side session invalidation on sign-out.',
          limitations: 'Does not test server-side session token entropy or rotation.',
          references: ['https://owasp.org/Top10/'],
        })
      );
    }
  }

  // 2. Authentication Forms (Cleartext HTTP & CSRF Controls)
  const passwordForms = surface.forms.filter((f) => f.hasPassword);
  for (const form of passwordForms) {
    if (!isHttps || form.action.startsWith('http://')) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A07:2025',
          category: 'Authentication & Session Security',
          title: 'Login / Password Form Delivered or Submitted Over Cleartext HTTP',
          scanner_module: 'AUTH_SESSION_ENGINE',
          affected_url: form.action,
          http_method: form.method,
          parameter: 'password',
          severity: 'HIGH',
          confidence: 'HIGH',
          detection_status: 'CONFIRMED',
          cvss_score: 7.4,
          cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
          technical_description:
            'An HTML form containing an <input type="password"> field is hosted or submitted over unencrypted HTTP.',
          evidence: `Page ${form.pageUrl} contains <form action="${form.action}" method="${form.method}"> with password field over HTTP.`,
          expected_behavior: 'All authentication forms are served and submitted exclusively over HTTPS with HSTS.',
          actual_behavior: 'Authentication form uses plain HTTP.',
          impact: 'Credentials submitted by users can be intercepted in transit.',
          remediation: 'Serve all authentication routes strictly over HTTPS and redirect plain HTTP requests.',
          limitations: 'DOM form inspection; did not submit credentials.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/319.html'],
        })
      );
    }

    if (form.method === 'POST' && !form.hasCsrfToken) {
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A07:2025',
          category: 'Authentication & Session Security',
          title: 'Authentication POST Form Lacks Hidden Anti-CSRF Token Field',
          scanner_module: 'AUTH_SESSION_ENGINE',
          affected_url: form.action,
          http_method: 'POST',
          parameter: form.inputs.map((i) => i.name).join(', ') || null,
          severity: 'LOW',
          confidence: 'MEDIUM',
          detection_status: 'POTENTIAL',
          technical_description:
            'Login form uses POST without a recognizable hidden CSRF synchronizer field in HTML markup.',
          evidence: `POST form on ${form.pageUrl} -> ${form.action} fields: [${form.inputs.map((i) => i.name).join(', ')}].`,
          expected_behavior: 'State-changing forms include anti-CSRF tokens or custom-header token enforcement.',
          actual_behavior: 'No hidden CSRF token field observed in static HTML.',
          impact: 'Login CSRF could force a victim session into an attacker-controlled account if cookies are not SameSite-restricted.',
          remediation: 'Add a per-session anti-CSRF token or enforce custom CSRF header validation.',
          limitations: 'Static HTML inspection cannot observe dynamically injected JavaScript headers.',
          references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/352.html'],
        })
      );
    }
  }

  // 3. Rate-Limiting / Auth Header Indicators on Login Pages (Passive only, NEVER brute-force!)
  const authRateHeaders = surface.pages
    .map((p) => {
      const rl = p.response.headers['x-ratelimit-limit'] || p.response.headers['ratelimit-limit'] || p.response.headers['retry-after'];
      return rl ? `${p.url}: ${rl}` : null;
    })
    .filter(Boolean);

  if (passwordForms.length > 0 && authRateHeaders.length === 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A07:2025',
        category: 'Authentication & Session Security',
        title: 'Password Policy, Account Lockout & Brute-Force Controls Require Manual / Config Verification',
        scanner_module: 'AUTH_SESSION_ENGINE',
        affected_url: passwordForms[0].action,
        http_method: 'POST',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'NOT_TESTED',
        technical_description:
          'No rate-limit HTTP headers were observed on authentication pages. Per ethical non-destructive policy, password spraying, credential guessing, and brute-force lockout testing are prohibited.',
        evidence: `Discovered ${passwordForms.length} password form(s); no X-RateLimit-* headers returned on GET. Brute-force testing skipped safely.`,
        expected_behavior: 'Enforce rate limiting, strong password policy (NIST 800-63B), and MFA on authentication endpoints.',
        actual_behavior: 'Cannot be safely confirmed without submitting repeated invalid login attempts.',
        impact: 'Unverified brute-force/credential stuffing protections require backend configuration review.',
        remediation: 'Verify server-side rate limiting, password length/breached-password checks, and MFA enforcement in application configuration.',
        limitations: 'No credential submission or brute-force requests were attempted.',
        references: ['https://owasp.org/Top10/', 'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html'],
      })
    );
  }

  // 4. Optional Authorized Test Account Session Verification (no credentials stored in evidence)
  if (options?.userContext) {
    try {
      const authCheck = await client.request(surface.baseUrl, {
        method: 'GET',
        authContext: options.userContext,
      });
      const cacheCtl = authCheck.headers['cache-control'] || 'absent';
      findings.push(
        buildEvidenceFinding({
          owasp_code: 'A07:2025',
          category: 'Authentication & Session Security',
          title: `Authenticated Session Cache-Control Observation (Role: ${options.userContext.roleLabel})`,
          scanner_module: 'AUTH_SESSION_ENGINE',
          affected_url: surface.baseUrl,
          http_method: 'GET',
          parameter: 'Cache-Control',
          severity: cacheCtl.includes('no-store') ? 'INFO' : 'LOW',
          confidence: 'HIGH',
          detection_status: cacheCtl.includes('no-store') ? 'OBSERVATION' : 'POTENTIAL',
          technical_description:
            'Inspected Cache-Control directives returned when presenting an approved authenticated test context.',
          evidence: `Authenticated GET (${options.userContext.roleLabel}) returned HTTP ${authCheck.status} with Cache-Control: ${cacheCtl}.`,
          expected_behavior: 'Authenticated responses set Cache-Control: no-store to prevent shared/browser caching of session pages.',
          actual_behavior: `Cache-Control observed: ${cacheCtl}.`,
          impact: 'Without no-store, sensitive authenticated pages may be cached on shared browsers or intermediate proxies.',
          remediation: 'Set Cache-Control: no-store, private on authenticated responses.',
          limitations: 'Evaluated root page response with provided test session context.',
          references: ['https://owasp.org/Top10/'],
        })
      );
    } catch {
      // Ignore unreachable authenticated check
    }
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_AUTH_SESSION',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Controlled Auth & Session Analyzer',
    metadata: {
      cookies_inspected: observedCookies.size,
      password_forms_found: passwordForms.length,
    },
    findings,
  };
}
