import * as cheerio from 'cheerio';
import { assertSafeOutboundUrl } from '../security.ts';
import type { ScannerFindingInput, ScannerModuleResult } from '../types.ts';

interface SecurityHeaderSpec {
  header: string;
  label: string;
  impact: string;
  remediation: string;
  severityIfMissing: 'LOW' | 'INFO';
}

const SECURITY_HEADERS: SecurityHeaderSpec[] = [
  {
    header: 'content-security-policy',
    label: 'Content-Security-Policy (CSP)',
    impact: 'Without a CSP header, browsers lack an additional defense-in-depth policy restricting script and resource origins.',
    remediation: "Define a strict Content-Security-Policy header (e.g., default-src 'self'; object-src 'none'; frame-ancestors 'none').",
    severityIfMissing: 'LOW',
  },
  {
    header: 'x-frame-options',
    label: 'X-Frame-Options',
    impact: 'Absence of X-Frame-Options (or CSP frame-ancestors) may allow the page to be embedded in external frames (clickjacking risk).',
    remediation: "Set X-Frame-Options: DENY or SAMEORIGIN alongside CSP frame-ancestors 'none'.",
    severityIfMissing: 'LOW',
  },
  {
    header: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    impact: 'Browsers may perform MIME-type sniffing on responses without nosniff configured.',
    remediation: 'Set X-Content-Type-Options: nosniff on all HTTP responses.',
    severityIfMissing: 'LOW',
  },
  {
    header: 'referrer-policy',
    label: 'Referrer-Policy',
    impact: 'Default browser referrer behavior may leak path or query parameters to third-party origins.',
    remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
    severityIfMissing: 'INFO',
  },
  {
    header: 'permissions-policy',
    label: 'Permissions-Policy',
    impact: 'Browser features such as geolocation, camera, and microphone are not explicitly restricted via HTTP policy.',
    remediation: 'Configure Permissions-Policy to disable unused browser APIs.',
    severityIfMissing: 'INFO',
  },
];

async function safeFetch(url: string, allowedHost: string, timeoutMs = 5000, externalSignal?: AbortSignal): Promise<Response> {
  if (externalSignal?.aborted) {
    throw new Error('HTTP security check aborted due to timeout or cancellation.');
  }
  await assertSafeOutboundUrl(url, allowedHost);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const signal = externalSignal ? AbortSignal.any([externalSignal, controller.signal]) : controller.signal;
  try {
    return await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal,
      headers: {
        'User-Agent': 'AegisVAPT-Authorized-Scanner/1.0',
        Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function runWebScan(baseUrl: string, allowedHost: string, externalSignal?: AbortSignal): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  try {
    const reqStart = Date.now();
    const res = await safeFetch(baseUrl, allowedHost, 5000, externalSignal);
    const responseTimeMs = Date.now() - reqStart;
    const body = await res.text();
    const headersObj: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headersObj[k.toLowerCase()] = v;
    });

    const isHttps = baseUrl.startsWith('https://');
    const contentType = headersObj['content-type'] || null;
    const cacheControl = headersObj['cache-control'] || null;
    let httpToHttpsRedirectStatus: string = 'Not applicable (HTTP target)';

    // 1. Redirect inspection (safe, manual)
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location') || 'Not specified';
      findings.push({
        title: `HTTP Redirect Observed (${res.status})`,
        category: 'HTTP Configuration & Redirect Behavior',
        owasp_code: 'A05:2021',
        scanner_module: 'WEB_SCANNER',
        severity: 'INFO',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `GET ${baseUrl} returned HTTP ${res.status} in ${responseTimeMs}ms with Location: ${location}`,
        impact: 'Informational observation of redirect behavior. Scanner did not automatically follow cross-origin redirects per SSRF safety controls.',
        remediation: 'Ensure redirects point only to intended HTTPS destinations and validate any user-supplied redirect targets against an allowlist.',
        limitations: 'Manual redirect mode prevents automatic chaining across external hosts.',
      });
    }

    // 2. HTTPS availability, HTTP-to-HTTPS redirect check & HSTS
    if (!isHttps) {
      findings.push({
        title: 'Target Assessed Over Unencrypted HTTP',
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'WEB_SCANNER',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `Target base URL uses cleartext HTTP (${baseUrl}) and returned HTTP ${res.status} in ${responseTimeMs}ms.`,
        impact: 'Traffic transmitted over plain HTTP is susceptible to passive interception and active tampering on untrusted networks.',
        remediation: 'Enforce HTTPS with TLS 1.2+ across all endpoints and configure HTTP-to-HTTPS permanent redirects.',
        limitations: 'Assessed the registered base URL scheme directly; an HTTPS listener may exist on another port.',
      });
    } else {
      // Check whether plain HTTP on port 80 redirects to HTTPS
      try {
        const parsed = new URL(baseUrl);
        if (!parsed.port || parsed.port === '443') {
          const httpProbeUrl = `http://${parsed.hostname}${parsed.pathname}`;
          const httpRes = await safeFetch(httpProbeUrl, allowedHost, 2500);
          const loc = httpRes.headers.get('location') || '';
          if (httpRes.status >= 300 && httpRes.status < 400 && loc.startsWith('https://')) {
            httpToHttpsRedirectStatus = `Redirects (${httpRes.status} -> ${loc})`;
          } else {
            httpToHttpsRedirectStatus = `HTTP ${httpRes.status} without HTTPS redirect`;
            findings.push({
              title: 'Plain HTTP Endpoint Does Not Redirect to HTTPS',
              category: 'Cryptographic Failures',
              owasp_code: 'A02:2021',
              scanner_module: 'WEB_SCANNER',
              severity: 'LOW',
              confidence: 'HIGH',
              verification_status: 'OBSERVED',
              observation_status: 'CONFIRMED_OBSERVATION',
              cvss_score: null,
              cvss_vector: null,
              affected_component: httpProbeUrl,
              evidence: `GET ${httpProbeUrl} returned HTTP ${httpRes.status}${loc ? ` (Location: ${loc})` : ' without HTTPS redirect'}.`,
              impact: 'Users typing the domain without https:// may receive cleartext HTTP responses before HSTS takes effect.',
              remediation: 'Configure a permanent 301/308 redirect from HTTP port 80 to the HTTPS endpoint.',
              limitations: 'Probed port 80 only.',
            });
          }
        }
      } catch {
        httpToHttpsRedirectStatus = 'HTTP port 80 unreachable or timed out';
      }

      if (!headersObj['strict-transport-security']) {
        findings.push({
          title: 'Missing Strict-Transport-Security (HSTS) Header',
          category: 'Security Misconfiguration',
          owasp_code: 'A05:2021',
          scanner_module: 'WEB_SCANNER',
          severity: 'LOW',
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'CONFIRMED_OBSERVATION',
          cvss_score: null,
          cvss_vector: null,
          affected_component: baseUrl,
          evidence: `HTTPS response (${res.status}) omitted the Strict-Transport-Security header.`,
          impact: 'Without HSTS, initial user navigation via HTTP could be downgraded before HTTPS redirection.',
          remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS responses.',
          limitations: 'Checked root target URL headers only.',
        });
      }
    }

    // 3. Missing Security Headers (NEVER classified as critical)
    for (const spec of SECURITY_HEADERS) {
      if (!headersObj[spec.header]) {
        findings.push({
          title: `Missing Security Header: ${spec.label}`,
          category: 'Security Misconfiguration',
          owasp_code: 'A05:2021',
          scanner_module: 'WEB_SCANNER',
          severity: spec.severityIfMissing,
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'CONFIRMED_OBSERVATION',
          cvss_score: null,
          cvss_vector: null,
          affected_component: baseUrl,
          evidence: `Response header "${spec.header}" was absent in HTTP ${res.status} response from ${baseUrl}.`,
          impact: spec.impact,
          remediation: spec.remediation,
          limitations: 'Header presence check does not evaluate downstream reverse-proxy overrides or client-side meta tags.',
        });
      }
    }

    // 4. Caching & Content-Type Observations
    if (!contentType) {
      findings.push({
        title: 'Missing Content-Type Response Header',
        category: 'Security Misconfiguration',
        owasp_code: 'A05:2021',
        scanner_module: 'WEB_SCANNER',
        severity: 'LOW',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `HTTP ${res.status} response omitted the Content-Type header.`,
        impact: 'Clients may guess the MIME type when Content-Type is omitted.',
        remediation: 'Set an explicit Content-Type header with charset (e.g., text/html; charset=utf-8).',
        limitations: 'Checked primary target endpoint only.',
      });
    }

    if (!cacheControl) {
      findings.push({
        title: 'No Explicit Cache-Control Policy Header Observed',
        category: 'HTTP Configuration & Caching',
        owasp_code: 'A05:2021',
        scanner_module: 'WEB_SCANNER',
        severity: 'INFO',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'INFORMATIONAL',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `HTTP ${res.status} response did not specify a Cache-Control header.`,
        impact: 'Shared proxies or browsers apply heuristic caching unless explicit Cache-Control directives are provided.',
        remediation: 'Set explicit Cache-Control directives (e.g., no-store for authenticated/sensitive pages, public max-age for static assets).',
        limitations: 'Evaluated root page response headers prior to authentication.',
      });
    }

    // 5. Server / Technology Information Disclosure
    const disclosureHeaders = ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator', 'via'];
    for (const h of disclosureHeaders) {
      if (headersObj[h]) {
        findings.push({
          title: `HTTP Response Header Discloses Software Stack (${h})`,
          category: 'Security Misconfiguration',
          owasp_code: 'A05:2021',
          scanner_module: 'WEB_SCANNER',
          severity: 'INFO',
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'INFORMATIONAL',
          cvss_score: null,
          cvss_vector: null,
          affected_component: baseUrl,
          evidence: `Response included header "${h}: ${headersObj[h]}".`,
          impact: 'Exposing exact server or framework identifiers assists reconnaissance during profiling, though it is not an exploitable flaw by itself.',
          remediation: `Suppress or generalize the "${h}" header at the web server or application middleware layer.`,
          limitations: 'Header banners can be customized or spoofed; version strings alone do not prove CVE exposure.',
        });
      }
    }

    // 6. Cookie Security Attributes
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie') as string]
        : [];

    for (const rawCookie of setCookies) {
      const namePart = rawCookie.split(';')[0]?.trim() || 'unnamed_cookie';
      const lower = rawCookie.toLowerCase();
      const missingFlags: string[] = [];
      if (!lower.includes('httponly')) missingFlags.push('HttpOnly');
      if (!lower.includes('secure')) missingFlags.push('Secure');
      if (!lower.includes('samesite')) missingFlags.push('SameSite');

      if (missingFlags.length > 0) {
        findings.push({
          title: `Cookie "${namePart.split('=')[0]}" Missing Security Attributes (${missingFlags.join(', ')})`,
          category: 'Security Misconfiguration',
          owasp_code: 'A07:2021',
          scanner_module: 'WEB_SCANNER',
          severity: missingFlags.includes('HttpOnly') ? 'MEDIUM' : 'LOW',
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'CONFIRMED_OBSERVATION',
          cvss_score: null,
          cvss_vector: null,
          affected_component: `${baseUrl} [Cookie: ${namePart.split('=')[0]}]`,
          evidence: `Set-Cookie header observed: "${rawCookie.slice(0, 180)}". Missing attributes: ${missingFlags.join(', ')}.`,
          impact: 'Missing HttpOnly exposes cookie values to client-side scripts if XSS occurs; missing Secure permits cleartext transmission; missing SameSite weakens CSRF defense.',
          remediation: 'Set HttpOnly, Secure (over HTTPS), and SameSite=Lax or SameSite=Strict on session and sensitive cookies.',
          limitations: 'Inspected only cookies issued on the initial GET request prior to authentication.',
        });
      }
    }

    const $ = cheerio.load(body);
    const pageTitle = $('title').text().trim();

    return {
      target: baseUrl,
      scan_type: 'HTTP_SECURITY',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'Node.js Fetch HTTP Security Analyzer',
      metadata: {
        http_status: res.status,
        response_time_ms: responseTimeMs,
        content_type: contentType,
        cache_control: cacheControl,
        https_available: isHttps,
        http_to_https_redirect: httpToHttpsRedirectStatus,
        page_title: pageTitle || null,
        response_headers: headersObj,
        cookies_observed: setCookies.length,
      },
      findings,
    };
  } catch (err) {
    return {
      target: baseUrl,
      scan_type: 'HTTP_SECURITY',
      timestamp,
      status: 'failed',
      duration_ms: Date.now() - started,
      tool_used: 'Node.js Fetch HTTP Security Analyzer',
      error: err instanceof Error ? err.message : 'HTTP scan failed',
      findings: [],
    };
  }
}
