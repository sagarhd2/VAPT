import * as cheerio from 'cheerio';
import { assertSafeOutboundUrl } from '../security.ts';
import type { ScannerFindingInput, ScannerModuleResult } from '../types.ts';

const DB_ERROR_SIGNATURES: Array<{ engine: string; pattern: RegExp }> = [
  { engine: 'SQLite', pattern: /SQLITE_ERROR|sqlite3\.OperationalError|near ".*": syntax error|unrecognized token/i },
  { engine: 'PostgreSQL', pattern: /pg_query\(\)|ERROR:\s+syntax error at or near|PSQLException|unterminated quoted string/i },
  { engine: 'MySQL', pattern: /SQL syntax.*MySQL|Warning.*mysql_|MySQLSyntaxErrorException|You have an error in your SQL syntax/i },
  { engine: 'MSSQL', pattern: /Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|ODBC SQL Server Driver/i },
  { engine: 'Oracle', pattern: /ORA-00933|ORA-01756|quoted string not properly terminated/i },
];

async function safeGet(url: string, allowedHost: string, timeoutMs = 4500, externalSignal?: AbortSignal): Promise<{ status: number; headers: Headers; body: string }> {
  if (externalSignal?.aborted) {
    throw new Error('OWASP check aborted due to timeout or cancellation.');
  }
  await assertSafeOutboundUrl(url, allowedHost);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const signal = externalSignal ? AbortSignal.any([externalSignal, controller.signal]) : controller.signal;
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal,
      headers: {
        'User-Agent': 'AegisVAPT-Safe-OWASP-Analyzer/1.0',
      },
    });
    const body = await res.text();
    return { status: res.status, headers: res.headers, body };
  } finally {
    clearTimeout(timer);
  }
}

export async function runOwaspScan(baseUrl: string, allowedHost: string, externalSignal?: AbortSignal): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];

  try {
    const rootRes = await safeGet(baseUrl, allowedHost, 4500, externalSignal);
    const $ = cheerio.load(rootRes.body);
    const rootOrigin = new URL(baseUrl).origin;

    // Collect same-origin links with query parameters and form inputs (max 5 pages)
    const candidateUrls = new Set<string>([baseUrl]);
    const discoveredInputs: Array<{ endpoint: string; param: string; source: 'query' | 'form' }> = [];

    const addUrlParams = (rawUrl: string) => {
      try {
        const parsed = new URL(rawUrl, baseUrl);
        if (parsed.origin !== rootOrigin) return;
        for (const key of parsed.searchParams.keys()) {
          discoveredInputs.push({ endpoint: `${parsed.origin}${parsed.pathname}`, param: key, source: 'query' });
        }
        if (candidateUrls.size < 5) {
          candidateUrls.add(`${parsed.origin}${parsed.pathname}`);
        }
      } catch {
        // Ignore malformed href
      }
    };

    $('a[href]').each((_, el) => {
      const href = $(el).attr('href');
      if (href) addUrlParams(href);
    });

    // Inspect forms on root page (A04 / A07 / input discovery)
    const forms: Array<{ action: string; method: string; inputs: string[]; hasPassword: boolean; hasCsrfToken: boolean }> = [];
    $('form').each((_, formEl) => {
      const actionAttr = $(formEl).attr('action') || baseUrl;
      const method = ($(formEl).attr('method') || 'GET').toUpperCase();
      let resolvedAction = baseUrl;
      try {
        const u = new URL(actionAttr, baseUrl);
        if (u.origin === rootOrigin) {
          resolvedAction = `${u.origin}${u.pathname}`;
        }
      } catch {
        return;
      }

      const inputNames: string[] = [];
      let hasPassword = false;
      let hasCsrfToken = false;

      $(formEl)
        .find('input, textarea, select')
        .each((__, inp) => {
          const name = $(inp).attr('name');
          const type = ($(inp).attr('type') || 'text').toLowerCase();
          if (type === 'password') hasPassword = true;
          if (name) {
            inputNames.push(name);
            if (/csrf|xsrf|_token|authenticity_token/i.test(name)) {
              hasCsrfToken = true;
            }
            if (method === 'GET' && type !== 'password' && type !== 'submit') {
              discoveredInputs.push({ endpoint: resolvedAction, param: name, source: 'form' });
            }
          }
        });

      forms.push({ action: resolvedAction, method, inputs: inputNames, hasPassword, hasCsrfToken });
    });

    // A01: CORS Policy Check
    const acao = rootRes.headers.get('access-control-allow-origin');
    const acac = rootRes.headers.get('access-control-allow-credentials');
    if (acao === '*' && acac?.toLowerCase() === 'true') {
      findings.push({
        title: 'Permissive CORS Policy Allows Wildcard Origin With Credentials',
        category: 'Broken Access Control',
        owasp_code: 'A01:2021',
        scanner_module: 'OWASP_SCANNER',
        severity: 'HIGH',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `Response headers contained Access-Control-Allow-Origin: ${acao} and Access-Control-Allow-Credentials: ${acac}.`,
        impact: 'Combining wildcard origin with credentialed requests can expose authenticated responses to untrusted origins if honored by clients.',
        remediation: 'Specify an explicit allowlist of trusted origins instead of "*" when Access-Control-Allow-Credentials is true.',
        limitations: 'Assessed static CORS headers on the root endpoint without sending preflight Origin variations.',
      });
    } else if (acao === '*') {
      findings.push({
        title: 'Wildcard CORS Header (Access-Control-Allow-Origin: *) Observed',
        category: 'Broken Access Control',
        owasp_code: 'A01:2021',
        scanner_module: 'OWASP_SCANNER',
        severity: 'INFO',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `Response included Access-Control-Allow-Origin: * (Access-Control-Allow-Credentials not set to true).`,
        impact: 'Any external web origin can read unauthenticated responses from this endpoint.',
        remediation: 'Verify this endpoint is intended to be publicly readable across origins; otherwise restrict Access-Control-Allow-Origin.',
        limitations: 'Static header observation only.',
      });
    }

    // A04 & A07: Form Security Checks (Cleartext auth & missing CSRF tokens)
    for (const f of forms) {
      if (f.hasPassword && baseUrl.startsWith('http://')) {
        findings.push({
          title: 'Authentication Password Form Served Over Unencrypted HTTP',
          category: 'Identification and Authentication Failures',
          owasp_code: 'A07:2021',
          scanner_module: 'OWASP_SCANNER',
          severity: 'HIGH',
          confidence: 'HIGH',
          verification_status: 'CONFIRMED',
          cvss_score: 7.4,
          cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
          affected_component: f.action,
          evidence: `HTML <form action="${f.action}" method="${f.method}"> contains an <input type="password"> field delivered over plain HTTP.`,
          impact: 'Submitted user credentials can be intercepted in cleartext on untrusted networks.',
          remediation: 'Serve all login pages and form submission endpoints exclusively over HTTPS with HSTS enabled.',
          limitations: 'Inspected HTML form structure on initial page load.',
        });
      }
      if (f.method === 'POST' && !f.hasCsrfToken) {
        findings.push({
          title: 'POST Form Appears to Lack Hidden Anti-CSRF Token Field',
          category: 'Insecure Design',
          owasp_code: 'A04:2021',
          scanner_module: 'OWASP_SCANNER',
          severity: 'MEDIUM',
          confidence: 'MEDIUM',
          verification_status: 'SUSPECTED',
          cvss_score: null,
          cvss_vector: null,
          affected_component: f.action,
          evidence: `POST form targeting ${f.action} with inputs [${f.inputs.join(', ')}] has no hidden field matching common CSRF token names.`,
          impact: 'If the server relies solely on ambient cookies without CSRF tokens or SameSite=Strict/custom headers, state-changing actions may be vulnerable to Cross-Site Request Forgery.',
          remediation: 'Include a cryptographically random synchronizer token per session/request and validate it server-side alongside SameSite cookies.',
          limitations: 'Static DOM check cannot detect custom JavaScript fetch headers (e.g., X-CSRF-Token) added dynamically at submission time.',
        });
      }
    }

    // A08: Subresource Integrity (SRI) check on external scripts
    const externalScriptsWithoutSri: string[] = [];
    $('script[src]').each((_, el) => {
      const src = $(el).attr('src') || '';
      const integrity = $(el).attr('integrity');
      if ((src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//')) && !src.startsWith(rootOrigin) && !integrity) {
        externalScriptsWithoutSri.push(src);
      }
    });
    if (externalScriptsWithoutSri.length > 0) {
      findings.push({
        title: `External Script Tags Missing Subresource Integrity (SRI) (${externalScriptsWithoutSri.length})`,
        category: 'Software and Data Integrity Failures',
        owasp_code: 'A08:2021',
        scanner_module: 'OWASP_SCANNER',
        severity: 'LOW',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `External scripts without integrity attribute: ${externalScriptsWithoutSri.slice(0, 5).join(', ')}`,
        impact: 'If an external CDN or third-party host is compromised, unverified scripts execute with full DOM privileges.',
        remediation: 'Add cryptographic integrity="sha384-..." and crossorigin="anonymous" attributes to external script tags or self-host dependencies.',
        limitations: 'Static HTML inspection only; dynamically injected scripts were not executed or monitored.',
      });
    }

    // A10: SSRF Indicator Check (URL-like query/form parameters)
    const uniqueInputs = Array.from(
      new Map(discoveredInputs.map((item) => [`${item.endpoint}::${item.param}`, item])).values()
    ).slice(0, 10);

    const ssrfParams = uniqueInputs.filter((i) => /^(url|uri|target|dest|redirect|next|callback|fetch|feed|src)$/i.test(i.param));
    for (const sp of ssrfParams) {
      findings.push({
        title: `URL-Accepting Parameter Identified for SSRF/Redirect Review (${sp.param})`,
        category: 'Server-Side Request Forgery Indicators',
        owasp_code: 'A10:2021',
        scanner_module: 'OWASP_SCANNER',
        severity: 'INFO',
        confidence: 'LOW',
        verification_status: 'INFORMATIONAL',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${sp.endpoint}?${sp.param}=`,
        evidence: `Discovered parameter named "${sp.param}" via ${sp.source} inspection on ${sp.endpoint}.`,
        impact: 'Parameters accepting URLs or redirect destinations require server-side allowlist validation to prevent SSRF or open redirects.',
        remediation: 'Validate destination URLs against an explicit allowlist of schemes and hosts, and block internal/metadata IP ranges.',
        limitations: 'Parameter name heuristic only; no outbound callback or SSRF probe was executed.',
      });
    }

    // Safe XSS Reflection & SQLi Error-Indicator Checks on discovered GET parameters (max 6 inputs)
    for (const input of uniqueInputs.slice(0, 6)) {
      // 1. Safe XSS Reflection Check (harmless non-executing marker)
      const xssMarker = 'aegisProbe847<>"\'';
      try {
        const probeUrl = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(xssMarker)}`;
        const xRes = await safeGet(probeUrl, allowedHost);
        const bodyLower = xRes.body;

        if (bodyLower.includes(xssMarker)) {
          findings.push({
            title: `Unencoded Input Reflection Detected on Parameter "${input.param}" (Potential Reflected XSS)`,
            category: 'Injection / Cross-Site Scripting (XSS)',
            owasp_code: 'A03:2021',
            scanner_module: 'XSS_ANALYZER',
            severity: 'MEDIUM',
            confidence: 'MEDIUM',
            verification_status: 'SUSPECTED',
            cvss_score: null,
            cvss_vector: null,
            affected_component: `${input.endpoint}?${input.param}=`,
            evidence: `Sent harmless marker "${xssMarker}" to ${probeUrl}. HTTP ${xRes.status} response reflected raw "<" and ">" characters unencoded in the HTML response body.`,
            impact: 'Unencoded reflection of user-supplied HTML metacharacters into a web page can lead to Reflected Cross-Site Scripting depending on HTML context and browser protections.',
            remediation: 'Apply context-aware output encoding (HTML entity encoding in HTML body, attribute encoding in attributes) and enforce a strict Content-Security-Policy.',
            limitations: 'Harmless non-executing marker probe checks HTML reflection and encoding only; no JavaScript execution was attempted and DOM-based XSS is not tested.',
          });
        } else if (bodyLower.includes('aegisProbe847&lt;&gt;')) {
          findings.push({
            title: `Reflected Input Properly HTML-Encoded on Parameter "${input.param}"`,
            category: 'Injection / Cross-Site Scripting (XSS)',
            owasp_code: 'A03:2021',
            scanner_module: 'XSS_ANALYZER',
            severity: 'INFO',
            confidence: 'HIGH',
            verification_status: 'OBSERVED',
            cvss_score: null,
            cvss_vector: null,
            affected_component: `${input.endpoint}?${input.param}=`,
            evidence: `Sent harmless marker "${xssMarker}". Response reflected "aegisProbe847&lt;&gt;" with HTML entity encoding applied.`,
            impact: 'HTML entity encoding reduces reflected XSS risk in standard HTML body contexts.',
            remediation: 'Verify context-appropriate encoding across all attribute, JavaScript, and URL contexts.',
            limitations: 'Non-executing marker test in HTML body context only.',
          });
        }
      } catch {
        // Skip unreachable endpoint
      }

      // 2. Safe SQL Injection Error-Indicator Check (single quote syntax probe, non-destructive)
      try {
        const baselineUrl = `${input.endpoint}?${encodeURIComponent(input.param)}=1`;
        const quoteUrl = `${input.endpoint}?${encodeURIComponent(input.param)}=1'`;
        const [baseProbe, quoteProbe] = await Promise.all([
          safeGet(baselineUrl, allowedHost),
          safeGet(quoteUrl, allowedHost),
        ]);

        const matchedDb = DB_ERROR_SIGNATURES.find(
          (sig) => sig.pattern.test(quoteProbe.body) && !sig.pattern.test(baseProbe.body)
        );

        if (matchedDb) {
          const snippetMatch = quoteProbe.body.match(matchedDb.pattern);
          findings.push({
            title: `Database Error Indicator Observed on Parameter "${input.param}" (${matchedDb.engine} Signature)`,
            category: 'Injection / SQL Injection Indicator',
            owasp_code: 'A03:2021',
            scanner_module: 'SQLI_ANALYZER',
            severity: 'HIGH',
            confidence: 'MEDIUM',
            verification_status: 'SUSPECTED',
            cvss_score: null,
            cvss_vector: null,
            affected_component: `${input.endpoint}?${input.param}=`,
            evidence: `Baseline probe (?${input.param}=1) returned HTTP ${baseProbe.status} (${baseProbe.body.length} bytes). Single-quote probe (?${input.param}=1') returned HTTP ${quoteProbe.status} (${quoteProbe.body.length} bytes) containing ${matchedDb.engine} error indicator: "${snippetMatch?.[0] || 'syntax error'}".`,
            impact: 'Unhandled database syntax errors triggered by input delimiters indicate user input may not be properly parameterized, creating potential SQL Injection risk.',
            remediation: 'Use parameterized queries / prepared statements for all database access, validate input types strictly, and suppress raw database error messages in HTTP responses.',
            limitations: 'Non-destructive syntax-delimiter indicator check only; no data extraction, boolean inference, or database dumping was performed. Manual code review is required to confirm exploitability.',
          });
        }
      } catch {
        // Skip unreachable endpoint
      }
    }

    // A09: Explicit Logging & Monitoring Limitation Disclosure
    findings.push({
      title: 'OWASP A09 Security Logging & Monitoring Coverage Limitation',
      category: 'Security Logging and Monitoring Failures',
      owasp_code: 'A09:2021',
      scanner_module: 'OWASP_SCANNER',
      severity: 'INFO',
      confidence: 'HIGH',
      verification_status: 'INFORMATIONAL',
      cvss_score: null,
      cvss_vector: null,
      affected_component: baseUrl,
      evidence: 'External black-box HTTP assessment cannot observe server-side audit logging, SIEM alerting, or intrusion detection pipelines.',
      impact: 'Insufficient logging delays incident detection and forensic investigation.',
      remediation: 'Verify internally that authentication events, access-control failures, and input-validation anomalies are logged centrally with tamper protection.',
      limitations: 'Cannot be verified over external HTTP probes; requires internal configuration or log-pipeline review.',
    });

    return {
      target: baseUrl,
      scan_type: 'OWASP_TOP10_SAFE_ASSESSMENT',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'Built-in Cheerio DOM & Safe Non-Destructive OWASP Engine',
      metadata: {
        forms_discovered: forms.length,
        candidate_parameters: uniqueInputs.length,
        pages_inspected: candidateUrls.size,
      },
      findings,
    };
  } catch (err) {
    return {
      target: baseUrl,
      scan_type: 'OWASP_TOP10_SAFE_ASSESSMENT',
      timestamp,
      status: 'failed',
      duration_ms: Date.now() - started,
      tool_used: 'Built-in Cheerio DOM & Safe Non-Destructive OWASP Engine',
      error: err instanceof Error ? err.message : 'OWASP scan failed',
      findings: [],
    };
  }
}
