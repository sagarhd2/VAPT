import * as cheerio from 'cheerio';
import type { ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import type { DiscoveredParameter, TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

export type XssReflectionClassification =
  | 'not_reflected'
  | 'plain_text_non_html'
  | 'properly_encoded'
  | 'unsafe_html_body'
  | 'unsafe_html_attribute'
  | 'unsafe_js_context';

export interface XssAnalysisOutcome {
  endpoint: string;
  parameter: string;
  classification: XssReflectionClassification;
  content_type: string | null;
  has_csp: boolean;
}

export function analyzeReflectionContext(
  body: string,
  contentType: string | null,
  tokenPrefix: string,
  rawMarker: string
): XssReflectionClassification {
  const lowerCt = (contentType || '').toLowerCase();
  const isHtml = lowerCt.includes('text/html') || lowerCt.includes('application/xhtml') || (!lowerCt && body.trim().startsWith('<'));

  if (!body.includes(tokenPrefix)) {
    return 'not_reflected';
  }

  if (!isHtml) {
    return 'plain_text_non_html';
  }

  // Check properly HTML-encoded marker (e.g., &lt;&gt; with no raw unencoded marker)
  if (!body.includes(rawMarker) && (body.includes(`${tokenPrefix}&lt;&gt;`) || body.includes(`${tokenPrefix}&lt;`))) {
    return 'properly_encoded';
  }

  const $ = cheerio.load(body);

  // 1. Check <script> blocks first
  let inScript = false;
  $('script').each((_, el) => {
    const scriptText = $(el).html() || '';
    if (scriptText.includes(tokenPrefix)) {
      inScript = true;
    }
  });
  if (inScript && (body.includes(`${tokenPrefix}'`) || body.includes(`${tokenPrefix}"`) || body.includes(rawMarker))) {
    return 'unsafe_js_context';
  }

  // 2. Check HTML attribute context: e.g. attr="...tokenPrefix..." where marker appears inside an element tag
  const attrPattern = new RegExp(`<[^>]+\\s[a-zA-Z0-9_-]+\\s*=\\s*["'][^"']*${tokenPrefix}`, 'i');
  if (attrPattern.test(body) && (body.includes(`${tokenPrefix}<>"'`) || body.includes(`${tokenPrefix}"`) || body.includes(`${tokenPrefix}'`))) {
    return 'unsafe_html_attribute';
  }

  // 3. Check raw unencoded HTML body reflection
  if (body.includes(rawMarker)) {
    return 'unsafe_html_body';
  }

  return 'properly_encoded';
}

export async function runXssAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];
  const outcomes: XssAnalysisOutcome[] = [];

  const candidates: DiscoveredParameter[] = surface.parameters.slice(0, 8);

  if (candidates.length === 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A05:2025',
        category: 'Injection / Cross-Site Scripting (XSS)',
        title: 'No Candidate Parameters Discovered for XSS Reflection Analysis',
        scanner_module: 'XSS_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'NOT_TESTED',
        technical_description:
          'HTML and link inspection found no query parameters or GET form inputs to evaluate for output encoding or reflection.',
        evidence: `Inspected ${surface.pages.length} pages starting at ${surface.baseUrl}; 0 candidate GET parameters found.`,
        expected_behavior: 'Applications exposing query/form parameters can be checked for context-aware output encoding.',
        actual_behavior: 'No GET parameters exposed in discovered HTML links or forms.',
        impact: 'DOM-based XSS or client-side framework templates require client source review.',
        remediation: 'Use auto-escaping templates and enforce a strong Content-Security-Policy.',
        limitations: 'Does not evaluate client-side DOM sinks or hash fragments without browser execution.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/79.html'],
      })
    );

    return {
      target: surface.baseUrl,
      scan_type: 'OWASP_XSS_ASSESSMENT',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'AegisVAPT Controlled XSS & Context Analyzer',
      metadata: { tested_count: 0, outcomes: [] },
      findings,
    };
  }

  const tokenPrefix = 'aegisXssProbe913';
  const rawMarker = `${tokenPrefix}<>"'`;

  for (const input of candidates) {
    try {
      const probeUrl = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(rawMarker)}`;
      const res = await client.request(probeUrl, { method: 'GET' });
      const contentType = res.headers['content-type'] || null;
      const csp = res.headers['content-security-policy'] || null;
      const classification = analyzeReflectionContext(res.body, contentType, tokenPrefix, rawMarker);

      outcomes.push({
        endpoint: input.endpoint,
        parameter: input.param,
        classification,
        content_type: contentType,
        has_csp: Boolean(csp),
      });

      if (classification === 'unsafe_html_body' || classification === 'unsafe_html_attribute' || classification === 'unsafe_js_context') {
        const ctxLabel =
          classification === 'unsafe_js_context'
            ? 'JavaScript <script> Block Context'
            : classification === 'unsafe_html_attribute'
              ? 'HTML Attribute Context'
              : 'HTML Body Context';

        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A05:2025',
            category: 'Injection / Cross-Site Scripting (XSS)',
            title: `Unencoded Reflection in ${ctxLabel} on "${input.param}" (Potential XSS — Manual Verification Required)`,
            scanner_module: 'XSS_ENGINE',
            affected_url: `${input.endpoint}?${input.param}=`,
            http_method: 'GET',
            parameter: input.param,
            severity: 'MEDIUM',
            confidence: 'MEDIUM',
            detection_status: 'POTENTIAL',
            technical_description:
              `Sent harmless non-executing marker "${rawMarker}". The response echoed the marker without context-aware HTML/script encoding inside ${ctxLabel}. ` +
              `CSP header observed: ${csp ? csp : 'None'}.`,
            evidence:
              `GET ${probeUrl} returned HTTP ${res.status} (${contentType || 'no Content-Type'}). ` +
              `Reflected unencoded marker detected in ${ctxLabel}. Content-Security-Policy: ${csp || 'absent'}.`,
            expected_behavior:
              'User-controlled input should be HTML-entity encoded (&lt;, &gt;, &quot;, &#39;) or JSON/JS escaped prior to rendering.',
            actual_behavior: `Unencoded marker "${rawMarker}" appeared in ${ctxLabel}.`,
            impact:
              'Unencoded reflection of HTML/quote metacharacters can enable Reflected XSS depending on browser context and CSP restrictions.',
            remediation:
              'Apply context-aware output encoding (HTML body, HTML attribute, JS string escaping), validate input, use safe templating/DOM APIs (textContent over innerHTML), and enforce a strict Content-Security-Policy.',
            limitations:
              'Non-executing reflection probe only; no arbitrary JavaScript execution or stored XSS injection was performed. Manual verification is required.',
            references: [
              'https://owasp.org/Top10/',
              'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
              'https://cwe.mitre.org/data/definitions/79.html',
            ],
          })
        );
      } else if (classification === 'properly_encoded') {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A05:2025',
            category: 'Injection / Cross-Site Scripting (XSS)',
            title: `Reflected Input Properly HTML-Encoded on Parameter "${input.param}"`,
            scanner_module: 'XSS_ENGINE',
            affected_url: `${input.endpoint}?${input.param}=`,
            http_method: 'GET',
            parameter: input.param,
            severity: 'INFO',
            confidence: 'HIGH',
            detection_status: 'OBSERVATION',
            technical_description:
              'Unique harmless probe characters (<, >, quotes) were reflected with HTML entity encoding applied.',
            evidence: `GET ${probeUrl} returned HTTP ${res.status} with "${tokenPrefix}" entity-encoded (raw "<>" not echoed).`,
            expected_behavior: 'HTML metacharacters are encoded before rendering in HTML responses.',
            actual_behavior: 'Output encoding neutralized HTML tag characters.',
            impact: 'Reduces reflected XSS risk in HTML body context.',
            remediation: 'Continue enforcing context-aware output encoding across all templates.',
            limitations: 'Checks GET reflection encoding only; DOM sinks require manual review.',
            references: ['https://cwe.mitre.org/data/definitions/79.html'],
          })
        );
      } else if (classification === 'plain_text_non_html') {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A05:2025',
            category: 'Injection / Cross-Site Scripting (XSS)',
            title: `Input Reflected in Non-HTML Response (${contentType}) on "${input.param}"`,
            scanner_module: 'XSS_ENGINE',
            affected_url: `${input.endpoint}?${input.param}=`,
            http_method: 'GET',
            parameter: input.param,
            severity: 'INFO',
            confidence: 'HIGH',
            detection_status: 'INFORMATIONAL',
            technical_description:
              'Parameter value appeared in a non-HTML response (e.g. text/plain or application/json). Ensure X-Content-Type-Options: nosniff is enforced.',
            evidence: `GET ${probeUrl} returned Content-Type "${contentType}". Not treated as HTML XSS.`,
            expected_behavior: 'Non-HTML endpoints declare explicit Content-Type and X-Content-Type-Options: nosniff.',
            actual_behavior: `Marker echoed in ${contentType} response.`,
            impact: 'Minimal XSS risk in browsers when Content-Type is properly respected and nosniff is set.',
            remediation: 'Enforce X-Content-Type-Options: nosniff and safe JSON serialization.',
            limitations: 'Does not assess downstream client code consuming this JSON/text response.',
            references: ['https://cwe.mitre.org/data/definitions/79.html'],
          })
        );
      }
    } catch {
      // Skip unreachable or budget-capped endpoint
    }
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_XSS_ASSESSMENT',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Controlled XSS & Context Analyzer',
    metadata: {
      tested_count: outcomes.length,
      outcomes,
    },
    findings,
  };
}
