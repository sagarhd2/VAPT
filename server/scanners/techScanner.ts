import * as cheerio from 'cheerio';
import { evaluateComponentIntelligence, type ComponentIntelligenceResult } from '../cveIntelligence.ts';
import { assertSafeOutboundUrl } from '../security.ts';
import type { ScannerFindingInput, ScannerModuleResult, TechnologyObservation } from '../types.ts';

function extractVersion(text: string): string | null {
  const match = text.match(/\/(\d+\.\d+(?:\.\d+)?)/);
  return match?.[1] || null;
}

export async function runTechnologyScan(
  baseUrl: string,
  allowedHost: string,
  externalSignal?: AbortSignal,
  extraUrls: string[] = []
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const technologies: TechnologyObservation[] = [];
  const findings: ScannerFindingInput[] = [];

  try {
    if (externalSignal?.aborted) {
      throw new Error('Technology detection aborted due to timeout or cancellation.');
    }
    await assertSafeOutboundUrl(baseUrl, allowedHost);

    const urlsToInspect = [baseUrl, ...extraUrls.filter((u) => u && u !== baseUrl)].slice(0, 5);
    const rawSignals: TechnologyObservation[] = [];
    const addTech = (obs: TechnologyObservation) => {
      if (!rawSignals.some((t) => t.name === obs.name && t.method === obs.method && t.version === obs.version)) {
        rawSignals.push(obs);
      }
    };

    let rootHttpStatus = 200;

    for (let idx = 0; idx < urlsToInspect.length; idx++) {
      if (externalSignal?.aborted) break;
      const targetUrl = urlsToInspect[idx];
      try {
        await assertSafeOutboundUrl(targetUrl, allowedHost);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const signal = externalSignal ? AbortSignal.any([externalSignal, controller.signal]) : controller.signal;
        let res: Response;
        try {
          res = await fetch(targetUrl, {
            method: 'GET',
            redirect: 'manual',
            signal,
            headers: { 'User-Agent': 'AegisVAPT-TechDetector/1.0' },
          });
        } finally {
          clearTimeout(timer);
        }

        if (idx === 0) rootHttpStatus = res.status;
        const body = await res.text();
        const $ = cheerio.load(body);

        const serverHeader = res.headers.get('server');
        if (serverHeader) {
          const ver = extractVersion(serverHeader);
          addTech({
            name: serverHeader.split('/')[0].trim(),
            category: 'Web Server',
            method: 'HTTP Header',
            evidence: `Server: ${serverHeader}`,
            confidence: ver ? 'HIGH' : 'MEDIUM',
            version: ver,
          });
        }

        const poweredBy = res.headers.get('x-powered-by');
        if (poweredBy) {
          const ver = extractVersion(poweredBy);
          addTech({
            name: poweredBy.split('/')[0].trim(),
            category: 'Application Framework',
            method: 'HTTP Header',
            evidence: `X-Powered-By: ${poweredBy}`,
            confidence: ver ? 'HIGH' : 'MEDIUM',
            version: ver,
          });
        }

        if (res.headers.get('cf-ray')) {
          addTech({
            name: 'Cloudflare',
            category: 'CDN / WAF',
            method: 'HTTP Header',
            evidence: `CF-Ray: ${res.headers.get('cf-ray')}`,
            confidence: 'HIGH',
            version: null,
          });
        }

        if (res.headers.get('x-vercel-id')) {
          addTech({
            name: 'Vercel Edge Network',
            category: 'Hosting / Edge',
            method: 'HTTP Header',
            evidence: `x-vercel-id: ${res.headers.get('x-vercel-id')}`,
            confidence: 'HIGH',
            version: null,
          });
        }

        const setCookies =
          typeof res.headers.getSetCookie === 'function'
            ? res.headers.getSetCookie()
            : res.headers.get('set-cookie')
              ? [res.headers.get('set-cookie') as string]
              : [];

        for (const c of setCookies) {
          const cookieName = c.split('=')[0]?.trim() || '';
          if (/^PHPSESSID$/i.test(cookieName)) {
            addTech({ name: 'PHP', category: 'Runtime', method: 'Cookie Pattern', evidence: 'Set-Cookie: PHPSESSID', confidence: 'MEDIUM', version: null });
          } else if (/^JSESSIONID$/i.test(cookieName)) {
            addTech({ name: 'Java Servlet / JSP', category: 'Runtime', method: 'Cookie Pattern', evidence: 'Set-Cookie: JSESSIONID', confidence: 'MEDIUM', version: null });
          } else if (/^ASP\.NET_SessionId$/i.test(cookieName)) {
            addTech({ name: 'ASP.NET', category: 'Application Framework', method: 'Cookie Pattern', evidence: 'Set-Cookie: ASP.NET_SessionId', confidence: 'MEDIUM', version: null });
          } else if (/^connect\.sid$/i.test(cookieName)) {
            addTech({ name: 'Express (express-session)', category: 'Application Framework', method: 'Cookie Pattern', evidence: 'Set-Cookie: connect.sid', confidence: 'MEDIUM', version: null });
          }
        }

        const metaGen = $('meta[name="generator"]').attr('content');
        if (metaGen) {
          addTech({
            name: metaGen.split(' ')[0].trim(),
            category: 'CMS / Generator',
            method: 'HTML Meta',
            evidence: `<meta name="generator" content="${metaGen}">`,
            confidence: 'HIGH',
            version: metaGen.match(/(\d+\.\d+(?:\.\d+)?)/)?.[1] || null,
          });
        }

        const htmlLower = body.toLowerCase();
        if (htmlLower.includes('/_next/static') || $('#__NEXT_DATA__').length > 0) {
          addTech({
            name: 'Next.js',
            category: 'JavaScript Framework',
            method: 'DOM Indicator',
            evidence: 'Detected /_next/static or #__NEXT_DATA__ marker in HTML.',
            confidence: 'HIGH',
            version: null,
          });
        }
        if (htmlLower.includes('/@vite/client') || htmlLower.includes('type="module" src="/src/')) {
          addTech({
            name: 'Vite',
            category: 'Frontend Build Tool',
            method: 'Script Source',
            evidence: 'Detected /@vite/client or Vite ES module entrypoint.',
            confidence: 'HIGH',
            version: null,
          });
        }
        if (htmlLower.includes('wp-content/') || htmlLower.includes('wp-includes/')) {
          addTech({
            name: 'WordPress',
            category: 'CMS',
            method: 'DOM Indicator',
            evidence: 'Detected /wp-content/ or /wp-includes/ asset paths.',
            confidence: 'HIGH',
            version: null,
          });
        }

        $('script[src]').each((_, el) => {
          const src = $(el).attr('src') || '';
          if (/jquery(?:[-.](\d+\.\d+\.\d+))?(?:\.min)?\.js/i.test(src)) {
            const m = src.match(/jquery[-.](\d+\.\d+\.\d+)/i);
            addTech({
              name: 'jQuery',
              category: 'JavaScript Library',
              method: 'Script Source',
              evidence: `<script src="${src}"> on ${targetUrl}`,
              confidence: m?.[1] ? 'HIGH' : 'MEDIUM',
              version: m?.[1] || null,
            });
          }
          if (/bootstrap(?:[-.](\d+\.\d+\.\d+))?/i.test(src)) {
            const m = src.match(/bootstrap[-.](\d+\.\d+\.\d+)/i);
            addTech({
              name: 'Bootstrap',
              category: 'CSS Framework',
              method: 'Script Source',
              evidence: `<script src="${src}"> on ${targetUrl}`,
              confidence: m?.[1] ? 'HIGH' : 'MEDIUM',
              version: m?.[1] || null,
            });
          }
          if (/lodash(?:[-.](\d+\.\d+\.\d+))?/i.test(src)) {
            const m = src.match(/lodash[-.](\d+\.\d+\.\d+)/i);
            addTech({
              name: 'Lodash',
              category: 'JavaScript Library',
              method: 'Script Source',
              evidence: `<script src="${src}"> on ${targetUrl}`,
              confidence: m?.[1] ? 'HIGH' : 'MEDIUM',
              version: m?.[1] || null,
            });
          }
        });
      } catch {
        if (idx === 0) throw new Error(`Failed to probe primary URL ${targetUrl} for technology detection.`);
      }
    }

    const signalCountByTech = new Map<string, number>();
    for (const s of rawSignals) {
      const key = s.name.toLowerCase();
      signalCountByTech.set(key, (signalCountByTech.get(key) || 0) + 1);
    }
    for (const s of rawSignals) {
      const count = signalCountByTech.get(s.name.toLowerCase()) || 1;
      technologies.push({
        ...s,
        confidence: count >= 2 ? (s.version ? 'VERY_HIGH' : 'HIGH') : s.confidence,
      });
    }

    const cveEvaluations: ComponentIntelligenceResult[] = [];
    for (const tech of technologies) {
      if (!tech.version) continue;
      const evidenceSource =
        tech.method === 'Script Source'
          ? 'script_url_version'
          : tech.method === 'HTTP Header'
            ? 'http_header_banner'
            : 'dom_indicator';
      const evalResult = evaluateComponentIntelligence({
        product: tech.name,
        version: tech.version,
        evidenceSource,
        corroborated: tech.confidence === 'VERY_HIGH' || tech.confidence === 'HIGH',
      });
      cveEvaluations.push(evalResult);

      for (const match of evalResult.applicableAdvisories) {
        findings.push({
          title: match.advisory.title,
          category: 'Vulnerable & Outdated Components',
          owasp_code: match.advisory.owaspCode,
          scanner_module: 'TECH_DETECTOR',
          severity: match.advisory.severity,
          confidence: match.confidence,
          verification_status: match.phase6Status === 'CONFIRMED' ? 'CONFIRMED' : 'SUSPECTED',
          detection_status: match.phase6Status === 'CONFIRMED' ? 'CONFIRMED' : 'POTENTIAL',
          phase6_status: match.phase6Status,
          cve_id: match.advisory.cveId,
          cwe_id: match.advisory.cweId,
          cpe_uri: match.cpeUri,
          cvss_score: match.advisory.cvssV31Score,
          cvss_vector: match.advisory.cvssV31Vector,
          cvss_v4_score: match.advisory.cvssV40Score,
          cvss_v4_vector: match.advisory.cvssV40Vector,
          kev_listed: match.advisory.kevListed,
          kev_notes: match.advisory.kevNotes,
          affected_component: baseUrl,
          technical_description: `${match.advisory.summary} (${match.applicabilityReason})`,
          evidence: `Observed ${tech.name} v${tech.version} via ${tech.method}: ${tech.evidence}. Matched CPE ${match.cpeUri}.`,
          expected_behavior: `Component version is at or above fixed version ${match.advisory.fixedVersion}.`,
          actual_behavior: `${tech.name} ${tech.version} falls within vulnerable range (${match.advisory.affectedRange}).`,
          impact: `${match.advisory.summary} Preconditions: ${match.advisory.preconditions}`,
          remediation: match.advisory.remediation,
          limitations: match.manualVerificationNotes,
          references: match.advisory.references,
        });
      }

      if (evalResult.eolEvaluation) {
        const eol = evalResult.eolEvaluation;
        findings.push({
          title: `End-of-Life Software Version Detected: ${eol.rule.product} ${eol.detectedVersion}`,
          category: 'Vulnerable & Outdated Components',
          owasp_code: eol.rule.owaspCode,
          scanner_module: 'TECH_DETECTOR',
          severity: eol.rule.severity,
          confidence: tech.method === 'HTTP Header' ? 'MEDIUM' : 'HIGH',
          verification_status: 'SUSPECTED',
          detection_status: 'POTENTIAL',
          phase6_status: tech.method === 'HTTP Header' ? 'UNVERIFIED' : 'POTENTIAL',
          cwe_id: eol.rule.cweId,
          cpe_uri: eol.cpeUri,
          cvss_score: eol.rule.cvssV31Score,
          cvss_vector: eol.rule.cvssV31Vector,
          cvss_v4_score: eol.rule.cvssV40Score,
          cvss_v4_vector: eol.rule.cvssV40Vector,
          affected_component: baseUrl,
          technical_description: eol.reason,
          evidence: `${tech.name} v${tech.version} (${tech.evidence}). Supported branches: ${eol.rule.supportedBranches}.`,
          expected_behavior: `Running software belongs to an actively maintained security-supported branch (${eol.rule.supportedBranches}).`,
          actual_behavior: eol.reason,
          impact: 'End-of-life software no longer receives vendor security patches for newly discovered vulnerabilities.',
          remediation: eol.rule.remediation,
          limitations: 'External version indicator only; distribution LTS backports may apply for OS-packaged runtimes.',
          references: [eol.rule.referenceUrl],
        });
      }
    }

    if (technologies.length > 0) {
      findings.push({
        title: `Web Technology Stack Fingerprinted (${technologies.length} Indicators)`,
        category: 'Technology Fingerprinting',
        scanner_module: 'TECH_DETECTOR',
        severity: 'INFO',
        confidence: technologies.some((t) => t.confidence === 'VERY_HIGH' || t.confidence === 'HIGH') ? 'HIGH' : 'MEDIUM',
        verification_status: 'OBSERVED',
        observation_status: 'INFORMATIONAL',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: technologies
          .map((t) => `${t.name}${t.version ? ` v${t.version}` : ''} [${t.category}, ${t.method}, conf=${t.confidence}: ${t.evidence}]`)
          .join(' | '),
        impact: 'Technology identification assists defensive inventory tracking. Observed headers or banners do NOT confirm software vulnerabilities or unpatched packages (distributions may backport fixes).',
        remediation: 'Suppress unnecessary version banners where not needed and verify patch levels internally against vendor advisories.',
        limitations: 'Passive inspection of HTTP headers and HTML markers only; hidden proxies or backported versions may differ from banner strings.',
      });
    } else {
      findings.push({
        title: 'No Distinct Web Technology Signatures Observed',
        category: 'Technology Fingerprinting',
        scanner_module: 'TECH_DETECTOR',
        severity: 'INFO',
        confidence: 'MEDIUM',
        verification_status: 'OBSERVED',
        observation_status: 'INFORMATIONAL',
        cvss_score: null,
        cvss_vector: null,
        affected_component: baseUrl,
        evidence: `HTTP ${rootHttpStatus} response did not contain recognizable server banners, generator meta tags, or framework markers.`,
        impact: 'Minimal passive technology exposure on the probed endpoint.',
        remediation: 'No action required.',
        limitations: 'Passive header and DOM inspection only.',
      });
    }

    return {
      target: baseUrl,
      scan_type: 'TECHNOLOGY_DETECTION',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'Passive HTTP Header & Cheerio DOM Fingerprinter + CVE/EOL Matcher',
      metadata: {
        http_status: rootHttpStatus,
        pages_inspected: urlsToInspect.length,
        technologies,
        cve_evaluations: cveEvaluations,
      },
      findings,
    };
  } catch (err) {
    return {
      target: baseUrl,
      scan_type: 'TECHNOLOGY_DETECTION',
      timestamp,
      status: 'failed',
      duration_ms: Date.now() - started,
      tool_used: 'Passive HTTP Header & Cheerio DOM Fingerprinter + CVE/EOL Matcher',
      error: err instanceof Error ? err.message : 'Technology detection failed',
      findings: [],
    };
  }
}
