import * as cheerio from 'cheerio';
import { assertSafeOutboundUrl } from '../security.ts';
import type {
  ScannerFindingInput,
  ScannerModuleResult,
  WebReconEndpoint,
  WebReconForm,
  WebReconOptions,
  WebReconParam,
} from '../types.ts';

function extractRoutesFromJs(jsCode: string, rootOrigin: string, basePrefix: string): string[] {
  const routes = new Set<string>();

  // Match quoted path literals like "/api/v1/users", "/lab/api/status", "/auth/login"
  const literalRegex = /(['"`])(\/[a-zA-Z0-9._~:/?#@!$&()*+,;=%-]{2,120})\1/g;
  let match: RegExpExecArray | null;
  while ((match = literalRegex.exec(jsCode)) !== null) {
    const candidate = match[2];
    if (
      candidate.startsWith('//') ||
      /\.(css|png|jpg|jpeg|gif|svg|woff2?|ttf|ico|map)$/i.test(candidate)
    ) {
      continue;
    }
    routes.add(candidate);
  }

  // Also check explicit fetch('/path') or axios.get('/path') calls with relative non-slash-prefixed paths
  const apiCallRegex = /(?:fetch|axios\.(?:get|post|put|delete|patch)|XMLHttpRequest\.open)\s*\(\s*(['"`])([a-zA-Z0-9._~/?=&%-]{2,120})\1/g;
  while ((match = apiCallRegex.exec(jsCode)) !== null) {
    const raw = match[2];
    if (raw.startsWith('/')) {
      routes.add(raw);
    } else if (!raw.startsWith('http://') && !raw.startsWith('https://')) {
      routes.add(`${basePrefix}/${raw.replace(/^\.\//, '')}`);
    } else {
      try {
        const parsed = new URL(raw);
        if (parsed.origin === rootOrigin) {
          routes.add(`${parsed.pathname}${parsed.search}`);
        }
      } catch {
        // Ignore malformed URL literal
      }
    }
  }

  return Array.from(routes);
}

async function safeFetchText(
  url: string,
  allowedHost: string,
  timeoutMs: number,
  externalSignal?: AbortSignal
): Promise<{ status: number; contentType: string | null; body: string; error?: string }> {
  if (externalSignal?.aborted) {
    return { status: 0, contentType: null, body: '', error: 'Web recon aborted due to timeout or cancellation' };
  }
  try {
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
          'User-Agent': 'AegisVAPT-WebReconCrawler/1.0',
          Accept: 'text/html,application/javascript,application/json;q=0.9,*/*;q=0.8',
        },
      });
      const body = await res.text();
      return {
        status: res.status,
        contentType: res.headers.get('content-type'),
        body: body.slice(0, 200000),
      };
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    return {
      status: 0,
      contentType: null,
      body: '',
      error: err instanceof Error ? err.message : 'Request failed',
    };
  }
}

export async function runWebReconScan(
  baseUrl: string,
  allowedHost: string,
  options?: WebReconOptions & { signal?: AbortSignal }
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const maxPages = Math.min(Math.max(options?.maxPages ?? 12, 1), 30);
  const maxScripts = Math.min(Math.max(options?.maxScripts ?? 10, 1), 20);
  const timeoutMs = Math.min(Math.max(options?.timeoutMs ?? 4000, 1000), 8000);
  const signal = options?.signal;

  const originUrl = new URL(baseUrl);
  const rootOrigin = originUrl.origin;
  const basePrefix = originUrl.pathname === '/' ? '' : originUrl.pathname.replace(/\/+$/, '');

  const endpointMap = new Map<string, WebReconEndpoint>();
  const paramMap = new Map<string, WebReconParam>();
  const forms: WebReconForm[] = [];
  const jsFilesScanned = new Set<string>();
  const pagesVisited = new Set<string>();
  const queue: string[] = [baseUrl];
  const scriptQueue: string[] = [];

  const registerEndpoint = (
    rawUrl: string,
    method: string,
    source: WebReconEndpoint['source'],
    status: number | null = null,
    contentType: string | null = null
  ) => {
    try {
      const parsed = new URL(rawUrl, baseUrl);
      if (parsed.origin !== rootOrigin) return;
      const cleanUrl = `${parsed.origin}${parsed.pathname}`;
      const key = `${method.toUpperCase()}::${cleanUrl}`;
      const existing = endpointMap.get(key);
      if (!existing) {
        endpointMap.set(key, {
          url: cleanUrl,
          path: parsed.pathname,
          method: method.toUpperCase(),
          source,
          status_code: status,
          content_type: contentType,
          is_api: /\/api\b|\/graphql\b|\/v\d+\//i.test(parsed.pathname) || (contentType || '').includes('application/json'),
        });
      } else {
        if (status !== null && existing.status_code === null) existing.status_code = status;
        if (contentType && !existing.content_type) existing.content_type = contentType;
        if ((contentType || '').includes('application/json')) existing.is_api = true;
      }

      parsed.searchParams.forEach((_, name) => {
        const pk = `GET::${cleanUrl}::${name}`;
        if (!paramMap.has(pk)) {
          paramMap.set(pk, { endpoint: cleanUrl, name, method: 'GET', source: 'query' });
        }
      });
    } catch {
      // Ignore malformed URLs
    }
  };

  registerEndpoint(baseUrl, 'GET', 'target_root');

  let rootError: string | null = null;
  while (queue.length > 0 && pagesVisited.size < maxPages) {
    if (signal?.aborted) break;
    const nextUrl = queue.shift()!;
    const cleanNext = (() => {
      try {
        const u = new URL(nextUrl);
        return `${u.origin}${u.pathname}${u.search}`;
      } catch {
        return nextUrl;
      }
    })();

    if (pagesVisited.has(cleanNext)) continue;
    pagesVisited.add(cleanNext);

    const res = await safeFetchText(cleanNext, allowedHost, timeoutMs, signal);
    if (res.error || res.status === 0) {
      if (pagesVisited.size === 1) {
        rootError = res.error || 'Root URL unreachable during web reconnaissance';
      }
      continue;
    }

    registerEndpoint(cleanNext, 'GET', pagesVisited.size === 1 ? 'target_root' : 'crawl_link', res.status, res.contentType);

    const ct = res.contentType || '';
    if (!ct.includes('html') && !res.body.trim().startsWith('<')) {
      continue;
    }

    const $ = cheerio.load(res.body);

    $('a[href]').each((_, el) => {
      const href = $(el).attr('href');
      if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('javascript:')) return;
      try {
        const resolved = new URL(href, cleanNext);
        if (resolved.origin !== rootOrigin) return;
        registerEndpoint(resolved.toString(), 'GET', 'crawl_link');
        const fullClean = `${resolved.origin}${resolved.pathname}${resolved.search}`;
        if (!pagesVisited.has(fullClean) && queue.length < maxPages * 2) {
          queue.push(fullClean);
        }
      } catch {
        // Ignore invalid href
      }
    });

    $('form').each((_, formEl) => {
      const actionAttr = $(formEl).attr('action') || cleanNext;
      const method = ($(formEl).attr('method') || 'GET').toUpperCase();
      try {
        const resolvedAction = new URL(actionAttr, cleanNext);
        if (resolvedAction.origin !== rootOrigin) return;
        const actionUrl = `${resolvedAction.origin}${resolvedAction.pathname}`;
        registerEndpoint(actionUrl, method, 'form_action');

        const inputs: Array<{ name: string; type: string }> = [];
        let hasPassword = false;
        let hasCsrf = false;

        $(formEl)
          .find('input, textarea, select')
          .each((__, inp) => {
            const name = $(inp).attr('name');
            const type = ($(inp).attr('type') || 'text').toLowerCase();
            if (type === 'password') hasPassword = true;
            if (name) {
              inputs.push({ name, type });
              if (/csrf|xsrf|_token|authenticity_token/i.test(name)) hasCsrf = true;
              if (type !== 'submit' && type !== 'button') {
                const pk = `${method}::${actionUrl}::${name}`;
                if (!paramMap.has(pk)) {
                  paramMap.set(pk, { endpoint: actionUrl, name, method, source: 'form' });
                }
              }
            }
          });

        forms.push({
          page_url: cleanNext,
          action: actionUrl,
          method,
          inputs,
          has_password: hasPassword,
          has_csrf_token: hasCsrf,
        });
      } catch {
        // Ignore invalid form action
      }
    });

    $('script').each((_, el) => {
      const src = $(el).attr('src');
      if (src) {
        try {
          const resolvedSrc = new URL(src, cleanNext);
          if (resolvedSrc.origin === rootOrigin && !jsFilesScanned.has(resolvedSrc.toString())) {
            scriptQueue.push(resolvedSrc.toString());
          }
        } catch {
          // Ignore malformed script src
        }
      } else {
        const inlineCode = $(el).html() || '';
        if (inlineCode.trim()) {
          for (const route of extractRoutesFromJs(inlineCode, rootOrigin, basePrefix)) {
            registerEndpoint(route, 'GET', 'inline_script');
          }
        }
      }
    });
  }

  // Fetch same-origin JS bundles and inspect for API endpoints / routes
  for (const scriptUrl of scriptQueue.slice(0, maxScripts)) {
    if (signal?.aborted) break;
    if (jsFilesScanned.has(scriptUrl)) continue;
    jsFilesScanned.add(scriptUrl);
    const jsRes = await safeFetchText(scriptUrl, allowedHost, timeoutMs, signal);
    if (jsRes.error || jsRes.status === 0 || jsRes.status >= 400) continue;

    for (const route of extractRoutesFromJs(jsRes.body, rootOrigin, basePrefix)) {
      registerEndpoint(route, 'GET', 'js_bundle');
    }
  }

  // Verify status codes on newly discovered API / JS routes if not yet probed (capped safely)
  for (const ep of Array.from(endpointMap.values())) {
    if (signal?.aborted) break;
    if (ep.status_code === null && ep.method === 'GET' && ep.source !== 'crawl_link') {
      const probe = await safeFetchText(ep.url, allowedHost, 2500, signal);
      if (!probe.error && probe.status > 0) {
        ep.status_code = probe.status;
        ep.content_type = probe.contentType;
        if ((probe.contentType || '').includes('application/json')) ep.is_api = true;
      }
    }
  }

  if (rootError) {
    return {
      target: baseUrl,
      scan_type: 'WEB_RECON',
      timestamp,
      status: 'failed',
      duration_ms: Date.now() - started,
      tool_used: 'Cheerio Crawler & JavaScript Route Extractor',
      error: rootError,
      metadata: {
        pages_crawled: 0,
        scripts_inspected: 0,
        endpoints: [],
      },
      findings: [],
    };
  }

  const endpoints = Array.from(endpointMap.values());
  const parameters = Array.from(paramMap.values());
  const apiEndpoints = endpoints.filter((e) => e.is_api);
  const jsRoutes = endpoints.filter((e) => e.source === 'js_bundle' || e.source === 'inline_script');

  const findings: ScannerFindingInput[] = [
    {
      title: `Web Application Surface Mapped (${endpoints.length} Endpoints, ${parameters.length} Parameters, ${forms.length} Forms)`,
      category: 'Web Reconnaissance & Attack Surface Mapping',
      scanner_module: 'WEB_RECON',
      severity: 'INFO',
      confidence: 'HIGH',
      verification_status: 'OBSERVED',
      observation_status: 'CONFIRMED_OBSERVATION',
      cvss_score: null,
      cvss_vector: null,
      affected_component: baseUrl,
      evidence: `Crawled ${pagesVisited.size} page(s) and inspected ${jsFilesScanned.size} same-origin JavaScript file(s). Discovered ${endpoints.length} endpoints (${apiEndpoints.length} API routes, ${jsRoutes.length} JS-referenced routes), ${parameters.length} parameters, and ${forms.length} forms.`,
      impact: 'Establishes the concrete HTTP attack surface passed to downstream security and OWASP vulnerability analyzers.',
      remediation: 'Review discovered API routes and hidden JS endpoints to ensure all routes enforce proper authentication and input validation.',
      limitations: `Bounded same-origin crawl (max ${maxPages} pages, max ${maxScripts} script files); single-page client routes requiring full browser JS execution may require dynamic testing.`,
    },
  ];

  return {
    target: baseUrl,
    scan_type: 'WEB_RECON',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'Cheerio Crawler & JavaScript Route Extractor',
    metadata: {
      pages_crawled: pagesVisited.size,
      scripts_inspected: jsFilesScanned.size,
      endpoints,
      api_endpoints: apiEndpoints,
      js_routes: jsRoutes,
      parameters,
      forms,
    },
    findings,
  };
}
