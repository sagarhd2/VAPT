import * as cheerio from 'cheerio';
import type { ControlledHttpClient, ControlledHttpResponse } from './httpClient.ts';

export interface DiscoveredParameter {
  endpoint: string;
  param: string;
  method: 'GET' | 'POST';
  source: 'query' | 'form';
  sampleValue: string;
}

export interface DiscoveredForm {
  pageUrl: string;
  action: string;
  method: string;
  inputs: Array<{ name: string; type: string }>;
  hasPassword: boolean;
  hasCsrfToken: boolean;
}

export interface TargetAttackSurface {
  baseUrl: string;
  rootResponse: ControlledHttpResponse;
  pages: Array<{ url: string; response: ControlledHttpResponse }>;
  parameters: DiscoveredParameter[];
  forms: DiscoveredForm[];
  externalScripts: Array<{ pageUrl: string; src: string; hasIntegrity: boolean; isHttpOnHttps: boolean }>;
  externalStylesheets: Array<{ pageUrl: string; href: string; hasIntegrity: boolean }>;
}

export async function discoverTargetSurface(
  baseUrl: string,
  client: ControlledHttpClient,
  maxExtraPages = 5,
  seedEndpoints: string[] = []
): Promise<TargetAttackSurface> {
  const rootRes = await client.request(baseUrl, { method: 'GET' });
  const rootOrigin = new URL(baseUrl).origin;

  const pages: Array<{ url: string; response: ControlledHttpResponse }> = [
    { url: baseUrl, response: rootRes },
  ];
  const visitedPaths = new Set<string>([`${new URL(baseUrl).origin}${new URL(baseUrl).pathname}`]);
  const paramMap = new Map<string, DiscoveredParameter>();
  const forms: DiscoveredForm[] = [];
  const externalScripts: TargetAttackSurface['externalScripts'] = [];
  const externalStylesheets: TargetAttackSurface['externalStylesheets'] = [];
  const candidateLinks: string[] = [];

  for (const rawSeed of seedEndpoints) {
    try {
      const parsed = new URL(rawSeed, baseUrl);
      if (parsed.origin !== rootOrigin) continue;
      const clean = `${parsed.origin}${parsed.pathname}`;
      if (!visitedPaths.has(clean) && candidateLinks.length < maxExtraPages) {
        visitedPaths.add(clean);
        candidateLinks.push(clean);
      }
      parsed.searchParams.forEach((val, key) => {
        const k = `GET::${clean}::${key}`;
        if (!paramMap.has(k)) {
          paramMap.set(k, {
            endpoint: clean,
            param: key,
            method: 'GET',
            source: 'query',
            sampleValue: val || '1',
          });
        }
      });
    } catch {
      // Ignore malformed seed URL
    }
  }

  const inspectHtmlPage = (pageUrl: string, res: ControlledHttpResponse) => {
    const contentType = res.headers['content-type'] || '';
    if (!contentType.includes('html') && !res.body.trim().startsWith('<')) return;

    const $ = cheerio.load(res.body);
    const pageIsHttps = pageUrl.startsWith('https://');

    $('a[href]').each((_, el) => {
      const href = $(el).attr('href');
      if (!href) return;
      try {
        const parsed = new URL(href, pageUrl);
        if (parsed.origin !== rootOrigin) return;
        const cleanEndpoint = `${parsed.origin}${parsed.pathname}`;
        parsed.searchParams.forEach((val, key) => {
          const k = `GET::${cleanEndpoint}::${key}`;
          if (!paramMap.has(k)) {
            paramMap.set(k, {
              endpoint: cleanEndpoint,
              param: key,
              method: 'GET',
              source: 'query',
              sampleValue: val || '1',
            });
          }
        });
        if (!visitedPaths.has(cleanEndpoint) && candidateLinks.length < maxExtraPages) {
          visitedPaths.add(cleanEndpoint);
          candidateLinks.push(cleanEndpoint);
        }
      } catch {
        // Ignore malformed links
      }
    });

    $('form').each((_, formEl) => {
      const actionAttr = $(formEl).attr('action') || pageUrl;
      const method = ($(formEl).attr('method') || 'GET').toUpperCase();
      let resolvedAction = pageUrl;
      try {
        const parsedAction = new URL(actionAttr, pageUrl);
        if (parsedAction.origin !== rootOrigin) return;
        resolvedAction = `${parsedAction.origin}${parsedAction.pathname}`;
      } catch {
        return;
      }

      const inputs: Array<{ name: string; type: string }> = [];
      let hasPassword = false;
      let hasCsrfToken = false;

      $(formEl)
        .find('input, textarea, select')
        .each((__, inp) => {
          const name = $(inp).attr('name');
          const type = ($(inp).attr('type') || 'text').toLowerCase();
          const val = $(inp).attr('value') || 'test';
          if (type === 'password') hasPassword = true;
          if (name) {
            inputs.push({ name, type });
            if (/csrf|xsrf|_token|authenticity_token/i.test(name)) {
              hasCsrfToken = true;
            }
            if (method === 'GET' && type !== 'password' && type !== 'submit' && type !== 'button') {
              const k = `GET::${resolvedAction}::${name}`;
              if (!paramMap.has(k)) {
                paramMap.set(k, {
                  endpoint: resolvedAction,
                  param: name,
                  method: 'GET',
                  source: 'form',
                  sampleValue: val,
                });
              }
            }
          }
        });

      forms.push({
        pageUrl,
        action: resolvedAction,
        method,
        inputs,
        hasPassword,
        hasCsrfToken,
      });
    });

    $('script[src]').each((_, el) => {
      const src = $(el).attr('src') || '';
      const integrity = Boolean($(el).attr('integrity'));
      if ((src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//')) && !src.startsWith(rootOrigin)) {
        externalScripts.push({
          pageUrl,
          src,
          hasIntegrity: integrity,
          isHttpOnHttps: pageIsHttps && src.startsWith('http://'),
        });
      }
    });

    $('link[rel="stylesheet"][href]').each((_, el) => {
      const href = $(el).attr('href') || '';
      const integrity = Boolean($(el).attr('integrity'));
      if ((href.startsWith('http://') || href.startsWith('https://') || href.startsWith('//')) && !href.startsWith(rootOrigin)) {
        externalStylesheets.push({
          pageUrl,
          href,
          hasIntegrity: integrity,
        });
      }
    });
  };

  inspectHtmlPage(baseUrl, rootRes);

  // Also parse query parameters if baseUrl itself had any
  try {
    const baseParsed = new URL(baseUrl);
    baseParsed.searchParams.forEach((val, key) => {
      const cleanEndpoint = `${baseParsed.origin}${baseParsed.pathname}`;
      paramMap.set(`GET::${cleanEndpoint}::${key}`, {
        endpoint: cleanEndpoint,
        param: key,
        method: 'GET',
        source: 'query',
        sampleValue: val || '1',
      });
    });
  } catch {
    // Ignore
  }

  for (const linkUrl of candidateLinks.slice(0, maxExtraPages)) {
    try {
      const pageRes = await client.request(linkUrl, { method: 'GET' });
      pages.push({ url: linkUrl, response: pageRes });
      inspectHtmlPage(linkUrl, pageRes);
    } catch {
      // Skip unreachable or budget-limited subpages gracefully
    }
  }

  return {
    baseUrl,
    rootResponse: rootRes,
    pages,
    parameters: Array.from(paramMap.values()),
    forms,
    externalScripts,
    externalStylesheets,
  };
}
