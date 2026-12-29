import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { assertSafeOutboundUrl } from '../security.ts';
import type { DirectoryDiscoveryEntry, DirectoryScanOptions, ScannerFindingInput, ScannerModuleResult } from '../types.ts';

// Strictly predefined, non-destructive, non-sensitive fallback common paths
const DEFAULT_SAFE_COMMON_PATHS = [
  '/robots.txt',
  '/.well-known/security.txt',
  '/sitemap.xml',
  '/health',
  '/status',
  '/api',
  '/docs',
  '/login',
  '/admin',
  '/search',
  '/item',
  '/favicon.ico',
  '/manifest.json',
  '/backup-config.txt',
];

function sleep(ms: number, signal?: AbortSignal) {
  if (signal?.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function loadSafeWordlist(customPaths?: string[]): string[] {
  const pathSet = new Set<string>();
  if (customPaths && customPaths.length > 0) {
    for (const raw of customPaths) {
      const cleaned = raw.trim();
      if (!cleaned || cleaned.startsWith('#') || cleaned.includes('..')) continue;
      pathSet.add(cleaned.startsWith('/') ? cleaned : `/${cleaned}`);
    }
  } else {
    try {
      const wordlistFile = path.resolve(process.cwd(), 'server', 'wordlists', 'safe_common_paths.txt');
      if (fs.existsSync(wordlistFile)) {
        const lines = fs.readFileSync(wordlistFile, 'utf8').split(/\r?\n/);
        for (const line of lines) {
          const cleaned = line.trim();
          if (!cleaned || cleaned.startsWith('#') || cleaned.includes('..')) continue;
          pathSet.add(cleaned.startsWith('/') ? cleaned : `/${cleaned}`);
        }
      }
    } catch {
      // Fall back to default array below
    }
  }

  if (pathSet.size === 0) {
    for (const p of DEFAULT_SAFE_COMMON_PATHS) pathSet.add(p);
  }
  return Array.from(pathSet);
}

function normalizeDynamicTokens(text: string, probedPath: string): string {
  const escaped = probedPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text
    .replace(new RegExp(escaped, 'g'), '__PATH__')
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '__UUID__')
    .replace(/\b\d{10,14}\b/g, '__TS__')
    .slice(0, 8192);
}

function hashBody(text: string, probedPath = ''): string {
  const normalized = normalizeDynamicTokens(text, probedPath);
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
}

export async function runDirectoryDiscovery(
  baseUrl: string,
  allowedHost: string,
  options?: DirectoryScanOptions & { signal?: AbortSignal }
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const fullWordlist = loadSafeWordlist(options?.wordlistPaths);
  const maxPaths = Math.min(Math.max(options?.maxPaths ?? 16, 1), Math.max(fullWordlist.length, 30));
  const delayMs = Math.min(Math.max(options?.delayMs ?? 30, 5), 500);
  const signal = options?.signal;

  const originUrl = new URL(baseUrl);
  const basePrefix = originUrl.pathname === '/' ? '' : originUrl.pathname.replace(/\/+$/, '');

  // Dual randomized soft-404 / wildcard baseline fingerprint to detect catch-all routes & dynamic tokens
  const baselineSamples: Array<{ status: number; size: number; hash: string; prefix: string }> = [];
  for (let bIdx = 0; bIdx < 2; bIdx++) {
    if (signal?.aborted) break;
    const randSuffix = crypto.randomBytes(4).toString('hex');
    const probeSlug = `/__aegis_nonexistent_${bIdx}_${randSuffix}`;
    const probe404Url = `${originUrl.origin}${basePrefix}${probeSlug}`;
    try {
      await assertSafeOutboundUrl(probe404Url, allowedHost);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      const merged = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
      try {
        const baseRes = await fetch(probe404Url, { method: 'GET', redirect: 'manual', signal: merged });
        const baseBody = await baseRes.text();
        if (baseRes.status === 200 || baseRes.status === 404) {
          baselineSamples.push({
            status: baseRes.status,
            size: baseBody.length,
            hash: hashBody(baseBody, probeSlug),
            prefix: normalizeDynamicTokens(baseBody, probeSlug).slice(0, 350),
          });
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Baseline probe unavailable; continue carefully
    }
  }

  const wildcard200Baselines = baselineSamples.filter((s) => s.status === 200);
  const wildcardStatus = wildcard200Baselines.length > 0 ? 200 : null;

  const pathsToCheck = fullWordlist.slice(0, maxPaths);
  const discovered: DirectoryDiscoveryEntry[] = [];
  const seenResponseClusters = new Map<string, number>();

  for (let i = 0; i < pathsToCheck.length; i++) {
    if (signal?.aborted) break;
    const p = pathsToCheck[i];
    const targetUrl = `${originUrl.origin}${basePrefix}${p}`;
    try {
      await assertSafeOutboundUrl(targetUrl, allowedHost);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      const merged = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
      let res: Response;
      try {
        // Read-only GET with manual redirect handling (never downloads files to disk)
        res = await fetch(targetUrl, {
          method: 'GET',
          redirect: 'manual',
          signal: merged,
          headers: { 'User-Agent': 'AegisVAPT-SafePathDiscovery/2.0' },
        });
      } finally {
        clearTimeout(timer);
      }

      const bodyText = await res.text();
      const ct = res.headers.get('content-type');
      const bodyHash = hashBody(bodyText, p);
      const normalizedPrefix = normalizeDynamicTokens(bodyText, p).slice(0, 350);

      const isWildcardSoft404 =
        res.status === 200 &&
        wildcard200Baselines.some((base) => {
          const sizeDeltaRatio = Math.abs(bodyText.length - base.size) / Math.max(1, base.size);
          return (
            bodyHash === base.hash ||
            (base.prefix.length > 25 && normalizedPrefix === base.prefix) ||
            (sizeDeltaRatio <= 0.04 && base.size > 80)
          );
        });

      const clusterKey = `${res.status}::${bodyHash}::${Math.round(bodyText.length / 32)}`;
      const clusterHits = (seenResponseClusters.get(clusterKey) || 0) + 1;
      seenResponseClusters.set(clusterKey, clusterHits);
      const isDuplicateCatchAll =
        res.status === 200 && clusterHits >= 4 && bodyText.length > 0 && p !== '/robots.txt';

      let classification: DirectoryDiscoveryEntry['classification'] = 'not_found';
      let observationStatus: DirectoryDiscoveryEntry['observation_status'] = 'INFORMATIONAL';

      if (isWildcardSoft404 || res.status === 404 || res.status === 410) {
        classification = 'not_found';
      } else if (isDuplicateCatchAll) {
        classification = 'wildcard_duplicate';
        observationStatus = 'INFORMATIONAL';
      } else if (res.status >= 200 && res.status < 300) {
        classification = 'accessible';
        const isSensitiveArtifact = /(backup|config|\.env|\.git|debug|error-demo)/i.test(p);
        observationStatus = isSensitiveArtifact ? 'POTENTIAL_FINDING' : 'CONFIRMED_OBSERVATION';
      } else if (res.status >= 300 && res.status < 400) {
        classification = 'redirect';
        observationStatus = 'INFORMATIONAL';
      } else if (res.status === 401 || res.status === 403) {
        classification = 'restricted';
        observationStatus = 'CONFIRMED_OBSERVATION';
      } else {
        classification = 'error';
        observationStatus = 'INFORMATIONAL';
      }

      discovered.push({
        path: p,
        url: targetUrl,
        status_code: res.status,
        content_type: ct,
        response_size: bodyText.length,
        body_hash: bodyHash,
        duplicate_cluster: clusterHits > 1 ? clusterKey : null,
        redirect_location: res.headers.get('location'),
        classification,
        observation_status: observationStatus,
      });
    } catch {
      discovered.push({
        path: p,
        url: targetUrl,
        status_code: 0,
        content_type: null,
        response_size: 0,
        body_hash: null,
        duplicate_cluster: null,
        redirect_location: null,
        classification: 'error',
        observation_status: 'ERROR',
      });
    }

    if (i < pathsToCheck.length - 1 && !signal?.aborted) {
      await sleep(delayMs, signal);
    }
  }

  const accessibleEntries = discovered.filter((d) => d.classification === 'accessible');
  const restrictedEntries = discovered.filter((d) => d.classification === 'restricted');
  const wildcardDuplicates = discovered.filter((d) => d.classification === 'wildcard_duplicate');

  const findings: ScannerFindingInput[] = [];

  for (const acc of accessibleEntries) {
    const isSensitivePath = /(backup-config|config|backup|\.env|\.git|error-demo)/i.test(acc.path) && !(acc.content_type || '').includes('text/html');
    findings.push({
      title: isSensitivePath
        ? `Accessible Configuration/Backup Path Observed: ${acc.path}`
        : `Accessible Standard Path Observed: ${acc.path} (HTTP ${acc.status_code})`,
      category: isSensitivePath ? 'Security Misconfiguration' : 'Endpoint & Directory Discovery',
      owasp_code: isSensitivePath ? 'A02:2025' : undefined,
      scanner_module: 'DIRECTORY_DISCOVERY',
      severity: isSensitivePath ? 'MEDIUM' : 'INFO',
      confidence: 'HIGH',
      verification_status: 'OBSERVED',
      observation_status: isSensitivePath ? 'POTENTIAL_FINDING' : 'INFORMATIONAL',
      cvss_score: null,
      cvss_vector: null,
      affected_component: acc.url,
      evidence: `GET ${acc.url} returned HTTP ${acc.status_code} (${acc.content_type || 'no content-type'}, ${acc.response_size} bytes, hash=${acc.body_hash}). Wildcard & duplicate response-size filter applied.`,
      impact: isSensitivePath
        ? 'Exposed configuration or backup text files can reveal internal settings if accessible to unauthorized users.'
        : 'Standard public path responded HTTP 200; accessible paths alone are informational and not vulnerabilities.',
      remediation: isSensitivePath
        ? `Restrict public HTTP access to ${acc.path} or remove unneeded backup/configuration artifacts from web roots.`
        : 'Confirm this endpoint is intended to be publicly reachable.',
      limitations: `Checked ${pathsToCheck.length} controlled paths from wordlist at ${delayMs}ms pacing; response contents are never stored verbatim for sensitive files.`,
    });
  }

  if (restrictedEntries.length > 0) {
    findings.push({
      title: `Access-Restricted Endpoints Observed (${restrictedEntries.length} Paths Returned 401/403)`,
      category: 'Endpoint & Directory Discovery',
      scanner_module: 'DIRECTORY_DISCOVERY',
      severity: 'INFO',
      confidence: 'HIGH',
      verification_status: 'OBSERVED',
      observation_status: 'CONFIRMED_OBSERVATION',
      cvss_score: null,
      cvss_vector: null,
      affected_component: baseUrl,
      evidence: restrictedEntries.map((r) => `${r.path} -> HTTP ${r.status_code}`).join(', '),
      impact: 'Endpoints exist and properly enforce authentication/authorization denials (401/403).',
      remediation: 'No action required; access restrictions are active.',
      limitations: 'Did not attempt credential guessing or access-control bypass.',
    });
  }

  return {
    target: baseUrl,
    scan_type: 'SAFE_DIRECTORY_DISCOVERY',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'Wordlist-Backed Safe Directory Discovery Engine',
    metadata: {
      paths_checked: pathsToCheck.length,
      wordlist_total: fullWordlist.length,
      max_paths_limit: maxPaths,
      rate_delay_ms: delayMs,
      wildcard_detected: wildcardStatus === 200,
      wildcard_duplicates_filtered: wildcardDuplicates.length,
      accessible_count: accessibleEntries.length,
      restricted_count: restrictedEntries.length,
      entries: discovered,
    },
    findings,
  };
}

