import dns from 'node:dns/promises';
import net from 'node:net';
import { assertSafeOutboundUrl, isBlockedIp } from '../security.ts';
import type {
  ScannerFindingInput,
  ScannerModuleResult,
  SubdomainObservation,
  SubdomainScanOptions,
} from '../types.ts';

const SAFE_COMMON_SUBDOMAIN_PREFIXES = [
  'www',
  'api',
  'app',
  'dev',
  'staging',
  'test',
  'admin',
  'portal',
  'auth',
  'docs',
  'status',
  'cdn',
];

export interface SubdomainDnsResolver {
  resolve4: (hostname: string) => Promise<string[]>;
  resolveCname: (hostname: string) => Promise<string[]>;
}

const defaultDnsResolver: SubdomainDnsResolver = {
  resolve4: (h) => dns.resolve4(h),
  resolveCname: (h) => dns.resolveCname(h),
};

export function isSubdomainWithinScope(candidate: string, baseDomain: string): boolean {
  const cleanCandidate = candidate.trim().toLowerCase().replace(/\.$/, '');
  const cleanBase = baseDomain.trim().toLowerCase().replace(/\.$/, '');
  if (!cleanCandidate || !cleanBase || cleanCandidate.includes('*')) return false;
  if (!/^[a-z0-9.-]+$/.test(cleanCandidate)) return false;
  return cleanCandidate === cleanBase || cleanCandidate.endsWith(`.${cleanBase}`);
}

function withDnsTimeout<T>(p: Promise<T>, timeoutMs = 2500): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('DNS query timed out')), timeoutMs);
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function fetchPassiveCtSubdomains(
  baseDomain: string,
  timeoutMs: number,
  externalSignal?: AbortSignal
): Promise<{ candidates: string[]; note: string }> {
  if (externalSignal?.aborted) {
    return { candidates: [], note: 'Passive CT log lookup aborted.' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const signal = externalSignal ? AbortSignal.any([externalSignal, controller.signal]) : controller.signal;
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(`%.${baseDomain}`)}&output=json`;
    const res = await fetch(url, {
      method: 'GET',
      signal,
      headers: { 'User-Agent': 'AegisVAPT-PassiveCTRecon/1.0', Accept: 'application/json' },
    });
    if (!res.ok) {
      return { candidates: [], note: `crt.sh returned HTTP ${res.status}; skipped CT source.` };
    }
    const rows = (await res.json()) as Array<{ name_value?: string; common_name?: string }>;
    const found = new Set<string>();
    for (const row of rows.slice(0, 250)) {
      const raw = `${row.name_value || ''}\n${row.common_name || ''}`;
      for (const line of raw.split(/\r?\n/)) {
        const cleaned = line.trim().toLowerCase().replace(/^\*\./, '');
        if (isSubdomainWithinScope(cleaned, baseDomain)) {
          found.add(cleaned);
        }
      }
    }
    return {
      candidates: Array.from(found),
      note: `Retrieved ${found.size} in-scope unique hostname(s) from public CT logs.`,
    };
  } catch (err) {
    return {
      candidates: [],
      note: `Passive CT log lookup unavailable or timed out (${err instanceof Error ? err.message : 'network error'}); relied on DNS checks.`,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function checkHttpReachable(
  url: string,
  allowedHost: string,
  timeoutMs: number,
  externalSignal?: AbortSignal
): Promise<number | null> {
  if (externalSignal?.aborted) return null;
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
        headers: { 'User-Agent': 'AegisVAPT-SubdomainVerify/1.0' },
      });
      return res.status;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

export async function runSubdomainScan(
  baseUrl: string,
  normalizedHost: string,
  options?: SubdomainScanOptions & { signal?: AbortSignal },
  dnsResolver: SubdomainDnsResolver = defaultDnsResolver
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const timeoutMs = Math.min(Math.max(options?.timeoutMs ?? 2500, 500), 6000);
  const maxCandidates = Math.min(Math.max(options?.maxCandidates ?? 25, 1), 50);
  const signal = options?.signal;

  // If the authorized target is an IP address or localhost, subdomain enumeration does not apply
  if (net.isIP(normalizedHost) || normalizedHost === 'localhost' || normalizedHost.endsWith('.local')) {
    const primaryStatus = await checkHttpReachable(baseUrl, normalizedHost, timeoutMs, signal);
    const singleObs: SubdomainObservation = {
      subdomain: normalizedHost,
      parent_domain: normalizedHost,
      source: 'target_host',
      dns_resolved: true,
      resolved_ips: net.isIP(normalizedHost) ? [normalizedHost] : ['127.0.0.1'],
      cname: null,
      live_http: baseUrl.startsWith('http://') && primaryStatus !== null,
      live_https: baseUrl.startsWith('https://') && primaryStatus !== null,
      http_status: primaryStatus,
      in_scope: true,
      blocked_reason: null,
    };

    return {
      target: baseUrl,
      scan_type: 'SUBDOMAIN_RECON',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'Passive CT & Scoped DNS Subdomain Engine',
      metadata: {
        base_domain: normalizedHost,
        applicable: false,
        ct_note: 'Subdomain enumeration skipped for IP/localhost target; verified primary authorized host.',
        subdomains: [singleObs],
        live_hosts: primaryStatus !== null ? [normalizedHost] : [],
      },
      findings: [
        {
          title: `Primary Authorized Host Verified (${normalizedHost})`,
          category: 'Reconnaissance & Subdomain Discovery',
          scanner_module: 'SUBDOMAIN_RECON',
          severity: 'INFO',
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'INFORMATIONAL',
          cvss_score: null,
          cvss_vector: null,
          affected_component: normalizedHost,
          evidence: `Target "${normalizedHost}" is a direct IP/local host; HTTP reachability returned ${primaryStatus !== null ? `HTTP ${primaryStatus}` : 'unreachable'}.`,
          impact: 'Subdomain discovery applies only to domain-name targets; direct host reachability recorded for asset inventory.',
          remediation: 'No action required.',
          limitations: 'CT log and subdomain DNS checks are not applicable to IP/localhost targets.',
        },
      ],
    };
  }

  // Strip leading www. for parent domain scope calculation
  const baseDomain = normalizedHost.replace(/^www\./i, '');
  const candidateSources = new Map<string, SubdomainObservation['source']>();
  candidateSources.set(normalizedHost, 'target_host');
  candidateSources.set(baseDomain, 'target_host');

  let ctNote = 'Passive CT lookup disabled by scan options.';
  const enableCt = options?.enablePassiveCt !== false;
  if (enableCt && !signal?.aborted) {
    const ct = await fetchPassiveCtSubdomains(baseDomain, timeoutMs, signal);
    ctNote = ct.note;
    for (const c of ct.candidates) {
      if (!candidateSources.has(c)) {
        candidateSources.set(c, 'certificate_transparency');
      }
    }
  }

  for (const prefix of SAFE_COMMON_SUBDOMAIN_PREFIXES) {
    const fqdn = `${prefix}.${baseDomain}`;
    if (isSubdomainWithinScope(fqdn, baseDomain) && !candidateSources.has(fqdn)) {
      candidateSources.set(fqdn, 'dns_common_prefix');
    }
  }

  const candidateList = Array.from(candidateSources.entries()).slice(0, maxCandidates);
  const observations: SubdomainObservation[] = [];

  for (const [candidate, source] of candidateList) {
    if (signal?.aborted) break;
    if (!isSubdomainWithinScope(candidate, baseDomain)) {
      observations.push({
        subdomain: candidate,
        parent_domain: baseDomain,
        source,
        dns_resolved: false,
        resolved_ips: [],
        cname: null,
        live_http: false,
        live_https: false,
        http_status: null,
        in_scope: false,
        blocked_reason: 'Out of authorized parent domain scope',
      });
      continue;
    }

    let resolvedIps: string[] = [];
    let cname: string | null = null;
    try {
      resolvedIps = await withDnsTimeout(dnsResolver.resolve4(candidate), 2500);
    } catch {
      resolvedIps = [];
    }
    try {
      const cnames = await withDnsTimeout(dnsResolver.resolveCname(candidate), 2500);
      cname = cnames[0] || null;
    } catch {
      cname = null;
    }

    const dnsResolved = resolvedIps.length > 0;
    const blockedIp = resolvedIps.find((ip) => isBlockedIp(ip));

    let liveHttp = false;
    let liveHttps = false;
    let httpStatus: number | null = null;
    let blockedReason: string | null = null;

    if (blockedIp) {
      blockedReason = `Resolved IP ${blockedIp} is blocked by SSRF policy`;
    } else if (dnsResolved) {
      // Only probe primary scheme / standard ports safely within candidate host allowlist
      const httpsStatus = await checkHttpReachable(`https://${candidate}`, candidate, 2000, signal);
      if (httpsStatus !== null) {
        liveHttps = true;
        httpStatus = httpsStatus;
      } else {
        const httpResStatus = await checkHttpReachable(`http://${candidate}`, candidate, 2000, signal);
        if (httpResStatus !== null) {
          liveHttp = true;
          httpStatus = httpResStatus;
        }
      }
    }

    if (dnsResolved || cname || source === 'certificate_transparency' || source === 'target_host') {
      observations.push({
        subdomain: candidate,
        parent_domain: baseDomain,
        source,
        dns_resolved: dnsResolved,
        resolved_ips: resolvedIps,
        cname,
        live_http: liveHttp,
        live_https: liveHttps,
        http_status: httpStatus,
        in_scope: true,
        blocked_reason: blockedReason,
      });
    }
  }

  const liveHosts = observations.filter((o) => o.live_http || o.live_https).map((o) => o.subdomain);
  const resolvedHosts = observations.filter((o) => o.dns_resolved);

  const findings: ScannerFindingInput[] = [
    {
      title: `Subdomain & DNS Asset Discovery (${resolvedHosts.length} Resolved / ${liveHosts.length} Live Web Hosts)`,
      category: 'Reconnaissance & Subdomain Discovery',
      scanner_module: 'SUBDOMAIN_RECON',
      severity: 'INFO',
      confidence: 'HIGH',
      verification_status: 'OBSERVED',
      observation_status: 'CONFIRMED_OBSERVATION',
      cvss_score: null,
      cvss_vector: null,
      affected_component: baseDomain,
      evidence: `Checked ${candidateList.length} in-scope candidates under "${baseDomain}". ${ctNote} Resolved hosts: ${resolvedHosts.map((r) => `${r.subdomain} (${r.resolved_ips.join(',')})`).join('; ') || 'None'}. Live web hosts: ${liveHosts.join(', ') || 'None'}.`,
      impact: 'Provides defensive visibility into authorized subdomains and DNS records exposed under the parent domain.',
      remediation: 'Verify all discovered subdomains are intentional, decommission stale DNS records, and apply consistent TLS/header hardening.',
      limitations: `Bounded passive CT log check plus ${SAFE_COMMON_SUBDOMAIN_PREFIXES.length} standard DNS prefix checks; does not perform wildcard zone brute-forcing.`,
    },
  ];

  // Flag potential dangling CNAME indicator safely (DNS CNAME present without A record)
  for (const obs of observations) {
    if (obs.cname && !obs.dns_resolved) {
      findings.push({
        title: `Unresolved CNAME Record Observed: ${obs.subdomain} -> ${obs.cname}`,
        category: 'Reconnaissance & DNS Configuration',
        owasp_code: 'A02:2025',
        scanner_module: 'SUBDOMAIN_RECON',
        severity: 'LOW',
        confidence: 'MEDIUM',
        verification_status: 'SUSPECTED',
        detection_status: 'POTENTIAL',
        observation_status: 'POTENTIAL_FINDING',
        cvss_score: null,
        cvss_vector: null,
        affected_component: obs.subdomain,
        evidence: `DNS CNAME query for "${obs.subdomain}" returned target "${obs.cname}", while A/IPv4 resolution returned no records.`,
        impact: 'Dangling CNAME records pointing to unallocated external services can create subdomain takeover risk if unclaimed.',
        remediation: `Verify whether "${obs.cname}" is actively provisioned; remove the DNS CNAME entry for "${obs.subdomain}" if decommissioned.`,
        limitations: 'Observed DNS resolution behavior only; did not query external cloud provider ownership APIs.',
      });
    }
  }

  return {
    target: baseUrl,
    scan_type: 'SUBDOMAIN_RECON',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'Passive CT & Scoped DNS Subdomain Engine',
    metadata: {
      base_domain: baseDomain,
      applicable: true,
      ct_note: ctNote,
      total_candidates_checked: candidateList.length,
      resolved_count: resolvedHosts.length,
      live_count: liveHosts.length,
      subdomains: observations,
      live_hosts: liveHosts,
    },
    findings,
  };
}
