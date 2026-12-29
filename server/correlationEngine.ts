import { db } from './db.ts';
import type {
  DirectoryDiscoveryEntry,
  FindingRecord,
  ScanAssetType,
  ScannerModuleResult,
  ServiceIdentification,
  SubdomainObservation,
  TargetRecord,
  TechnologyObservation,
  WebReconEndpoint,
  WebReconForm,
  WebReconParam,
} from './types.ts';

export interface AssetInventorySummary {
  total_assets: number;
  subdomains: number;
  live_hosts: number;
  open_ports: number;
  services: number;
  endpoints: number;
  parameters: number;
  forms: number;
  directories: number;
  technologies: number;
  eligible_web_urls: string[];
  eligible_endpoints: string[];
}

export interface DeterministicCorrelationInput {
  correlation_title: string;
  relationship_type: 'related_misconfig' | 'duplicate_indicator' | 'attack_chain' | 'shared_root_cause';
  finding_ids: number[];
  explanation: string;
  remediation_strategy: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
}

export function buildAndPersistAssetInventory(
  scanId: number,
  target: TargetRecord,
  moduleResults: ScannerModuleResult[]
): AssetInventorySummary {
  const now = new Date().toISOString();

  // Clear previous asset rows for idempotency if re-run
  db.prepare('DELETE FROM scan_assets WHERE scan_id = ?').run(scanId);

  const insertAsset = db.prepare(`
    INSERT INTO scan_assets (scan_id, target_id, asset_type, identifier, parent_asset_id, metadata_json, reachable, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const seenKeys = new Set<string>();
  const addAsset = (
    type: ScanAssetType,
    identifier: string,
    parentId: number | null,
    metadata: Record<string, unknown> | null,
    reachable = 1
  ): number | null => {
    const key = `${type}::${identifier}`;
    if (seenKeys.has(key)) return null;
    seenKeys.add(key);
    const res = insertAsset.run(
      scanId,
      target.id,
      type,
      identifier,
      parentId,
      metadata ? JSON.stringify(metadata) : null,
      reachable,
      now
    );
    return Number(res.lastInsertRowid);
  };

  let subdomainCount = 0;
  let liveHostCount = 0;
  let openPortCount = 0;
  let serviceCount = 0;
  let endpointCount = 0;
  let paramCount = 0;
  let formCount = 0;
  let dirCount = 0;
  let techCount = 0;

  const eligibleWebUrls = new Set<string>([target.base_url]);
  const eligibleEndpoints = new Set<string>();

  const tx = db.transaction(() => {
    // 1. Root domain/target host asset
    const rootDomainId = addAsset(
      target.target_type === 'domain' ? 'domain' : 'host',
      target.normalized_host,
      null,
      { target_type: target.target_type, base_url: target.base_url },
      1
    );

    // 2. Web application root node
    const rootWebAppId = addAsset(
      'webapp',
      target.base_url,
      rootDomainId,
      { primary: true, host: target.normalized_host },
      1
    );

    const subdomainIdMap = new Map<string, number>();

    for (const mod of moduleResults) {
      const meta = mod.metadata || {};

      if (mod.scan_type === 'SUBDOMAIN_RECON' && Array.isArray(meta.subdomains)) {
        for (const sub of meta.subdomains as SubdomainObservation[]) {
          const isLive = sub.live_http || sub.live_https;
          if (sub.subdomain !== target.normalized_host && sub.in_scope) {
            subdomainCount += 1;
          }
          if (isLive || sub.dns_resolved) {
            if (isLive) liveHostCount += 1;
          }
          const subId = addAsset(
            'subdomain',
            sub.subdomain,
            rootDomainId,
            {
              source: sub.source,
              dns_resolved: sub.dns_resolved,
              resolved_ips: sub.resolved_ips,
              cname: sub.cname,
              live_http: sub.live_http,
              live_https: sub.live_https,
              http_status: sub.http_status,
              in_scope: sub.in_scope,
            },
            isLive || sub.dns_resolved ? 1 : 0
          );
          if (subId) {
            subdomainIdMap.set(sub.subdomain, subId);
          }

          if (sub.in_scope && !sub.blocked_reason) {
            if (sub.live_https) eligibleWebUrls.add(`https://${sub.subdomain}`);
            else if (sub.live_http) eligibleWebUrls.add(`http://${sub.subdomain}`);
          }
        }
      }

      if (mod.scan_type === 'TCP_PORT_SCAN' && Array.isArray(meta.services)) {
        const resolvedIp = typeof meta.resolved_ip === 'string' ? meta.resolved_ip : target.normalized_host;
        const hostReachable = meta.host_reachable !== false;
        const hostId =
          addAsset('host', resolvedIp, rootDomainId, { host: target.normalized_host, dns_resolved: true }, hostReachable ? 1 : 0) ||
          rootDomainId;
        if (hostReachable) liveHostCount = Math.max(liveHostCount, 1);

        for (const svc of meta.services as ServiceIdentification[]) {
          if (svc.state !== 'OPEN') continue;
          openPortCount += 1;
          if (svc.identified_service && svc.identified_service !== 'Unidentified') {
            serviceCount += 1;
          }
          addAsset(
            'port_service',
            `${target.normalized_host}:${svc.port}/${svc.protocol} (${svc.identified_service})`,
            hostId,
            {
              port: svc.port,
              protocol: svc.protocol,
              state: svc.state,
              service: svc.identified_service,
              version: svc.version,
              banner: svc.banner,
              identification_source: svc.identification_source,
            },
            1
          );
        }
      }

      if (mod.scan_type === 'WEB_RECON') {
        const endpoints = (meta.endpoints as WebReconEndpoint[]) || [];
        const params = (meta.parameters as WebReconParam[]) || [];
        const forms = (meta.forms as WebReconForm[]) || [];

        for (const ep of endpoints) {
          endpointCount += 1;
          eligibleEndpoints.add(ep.url);
          addAsset(
            'endpoint',
            `${ep.method} ${ep.url}`,
            rootWebAppId,
            {
              url: ep.url,
              path: ep.path,
              method: ep.method,
              source: ep.source,
              status_code: ep.status_code,
              is_api: ep.is_api,
            },
            ep.status_code === null || ep.status_code < 500 ? 1 : 0
          );
        }

        for (const p of params) {
          paramCount += 1;
          addAsset(
            'parameter',
            `${p.method} ${p.endpoint} [${p.name}]`,
            rootWebAppId,
            { endpoint: p.endpoint, param: p.name, method: p.method, source: p.source },
            1
          );
        }

        for (const form of forms) {
          formCount += 1;
          addAsset(
            'form',
            `${form.method} ${form.action} (${form.inputs.length} fields)`,
            rootWebAppId,
            {
              page_url: form.page_url,
              action: form.action,
              method: form.method,
              has_password: form.has_password,
              has_csrf_token: form.has_csrf_token,
            },
            1
          );
        }
      }

      if (mod.scan_type === 'SAFE_DIRECTORY_DISCOVERY' && Array.isArray(meta.entries)) {
        for (const entry of meta.entries as DirectoryDiscoveryEntry[]) {
          if (entry.classification === 'accessible' || entry.classification === 'restricted' || entry.classification === 'redirect') {
            dirCount += 1;
            if (entry.classification === 'accessible') {
              eligibleEndpoints.add(entry.url);
            }
            addAsset(
              'directory',
              entry.url,
              rootWebAppId,
              {
                path: entry.path,
                status_code: entry.status_code,
                classification: entry.classification,
                content_type: entry.content_type,
                response_size: entry.response_size,
              },
              entry.classification === 'accessible' ? 1 : 0
            );
          }
        }
      }

      if (mod.scan_type === 'TECHNOLOGY_DETECTION' && Array.isArray(meta.technologies)) {
        for (const tech of meta.technologies as TechnologyObservation[]) {
          techCount += 1;
          addAsset(
            'technology',
            `${tech.name}${tech.version ? ` ${tech.version}` : ''}`,
            rootWebAppId,
            {
              category: tech.category,
              method: tech.method,
              evidence: tech.evidence,
              confidence: tech.confidence,
            },
            1
          );
        }
      }
    }
  });

  tx();

  return {
    total_assets: seenKeys.size,
    subdomains: subdomainCount,
    live_hosts: Math.max(liveHostCount, 1),
    open_ports: openPortCount,
    services: serviceCount,
    endpoints: endpointCount,
    parameters: paramCount,
    forms: formCount,
    directories: dirCount,
    technologies: techCount,
    eligible_web_urls: Array.from(eligibleWebUrls),
    eligible_endpoints: Array.from(eligibleEndpoints).slice(0, 25),
  };
}

export function buildDeterministicCorrelations(
  findings: FindingRecord[]
): DeterministicCorrelationInput[] {
  const correlations: DeterministicCorrelationInput[] = [];
  if (findings.length < 2) return correlations;

  // 1. Transport + Header + Cookie Hardening Chain
  const transportAndCookieIds = findings
    .filter((f) => {
      const t = `${f.title} ${f.category}`.toLowerCase();
      return (
        t.includes('unencrypted http') ||
        t.includes('hsts') ||
        t.includes('cookie') ||
        t.includes('security header') ||
        t.includes('cleartext')
      );
    })
    .map((f) => f.id);

  if (transportAndCookieIds.length >= 2) {
    correlations.push({
      correlation_title: 'Defense-in-Depth Transport & Browser Security Gap',
      relationship_type: 'related_misconfig',
      finding_ids: transportAndCookieIds,
      explanation:
        'Multiple HTTP hardening observations (cleartext transport, missing browser security headers, or unprotected cookie flags) appear together on the target, compounding client-side session exposure if XSS or network interception occurs.',
      remediation_strategy:
        'Enforce HTTPS/TLS with HSTS, configure CSP/X-Frame-Options/X-Content-Type-Options globally in middleware, and mark session cookies HttpOnly, Secure, and SameSite.',
      confidence: 'HIGH',
    });
  }

  // 2. Injection / Input Validation & Error Disclosure Chain
  const inputValidationIds = findings
    .filter((f) => {
      const t = `${f.title} ${f.category} ${f.owasp_code || ''}`.toLowerCase();
      return (
        t.includes('sql') ||
        t.includes('xss') ||
        t.includes('reflection') ||
        t.includes('exception') ||
        t.includes('error') ||
        t.includes('a05:2025')
      );
    })
    .map((f) => f.id);

  if (inputValidationIds.length >= 2) {
    correlations.push({
      correlation_title: 'Input Validation & Verbose Error Handling Correlation',
      relationship_type: 'attack_chain',
      finding_ids: inputValidationIds,
      explanation:
        'Unencoded reflection / SQL syntax error indicators combined with verbose error or stack-trace outputs indicate inconsistent input validation and exception sanitization across routes.',
      remediation_strategy:
        'Adopt parameterized queries across all data layers, apply contextual output encoding on templates, and configure centralized generic 500 error handlers.',
      confidence: 'HIGH',
    });
  }

  // 3. Duplicate / Overlapping Observation Detection across engines (same component + similar category)
  const seenBuckets = new Map<string, number[]>();
  for (const f of findings) {
    const bucketKey = `${f.affected_component.split('?')[0]}::${f.owasp_code || f.category}`;
    const arr = seenBuckets.get(bucketKey) || [];
    arr.push(f.id);
    seenBuckets.set(bucketKey, arr);
  }
  for (const [bucketKey, ids] of seenBuckets.entries()) {
    if (ids.length >= 2) {
      correlations.push({
        correlation_title: `Overlapping Observations on ${bucketKey.split('::')[0]}`,
        relationship_type: 'duplicate_indicator',
        finding_ids: ids,
        explanation:
          'Multiple scanning engines or probes recorded related observations on the same component/category. Individual evidence records are preserved for audit traceability.',
        remediation_strategy:
          'Address the shared underlying root cause on this component and verify all linked findings resolve together upon rescan.',
        confidence: 'MEDIUM',
      });
    }
  }

  return correlations;
}

export function persistFindingCorrelations(
  scanId: number,
  correlations: DeterministicCorrelationInput[]
): void {
  const now = new Date().toISOString();
  db.prepare('DELETE FROM finding_correlations WHERE scan_id = ?').run(scanId);
  const insert = db.prepare(`
    INSERT INTO finding_correlations (scan_id, correlation_title, relationship_type, finding_ids_json, explanation, remediation_strategy, confidence, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const tx = db.transaction(() => {
    for (const c of correlations) {
      insert.run(
        scanId,
        c.correlation_title,
        c.relationship_type,
        JSON.stringify(c.finding_ids),
        c.explanation,
        c.remediation_strategy,
        c.confidence,
        now
      );
    }
  });
  tx();
}
