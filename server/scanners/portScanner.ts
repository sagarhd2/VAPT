import { execFile } from 'node:child_process';
import net from 'node:net';
import { promisify } from 'node:util';
import { evaluateComponentIntelligence } from '../cveIntelligence.ts';
import { isBlockedIp, resolveDnsWithTimeout } from '../security.ts';
import type { PortScanOptions, ScannerFindingInput, ScannerModuleResult, ServiceIdentification } from '../types.ts';
import { identifyServiceForPort } from './serviceIdentifier.ts';

const execFileAsync = promisify(execFile);

const DEFAULT_COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3000, 3306, 5432, 6379, 8000, 8080, 8443];
const MAX_PORTS_PER_SCAN = 64;

export interface PortScanObservation {
  port: number;
  state: 'OPEN' | 'CLOSED' | 'FILTERED';
  banner: string | null;
  latency_ms: number;
}

export function resolveSafePortList(baseUrl: string, options?: PortScanOptions): number[] {
  const portSet = new Set<number>();

  if (options?.ports && Array.isArray(options.ports) && options.ports.length > 0) {
    for (const p of options.ports) {
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        portSet.add(p);
      }
      if (portSet.size >= MAX_PORTS_PER_SCAN) break;
    }
  } else if (
    typeof options?.portStart === 'number' &&
    typeof options?.portEnd === 'number' &&
    Number.isInteger(options.portStart) &&
    Number.isInteger(options.portEnd) &&
    options.portStart >= 1 &&
    options.portEnd <= 65535 &&
    options.portStart <= options.portEnd
  ) {
    const count = Math.min(options.portEnd - options.portStart + 1, MAX_PORTS_PER_SCAN);
    for (let p = options.portStart; p < options.portStart + count; p++) {
      portSet.add(p);
    }
  } else {
    for (const p of DEFAULT_COMMON_PORTS) portSet.add(p);
    try {
      const urlPortStr = new URL(baseUrl).port;
      if (urlPortStr) {
        const customPort = Number(urlPortStr);
        if (Number.isInteger(customPort) && customPort >= 1 && customPort <= 65535) {
          portSet.add(customPort);
        }
      }
    } catch {
      // Ignore URL parse error
    }
  }

  return Array.from(portSet).sort((a, b) => a - b).slice(0, MAX_PORTS_PER_SCAN);
}

async function isNmapInstalled(): Promise<boolean> {
  try {
    await execFileAsync('nmap', ['--version'], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

async function tryNmapScan(
  host: string,
  ports: number[],
  timeoutMs: number
): Promise<{ services: ServiceIdentification[]; rawNote: string } | null> {
  try {
    const portArg = ports.join(',');
    const { stdout } = await execFileAsync(
      'nmap',
      ['-sT', '-Pn', '-p', portArg, '--host-timeout', `${Math.max(10, Math.ceil((ports.length * timeoutMs) / 1000))}s`, '-oG', '-', host],
      { timeout: 20000 }
    );

    const services: ServiceIdentification[] = [];
    for (const line of stdout.split('\n')) {
      if (!line.includes('Ports:')) continue;
      const portsPart = line.split('Ports:')[1]?.split('Ignored State:')[0] || '';
      for (const token of portsPart.split(',')) {
        const parts = token.trim().split('/');
        const portNum = Number(parts[0]);
        const stateRaw = (parts[1] || '').toLowerCase();
        const svcName = parts[4] || null;
        const versionInfo = parts[6] || null;
        if (!Number.isInteger(portNum)) continue;
        const state: 'OPEN' | 'CLOSED' | 'FILTERED' =
          stateRaw === 'open' ? 'OPEN' : stateRaw === 'filtered' ? 'FILTERED' : 'CLOSED';
        services.push(identifyServiceForPort(portNum, state, versionInfo, 0, svcName, versionInfo));
      }
    }

    if (services.length > 0) {
      return { services, rawNote: 'Executed via Nmap TCP connect (-sT).' };
    }
    return null;
  } catch {
    return null;
  }
}

function probeTcpPort(host: string, port: number, timeoutMs: number, signal?: AbortSignal): Promise<PortScanObservation> {
  const start = Date.now();
  if (signal?.aborted) {
    return Promise.resolve({ port, state: 'FILTERED', banner: null, latency_ms: 0 });
  }

  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let banner: string | null = null;
    let bannerTimer: NodeJS.Timeout | undefined;

    const finish = (state: 'OPEN' | 'CLOSED' | 'FILTERED') => {
      if (settled) return;
      settled = true;
      if (bannerTimer) clearTimeout(bannerTimer);
      signal?.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve({
        port,
        state,
        banner,
        latency_ms: Date.now() - start,
      });
    };

    const onAbort = () => finish('FILTERED');
    signal?.addEventListener('abort', onAbort, { once: true });

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      // Wait briefly (250ms) for any passive greeting banner without sending intrusive payloads
      bannerTimer = setTimeout(() => {
        finish('OPEN');
      }, 250);
    });

    socket.on('data', (chunk) => {
      const text = chunk.toString('utf8').replace(/[\r\n\t]+/g, ' ').trim();
      if (text) {
        banner = text.slice(0, 160);
      }
      finish('OPEN');
    });

    socket.on('timeout', () => {
      finish('FILTERED');
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNREFUSED') {
        finish('CLOSED');
      } else {
        finish('FILTERED');
      }
    });

    socket.connect(port, host);
  });
}

export async function runPortScan(
  host: string,
  baseUrl: string,
  options?: PortScanOptions & { signal?: AbortSignal }
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const timeoutMs = Math.min(Math.max(options?.timeoutMs ?? 1200, 300), 3000);
  const portsToScan = resolveSafePortList(baseUrl, options);
  const signal = options?.signal;

  if (signal?.aborted) {
    return {
      target: host,
      scan_type: 'TCP_PORT_SCAN',
      timestamp,
      status: 'failed',
      duration_ms: 0,
      tool_used: 'Node.js TCP Connect Socket Scanner',
      error: 'Port scan aborted by cancellation or timeout',
      findings: [],
    };
  }

  // Explicit DNS resolution & SSRF check before opening TCP sockets
  let resolvedAddress = host;
  if (!net.isIP(host)) {
    try {
      const records = await resolveDnsWithTimeout(host, 3000);
      const blocked = records.find((r) => isBlockedIp(r.address));
      if (blocked) {
        return {
          target: host,
          scan_type: 'TCP_PORT_SCAN',
          timestamp,
          status: 'failed',
          duration_ms: Date.now() - started,
          tool_used: 'Node.js TCP Connect Socket Scanner',
          error: `DNS resolution for "${host}" returned blocked IP address ${blocked.address}.`,
          findings: [],
        };
      }
      resolvedAddress = records[0]?.address || host;
    } catch (err) {
      return {
        target: host,
        scan_type: 'TCP_PORT_SCAN',
        timestamp,
        status: 'failed',
        duration_ms: Date.now() - started,
        tool_used: 'Node.js TCP Connect Socket Scanner',
        error: `DNS resolution failed for "${host}": ${err instanceof Error ? err.message : 'Unresolvable host'}`,
        findings: [],
      };
    }
  }

  let services: ServiceIdentification[] = [];
  let toolUsed = 'Node.js TCP Connect Socket Scanner (Fallback)';

  if (!signal?.aborted && (await isNmapInstalled())) {
    const nmapRes = await tryNmapScan(resolvedAddress, portsToScan, timeoutMs);
    if (nmapRes) {
      services = nmapRes.services;
      toolUsed = 'Nmap (-sT TCP Connect)';
    }
  }

  if (services.length === 0) {
    // Controlled concurrency of 6 probes at a time
    const observations: PortScanObservation[] = [];
    const batchSize = 6;
    for (let i = 0; i < portsToScan.length; i += batchSize) {
      if (signal?.aborted) break;
      const batch = portsToScan.slice(i, i + batchSize);
      const batchRes = await Promise.all(batch.map((p) => probeTcpPort(resolvedAddress, p, timeoutMs, signal)));
      observations.push(...batchRes);
    }

    services = observations.map((obs) =>
      identifyServiceForPort(obs.port, obs.state, obs.banner, obs.latency_ms)
    );
  }

  const openServices = services.filter((s) => s.state === 'OPEN');
  const closedCount = services.filter((s) => s.state === 'CLOSED').length;
  const filteredCount = services.filter((s) => s.state === 'FILTERED').length;

  const findings: ScannerFindingInput[] = [];

  for (const svc of openServices) {
    const isSensitiveDbPort = [3306, 5432, 6379, 445].includes(svc.port);
    const isCleartextAdminPort = [21, 23].includes(svc.port);
    const bannerConfirmed = svc.identification_source === 'banner_match';
    const idMethodNote = bannerConfirmed
      ? `Service identified via passive banner match: ${svc.identified_service}${svc.version ? ` (${svc.version})` : ''}.`
      : `Port-based heuristic suggests ${svc.identified_service} (not confirmed by passive banner).`;

    if (bannerConfirmed && isCleartextAdminPort) {
      findings.push({
        title: `Cleartext Management/Transfer Service Exposed: ${svc.identified_service} on TCP/${svc.port}`,
        category: 'Network Security & Service Exposure',
        owasp_code: 'A04:2025',
        scanner_module: 'PORT_SCANNER',
        severity: 'HIGH',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        detection_status: 'CONFIRMED',
        phase6_status: 'CONFIRMED',
        cwe_id: 'CWE-319',
        cvss_score: 7.5,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        affected_component: `${host}:${svc.port}`,
        asset_id: `${host}:${svc.port}`,
        technical_description: `Banner-confirmed cleartext protocol service (${svc.identified_service}) is reachable on TCP/${svc.port}. Credentials and session data transmitted over this service lack transport encryption.`,
        evidence: `TCP connect succeeded in ${svc.latency_ms}ms on ${host}:${svc.port} (${resolvedAddress}). Banner: "${svc.banner}"`,
        impact: 'Authentication credentials and sensitive operational payloads transmitted over cleartext protocols are exposed to passive network interception.',
        remediation: `Disable ${svc.identified_service} on TCP/${svc.port} and migrate to encrypted alternatives (SSH/SFTP/FTPS) restricted to trusted management networks.`,
        limitations: 'Passive greeting banner inspection only; did not attempt authentication.',
      });
    } else if (bannerConfirmed && isSensitiveDbPort) {
      findings.push({
        title: `Network-Exposed Internal Data/Cache Service: ${svc.identified_service} on TCP/${svc.port}`,
        category: 'Network Security & Service Exposure',
        owasp_code: 'A02:2025',
        scanner_module: 'PORT_SCANNER',
        severity: 'HIGH',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        detection_status: 'CONFIRMED',
        phase6_status: 'CONFIRMED',
        cwe_id: 'CWE-284',
        cvss_score: 7.5,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        affected_component: `${host}:${svc.port}`,
        asset_id: `${host}:${svc.port}`,
        technical_description: `Internal data store service (${svc.identified_service}) responded with an identifiable network banner on TCP/${svc.port}.`,
        evidence: `TCP connect succeeded on ${host}:${svc.port} (${resolvedAddress}) in ${svc.latency_ms}ms. ${idMethodNote} Banner: "${svc.banner}"`,
        impact: 'Exposing database or cache listeners outside private application subnets increases brute-force, credential-stuffing, and service-vulnerability risk.',
        remediation: 'Bind database/cache listeners to localhost or private VPC interfaces and enforce strict security group / firewall ACLs.',
        limitations: 'Verified TCP reachability and passive service banner only; authentication posture was not brute-forced.',
      });
    } else {
      findings.push({
        title: `Open TCP Port ${svc.port} (${svc.identified_service})`,
        category: 'Network Exposure & Port Discovery',
        scanner_module: 'PORT_SCANNER',
        severity: isCleartextAdminPort || isSensitiveDbPort ? 'LOW' : 'INFO',
        confidence: bannerConfirmed ? 'HIGH' : 'MEDIUM',
        verification_status: 'OBSERVED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cwe_id: 'CWE-284',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${host}:${svc.port}`,
        asset_id: `${host}:${svc.port}`,
        evidence: `TCP connect succeeded in ${svc.latency_ms}ms on ${host}:${svc.port} (resolved ${resolvedAddress}). ${idMethodNote}${svc.banner ? ` Passive banner: "${svc.banner}"` : ' No passive banner sent on connect.'}`,
        impact: isSensitiveDbPort
          ? 'Database or internal file-sharing port responded to TCP connection. Exposure should be restricted to authorized internal networks if not intentionally public.'
          : 'Service is listening on this TCP port. An open port alone is not a vulnerability, though unnecessary exposed services increase attack surface.',
        remediation: isSensitiveDbPort
          ? 'Restrict access via host firewall or security group rules so database/internal services are never reachable from untrusted interfaces.'
          : 'Confirm this port is intentionally exposed for business operations and ensure the underlying service is patched and authenticated.',
        limitations: `TCP connect probe checked ${portsToScan.length} ports (max ${MAX_PORTS_PER_SCAN}) with ${timeoutMs}ms timeout. Port-heuristic labels are NOT proof of running software when no banner is received.`,
      });
    }

    // Correlate passive service banner versions against CVE & EOL catalog (strictly never CONFIRMED on banner alone)
    if (bannerConfirmed && svc.version) {
      const intel = evaluateComponentIntelligence({
        product: svc.identified_service,
        version: svc.version,
        evidenceSource: 'service_banner',
        corroborated: false,
      });

      for (const advMatch of intel.applicableAdvisories) {
        findings.push({
          title: `${advMatch.advisory.title} on TCP/${svc.port}`,
          category: 'Network Software & CVE Intelligence',
          owasp_code: advMatch.advisory.owaspCode,
          scanner_module: 'PORT_SCANNER',
          severity: advMatch.advisory.severity,
          confidence: advMatch.confidence,
          verification_status: 'SUSPECTED',
          detection_status: 'POTENTIAL',
          phase6_status: advMatch.phase6Status,
          cve_id: advMatch.advisory.cveId,
          cwe_id: advMatch.advisory.cweId,
          cpe_uri: advMatch.cpeUri,
          cvss_score: advMatch.advisory.cvssV31Score,
          cvss_vector: advMatch.advisory.cvssV31Vector,
          cvss_v4_score: advMatch.advisory.cvssV40Score,
          cvss_v4_vector: advMatch.advisory.cvssV40Vector,
          kev_listed: advMatch.advisory.kevListed,
          kev_notes: advMatch.advisory.kevNotes,
          affected_component: `${host}:${svc.port}`,
          asset_id: `${host}:${svc.port}`,
          technical_description: `${advMatch.advisory.summary} (${advMatch.applicabilityReason})`,
          evidence: `Passive service banner on ${host}:${svc.port} reported "${svc.banner}" (parsed ${svc.identified_service} ${svc.version}). Matched CPE ${advMatch.cpeUri}.`,
          impact: `${advMatch.advisory.summary} Preconditions: ${advMatch.advisory.preconditions}`,
          remediation: advMatch.advisory.remediation,
          limitations: advMatch.manualVerificationNotes,
          references: advMatch.advisory.references,
        });
      }

      if (intel.eolEvaluation) {
        const eol = intel.eolEvaluation;
        findings.push({
          title: `End-of-Life Network Service Detected: ${eol.rule.product} ${eol.detectedVersion} on TCP/${svc.port}`,
          category: 'Network Software & CVE Intelligence',
          owasp_code: eol.rule.owaspCode,
          scanner_module: 'PORT_SCANNER',
          severity: eol.rule.severity,
          confidence: 'MEDIUM',
          verification_status: 'SUSPECTED',
          detection_status: 'POTENTIAL',
          phase6_status: 'UNVERIFIED',
          cwe_id: eol.rule.cweId,
          cpe_uri: eol.cpeUri,
          cvss_score: eol.rule.cvssV31Score,
          cvss_vector: eol.rule.cvssV31Vector,
          cvss_v4_score: eol.rule.cvssV40Score,
          cvss_v4_vector: eol.rule.cvssV40Vector,
          affected_component: `${host}:${svc.port}`,
          asset_id: `${host}:${svc.port}`,
          technical_description: eol.reason,
          evidence: `Banner on ${host}:${svc.port}: "${svc.banner}".`,
          impact: 'Running an End-of-Life network service leaves the exposed port without upstream security updates.',
          remediation: eol.rule.remediation,
          limitations: 'Passive banner match only; distribution vendor security backports must be verified internally.',
          references: [eol.rule.referenceUrl],
        });
      }
    }
  }

  if (openServices.length === 0) {
    findings.push({
      title: 'No Probed TCP Ports Responded Open',
      category: 'Network Exposure & Port Discovery',
      scanner_module: 'PORT_SCANNER',
      severity: 'INFO',
      confidence: 'MEDIUM',
      verification_status: 'OBSERVED',
      observation_status: 'INFORMATIONAL',
      cvss_score: null,
      cvss_vector: null,
      affected_component: host,
      asset_id: host,
      evidence: `Probed ${services.length} TCP ports on ${host} (${resolvedAddress}): 0 open, ${closedCount} closed (ECONNREFUSED), ${filteredCount} filtered/timed out (${timeoutMs}ms timeout).`,
      impact: 'None of the probed TCP ports accepted a connection within the configured timeout.',
      remediation: 'No action required unless expected services were unreachable due to firewall filtering.',
      limitations: `Only probed ports [${portsToScan.join(', ')}]; UDP and non-probed TCP ports were not tested.`,
    });
  }

  return {
    target: host,
    scan_type: 'TCP_PORT_SCAN',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: toolUsed,
    metadata: {
      resolved_ip: resolvedAddress,
      dns_resolved: true,
      host_reachable: openServices.length > 0 || closedCount > 0,
      timeout_ms: timeoutMs,
      ports_probed: portsToScan,
      open_count: openServices.length,
      closed_count: closedCount,
      filtered_count: filteredCount,
      services,
    },
    findings,
  };
}
