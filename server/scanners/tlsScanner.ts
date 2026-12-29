import tls from 'node:tls';
import type { ScannerFindingInput, ScannerModuleResult } from '../types.ts';

async function probeTlsProtocolVersion(
  host: string,
  port: number,
  version: 'TLSv1.3' | 'TLSv1.2' | 'TLSv1.1' | 'TLSv1',
  externalSignal?: AbortSignal
): Promise<boolean> {
  if (externalSignal?.aborted) return false;
  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | null = null;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      externalSignal?.removeEventListener('abort', onAbort);
      if (!ok && socket) socket.destroy();
      resolve(ok);
    };
    const onAbort = () => done(false);
    externalSignal?.addEventListener('abort', onAbort, { once: true });

    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: host,
          rejectUnauthorized: false,
          minVersion: version,
          maxVersion: version,
          timeout: 2000,
        },
        () => {
          socket?.end();
          done(true);
        }
      );
      socket.on('timeout', () => done(false));
      socket.on('error', () => done(false));
    } catch {
      done(false);
    }
  });
}

export async function runTlsScan(baseUrl: string, externalSignal?: AbortSignal): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const url = new URL(baseUrl);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const isHttps = url.protocol === 'https:';
  const port = url.port ? Number(url.port) : 443;

  if (!isHttps) {
    return {
      target: baseUrl,
      scan_type: 'SSL_TLS_ANALYSIS',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'Node.js TLS Socket Inspector',
      metadata: {
        https_configured: false,
        supported_versions: [],
        note: 'Target URL uses plain HTTP; TLS handshake skipped unless HTTPS is configured.',
      },
      findings: [
        {
          title: 'HTTPS Not Configured on Registered Target URL',
          category: 'Cryptographic Failures',
          owasp_code: 'A02:2021',
          scanner_module: 'TLS_ANALYZER',
          severity: 'MEDIUM',
          confidence: 'HIGH',
          verification_status: 'OBSERVED',
          observation_status: 'CONFIRMED_OBSERVATION',
          cvss_score: null,
          cvss_vector: null,
          affected_component: baseUrl,
          evidence: `Target scheme is "${url.protocol}" on port ${url.port || 80}. No TLS certificate is presented on this endpoint.`,
          impact: 'Communications lack transport-layer encryption and server identity authentication.',
          remediation: 'Provision a valid X.509 certificate and serve the application exclusively over HTTPS (TLS 1.2 or TLS 1.3).',
          limitations: 'Did not probe alternative ports for undocumented TLS listeners.',
        },
      ],
    };
  }

  const primaryCheck = await new Promise<{
    ok: boolean;
    error?: string;
    protocol?: string | null;
    cipher?: string | null;
    authorized?: boolean;
    authError?: string | null;
    cert?: tls.DetailedPeerCertificate;
  }>((resolve) => {
    let settled = false;
    const settle = (val: {
      ok: boolean;
      error?: string;
      protocol?: string | null;
      cipher?: string | null;
      authorized?: boolean;
      authError?: string | null;
      cert?: tls.DetailedPeerCertificate;
    }) => {
      if (settled) return;
      settled = true;
      externalSignal?.removeEventListener('abort', onAbort);
      resolve(val);
    };
    const onAbort = () => {
      socket.destroy();
      settle({ ok: false, error: 'TLS inspection aborted by cancellation or timeout.' });
    };
    externalSignal?.addEventListener('abort', onAbort, { once: true });

    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authError = socket.authorizationError ? String(socket.authorizationError) : null;
        socket.end();
        settle({
          ok: true,
          protocol,
          cipher: cipher?.name || null,
          authorized,
          authError,
          cert,
        });
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      settle({ ok: false, error: `TLS connection to ${host}:${port} timed out after 4500ms (certificate status NOT_TESTED).` });
    });

    socket.on('error', (err) => {
      socket.destroy();
      settle({ ok: false, error: `TLS connection failed: ${err.message}` });
    });
  });

  // Never claim a certificate is invalid merely because of a network timeout!
  if (!primaryCheck.ok) {
    return {
      target: baseUrl,
      scan_type: 'SSL_TLS_ANALYSIS',
      timestamp,
      status: 'failed',
      duration_ms: Date.now() - started,
      tool_used: 'Node.js TLS Socket Inspector',
      error: primaryCheck.error,
      metadata: { https_configured: true, connection_error: primaryCheck.error },
      findings: [],
    };
  }

  // Safely probe TLS version support (TLSv1.3, TLSv1.2, TLSv1.1, TLSv1)
  const [supports13, supports12, supports11, supports10] = await Promise.all([
    probeTlsProtocolVersion(host, port, 'TLSv1.3', externalSignal),
    probeTlsProtocolVersion(host, port, 'TLSv1.2', externalSignal),
    probeTlsProtocolVersion(host, port, 'TLSv1.1', externalSignal),
    probeTlsProtocolVersion(host, port, 'TLSv1', externalSignal),
  ]);

  const supportedVersions: string[] = [];
  if (supports13) supportedVersions.push('TLSv1.3');
  if (supports12) supportedVersions.push('TLSv1.2');
  if (supports11) supportedVersions.push('TLSv1.1');
  if (supports10) supportedVersions.push('TLSv1');

  const findings: ScannerFindingInput[] = [];
  const cert = primaryCheck.cert;
  const hasCert = cert && Object.keys(cert).length > 0;

  if (!hasCert) {
    findings.push({
      title: 'No Peer X.509 Certificate Presented During TLS Handshake',
      category: 'Cryptographic Failures',
      owasp_code: 'A02:2021',
      scanner_module: 'TLS_ANALYZER',
      severity: 'HIGH',
      confidence: 'HIGH',
      verification_status: 'CONFIRMED',
      observation_status: 'CONFIRMED_OBSERVATION',
      cvss_score: null,
      cvss_vector: null,
      affected_component: `${host}:${port}`,
      evidence: `TLS socket connected using ${primaryCheck.protocol || 'unknown protocol'} but getPeerCertificate() returned empty.`,
      impact: 'Clients cannot verify server identity.',
      remediation: 'Configure a valid leaf and intermediate certificate chain on the TLS server.',
      limitations: 'Single handshake check using system CA trust store.',
    });
  } else {
    const validFrom = new Date(cert.valid_from);
    const validTo = new Date(cert.valid_to);
    const now = Date.now();
    const daysRemaining = Math.floor((validTo.getTime() - now) / (1000 * 60 * 60 * 24));
    const issuerCn = cert.issuer?.CN || cert.issuer?.O || 'Unknown Issuer';
    const subjectCn = cert.subject?.CN || 'Unknown Subject';

    let hostnameErr: Error | undefined;
    try {
      hostnameErr = tls.checkServerIdentity(host, cert);
    } catch (e) {
      hostnameErr = e instanceof Error ? e : new Error('Hostname mismatch');
    }

    if (validTo.getTime() < now) {
      findings.push({
        title: 'Expired TLS/SSL Certificate',
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'TLS_ANALYZER',
        severity: 'HIGH',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: 7.4,
        cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
        affected_component: `${host}:${port}`,
        evidence: `Certificate subject "${subjectCn}" issued by "${issuerCn}" expired on ${cert.valid_to} (${Math.abs(daysRemaining)} days ago).`,
        impact: 'Modern clients reject expired certificates or display critical security warnings, breaking trust verification.',
        remediation: 'Renew and deploy a valid X.509 certificate immediately (e.g., via automated ACME renewal).',
        limitations: 'Checked leaf certificate validity against server system clock.',
      });
    } else if (daysRemaining <= 30) {
      findings.push({
        title: `TLS Certificate Expiring Soon (${daysRemaining} Days Remaining)`,
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'TLS_ANALYZER',
        severity: 'LOW',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${host}:${port}`,
        evidence: `Certificate "${subjectCn}" expires on ${cert.valid_to} (${daysRemaining} days left).`,
        impact: 'Upcoming certificate expiration may cause service outages or trust errors.',
        remediation: 'Renew the TLS certificate before expiration and automate renewal.',
        limitations: 'Evaluated leaf certificate expiration date only.',
      });
    }

    if (hostnameErr) {
      findings.push({
        title: 'TLS Certificate Hostname Mismatch',
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'TLS_ANALYZER',
        severity: 'HIGH',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${host}:${port}`,
        evidence: `tls.checkServerIdentity failed for "${host}": ${hostnameErr.message}. Subject CN: ${subjectCn}, SAN: ${cert.subjectaltname || 'none'}.`,
        impact: 'Clients verifying hostnames will reject the connection or warn users of potential interception.',
        remediation: 'Issue a certificate whose Subject Alternative Name (SAN) explicitly includes the target hostname.',
        limitations: 'Tested SNI with the primary registered hostname.',
      });
    }

    if (!primaryCheck.authorized && primaryCheck.authError) {
      findings.push({
        title: `TLS Certificate Chain Trust Issue (${primaryCheck.authError})`,
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'TLS_ANALYZER',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        verification_status: 'OBSERVED',
        observation_status: 'POTENTIAL_FINDING',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${host}:${port}`,
        evidence: `TLS verification flagged "${primaryCheck.authError}". Issuer: ${issuerCn}, Subject: ${subjectCn}.`,
        impact: 'Self-signed or incomplete certificate chains cannot be verified by standard client trust stores.',
        remediation: 'Install full intermediate certificates from a trusted CA (or distribute private CA root in internal labs).',
        limitations: 'Evaluated against the Node.js host CA trust store.',
      });
    }

    if (supports10 || supports11) {
      const legacy = [supports10 ? 'TLSv1.0' : null, supports11 ? 'TLSv1.1' : null].filter(Boolean).join(', ');
      findings.push({
        title: `Deprecated TLS Protocol Version Supported (${legacy})`,
        category: 'Cryptographic Failures',
        owasp_code: 'A02:2021',
        scanner_module: 'TLS_ANALYZER',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        verification_status: 'CONFIRMED',
        observation_status: 'CONFIRMED_OBSERVATION',
        cvss_score: null,
        cvss_vector: null,
        affected_component: `${host}:${port}`,
        evidence: `Handshake succeeded when constrained to ${legacy}. Supported protocols detected: ${supportedVersions.join(', ')}.`,
        impact: 'TLS 1.0 and 1.1 are deprecated by RFC 8996 due to legacy cryptographic weaknesses.',
        remediation: 'Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.',
        limitations: 'OpenSSL build on host may restrict TLS 1.0/1.1 probing depending on system security level.',
      });
    }

    findings.push({
      title: `TLS Configuration Observed (${primaryCheck.protocol || 'TLS'}, ${daysRemaining}d validity)`,
      category: 'Cryptographic Posture',
      owasp_code: 'A02:2021',
      scanner_module: 'TLS_ANALYZER',
      severity: 'INFO',
      confidence: 'HIGH',
      verification_status: 'OBSERVED',
      observation_status: 'INFORMATIONAL',
      cvss_score: null,
      cvss_vector: null,
      affected_component: `${host}:${port}`,
      evidence: `Negotiated: ${primaryCheck.protocol}, Cipher: ${primaryCheck.cipher || 'unknown'}, Supported: ${supportedVersions.join(', ') || 'Default'}, Subject: ${subjectCn}, Issuer: ${issuerCn}, Valid: ${validFrom.toISOString()} to ${validTo.toISOString()}, Authorized: ${primaryCheck.authorized}.`,
      impact: 'Informational record of active TLS protocol, supported versions, cipher suite, and certificate metadata.',
      remediation: 'Continue monitoring certificate expiration and prefer TLS 1.3 with AEAD cipher suites.',
      limitations: 'Standard TLS handshake inspection; does not perform full cipher-suite brute enumeration.',
    });
  }

  return {
    target: baseUrl,
    scan_type: 'SSL_TLS_ANALYSIS',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'Node.js TLS Socket & Protocol Inspector',
    metadata: {
      https_configured: true,
      protocol: primaryCheck.protocol,
      supported_versions: supportedVersions,
      cipher: primaryCheck.cipher,
      authorized: primaryCheck.authorized,
      authorization_error: primaryCheck.authError,
      subject: cert?.subject || null,
      issuer: cert?.issuer || null,
      valid_from: cert?.valid_from || null,
      valid_to: cert?.valid_to || null,
    },
    findings,
  };
}
