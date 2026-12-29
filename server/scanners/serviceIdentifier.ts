import type { Confidence, ServiceIdentification } from '../types.ts';

const PORT_SERVICE_MAP: Record<number, string> = {
  21: 'FTP',
  22: 'SSH',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  3000: 'HTTP',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8000: 'HTTP',
  8080: 'HTTP',
  8443: 'HTTPS',
};

interface BannerRule {
  service: string;
  pattern: RegExp;
  versionPattern?: RegExp;
}

const BANNER_RULES: BannerRule[] = [
  {
    service: 'SSH',
    pattern: /^SSH-\d+\.\d+-/i,
    versionPattern: /^SSH-\d+\.\d+-([^\s]+)/i,
  },
  {
    service: 'FTP',
    pattern: /^220[\s-].*(ftp|vsftpd|proftpd|pure-ftpd|filezilla)/i,
    versionPattern: /(?:vsftpd|ProFTPD|Pure-FTPd|FileZilla Server)\s+([\d.a-zA-Z-]+)/i,
  },
  {
    service: 'SMTP',
    pattern: /^220[\s-].*(smtp|esmtp|postfix|exim|sendmail)/i,
    versionPattern: /(?:Postfix|Exim|Sendmail)\s+([\d.]+)/i,
  },
  {
    service: 'HTTP',
    pattern: /^HTTP\/\d\.\d\s+\d{3}/i,
    versionPattern: /Server:\s*([^\r\n]+)/i,
  },
  {
    service: 'Redis',
    pattern: /^(\+PONG|-ERR\s|[$*:]\d+)/i,
  },
  {
    service: 'MySQL',
    pattern: /mysql|mariadb/i,
    versionPattern: /([\d]+\.[\d]+\.[\d]+(?:-[a-zA-Z0-9]+)?)/,
  },
  {
    service: 'PostgreSQL',
    pattern: /postgresql|FATAL:\s+invalid/i,
  },
];

export function identifyServiceForPort(
  port: number,
  state: 'OPEN' | 'CLOSED' | 'FILTERED',
  banner: string | null,
  latencyMs: number,
  nmapService?: string | null,
  nmapVersion?: string | null
): ServiceIdentification {
  if (state !== 'OPEN') {
    return {
      port,
      state,
      protocol: 'tcp',
      identified_service: PORT_SERVICE_MAP[port] ? `Expected (${PORT_SERVICE_MAP[port]})` : 'Unprobed',
      identification_source: 'unidentified',
      confidence: 'LOW',
      banner: null,
      version: null,
      latency_ms: latencyMs,
    };
  }

  // 1. If Nmap reported a confirmed service probe
  if (nmapService && nmapService !== 'unknown') {
    return {
      port,
      state,
      protocol: 'tcp',
      identified_service: nmapService.toUpperCase(),
      identification_source: 'banner_match',
      confidence: nmapVersion ? 'HIGH' : 'MEDIUM',
      banner,
      version: nmapVersion || null,
      latency_ms: latencyMs,
    };
  }

  // 2. Match against passive TCP greeting banner if received
  if (banner) {
    for (const rule of BANNER_RULES) {
      if (rule.pattern.test(banner)) {
        const verMatch = rule.versionPattern ? banner.match(rule.versionPattern) : null;
        return {
          port,
          state,
          protocol: 'tcp',
          identified_service: rule.service,
          identification_source: 'banner_match',
          confidence: 'HIGH',
          banner,
          version: verMatch?.[1] || null,
          latency_ms: latencyMs,
        };
      }
    }
  }

  // 3. Port-based heuristic ONLY (explicitly distinguished from banner-confirmed identification)
  const heuristic = PORT_SERVICE_MAP[port];
  if (heuristic) {
    const confidence: Confidence = 'LOW';
    return {
      port,
      state,
      protocol: 'tcp',
      identified_service: heuristic,
      identification_source: 'port_heuristic',
      confidence,
      banner,
      version: null, // Never guess a version from a port number!
      latency_ms: latencyMs,
    };
  }

  return {
    port,
    state,
    protocol: 'tcp',
    identified_service: 'Unknown TCP Service',
    identification_source: 'unidentified',
    confidence: 'LOW',
    banner,
    version: null,
    latency_ms: latencyMs,
  };
}
