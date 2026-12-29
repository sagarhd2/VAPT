import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { ToolStatus } from '../types.ts';

const execFileAsync = promisify(execFile);

async function probeBinary(cmd: string, args: string[]): Promise<{ available: boolean; version: string | null }> {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, { timeout: 2500 });
    const line = (stdout || stderr || '').split('\n')[0]?.trim() || 'Installed';
    return { available: true, version: line.slice(0, 120) };
  } catch {
    return { available: false, version: null };
  }
}

async function probeZapDaemon(): Promise<{ available: boolean; version: string | null }> {
  const zapUrl = process.env.ZAP_API_URL;
  if (!zapUrl) {
    return { available: false, version: null };
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2000);
    const res = await fetch(`${zapUrl.replace(/\/+$/, '')}/JSON/core/view/version/`, {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const data = (await res.json()) as { version?: string };
      return { available: true, version: data.version || 'Connected' };
    }
    return { available: false, version: null };
  } catch {
    return { available: false, version: null };
  }
}

export async function detectToolAvailability(): Promise<ToolStatus[]> {
  const [nmap, openssl, zapCli, zapDaemon] = await Promise.all([
    probeBinary('nmap', ['--version']),
    probeBinary('openssl', ['version']),
    probeBinary('zaproxy', ['-version']),
    probeZapDaemon(),
  ]);

  return [
    {
      name: 'Nmap',
      available: nmap.available,
      version: nmap.version,
      fallback: 'Native Node.js TCP Socket Connect Scanner',
      notes: nmap.available
        ? 'Native Nmap binary detected for service version probing.'
        : 'Nmap binary is not installed in this container; using built-in non-blocking TCP socket scanner.',
    },
    {
      name: 'OWASP ZAP',
      available: zapCli.available || zapDaemon.available,
      version: zapDaemon.version || zapCli.version,
      fallback: 'Built-in HTTP, Header, Cookie & Safe OWASP Check Engine',
      notes:
        zapCli.available || zapDaemon.available
          ? 'OWASP ZAP daemon/CLI reachable.'
          : 'OWASP ZAP daemon (ZAP_API_URL) / binary not detected; using built-in safe web & OWASP analyzer.',
    },
    {
      name: 'Node.js TLS Engine',
      available: true,
      version: `Node ${process.version}${openssl.available && openssl.version ? ` (${openssl.version})` : ''}`,
      fallback: 'Built-in',
      notes: 'Inspects X.509 certificate chain, validity dates, hostname match, and TLS cipher negotiation.',
    },
    {
      name: 'Cheerio HTML Parser',
      available: true,
      version: 'Installed',
      fallback: 'Built-in',
      notes: 'Parses HTML DOM, forms, inputs, scripts, and technology metadata.',
    },
  ];
}
