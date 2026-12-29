import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import { db, hashPasswordSync } from './db.ts';
import type { TargetInputType, UserRecord, UserRole } from './types.ts';

export const SESSION_COOKIE_NAME = 'aegis_vapt_session';

export interface AuthenticatedRequest extends Request {
  user?: UserRecord;
  csrfToken?: string;
  sessionId?: string;
}

export function verifyPassword(password: string, storedHash: string, salt: string): boolean {
  const { hash } = hashPasswordSync(password, salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(storedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createSession(userId: number): { sessionId: string; csrfToken: string; expiresAt: string } {
  const sessionId = crypto.randomBytes(32).toString('hex');
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 1000 * 60 * 60 * 12).toISOString(); // 12 hours

  db.prepare(`
    INSERT INTO sessions (id, user_id, csrf_token, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(sessionId, userId, csrfToken, expiresAt, now.toISOString());

  return { sessionId, csrfToken, expiresAt };
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

export function extractSessionId(req: Request): string | null {
  const cookies = parseCookies(req.headers.cookie);
  if (cookies[SESSION_COOKIE_NAME]) {
    return cookies[SESSION_COOKIE_NAME];
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  return null;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const sessionId = extractSessionId(req);
  if (!sessionId) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  const row = db
    .prepare(`
      SELECT s.id as session_id, s.csrf_token, s.expires_at,
             u.id, u.email, u.name, u.role, u.created_at
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ?
    `)
    .get(sessionId) as
    | {
        session_id: string;
        csrf_token: string;
        expires_at: string;
        id: number;
        email: string;
        name: string;
        role: UserRole;
        created_at: string;
      }
    | undefined;

  if (!row) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }

  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
    return res.status(401).json({ error: 'Session expired' });
  }

  req.user = {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    created_at: row.created_at,
  };
  req.csrfToken = row.csrf_token;
  req.sessionId = row.session_id;
  next();
}

export function verifyCsrf(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }
  const headerToken = req.headers['x-csrf-token'];
  if (!req.csrfToken || typeof headerToken !== 'string' || headerToken !== req.csrfToken) {
    return res.status(403).json({ error: 'Invalid or missing CSRF token' });
  }
  next();
}

export function requireRole(allowedRoles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions for this action' });
    }
    next();
  };
}

export function recordAuditLog(userId: number | null, action: string, resource: string, details: string) {
  db.prepare(`
    INSERT INTO audit_logs (user_id, action, resource, details, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(userId, action, resource, details, new Date().toISOString());
}

// Strict SSRF & Target Input Validation
const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
  '100.100.100.200',
]);

export function isBlockedIp(ip: string): boolean {
  if (!net.isIP(ip)) return false;

  // Normalize IPv4-mapped IPv6 addresses
  const normalized = ip.startsWith('::ffff:') ? ip.slice(7) : ip;

  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map(Number);
    const [a, b] = parts;
    // Block 0.0.0.0/8, 169.254.0.0/16 (cloud metadata / link-local), 224.0.0.0/4 (multicast), 255.255.255.255
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a >= 224) return true;
    return false;
  }

  // IPv6 link-local (fe80::/10) or multicast (ff00::/8) or unspecified (::)
  const lower = normalized.toLowerCase();
  if (lower === '::' || lower.startsWith('fe80:') || lower.startsWith('ff')) {
    return true;
  }
  return false;
}

export interface ValidatedTarget {
  target_input: string;
  normalized_host: string;
  target_type: 'url' | 'domain' | 'ip';
  base_url: string;
}

export function parseTargetTypeFromRequest(val: unknown): TargetInputType | null {
  if (typeof val !== 'string') return null;
  const norm = val.trim().toLowerCase();
  if (norm === 'ip' || norm === 'ip address') return 'ip';
  if (norm === 'domain') return 'domain';
  if (norm === 'url') return 'url';
  if (norm === 'local_lab' || norm === 'local lab target' || norm === 'local lab') return 'local_lab';
  return null;
}

export function validateAndNormalizeTarget(rawInput: string, expectedType?: TargetInputType): ValidatedTarget {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error('Target input must be between 1 and 512 characters.');
  }

  if (/[\s<>'"`;|$]/.test(trimmed)) {
    throw new Error('Target contains disallowed whitespace or control characters.');
  }

  let parsedUrl: URL;
  let targetType: 'url' | 'domain' | 'ip' = 'url';

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
    throw new Error('Only HTTP and HTTPS URL schemes are permitted.');
  }

  if (expectedType === 'ip') {
    if (!net.isIP(trimmed)) {
      throw new Error('Invalid IP Address: enter a valid IPv4 or IPv6 address without scheme, port, or path.');
    }
    if (isBlockedIp(trimmed)) {
      throw new Error('Target IP falls in a restricted link-local, metadata, or multicast range.');
    }
    const hostFmt = net.isIPv6(trimmed) ? `[${trimmed}]` : trimmed;
    parsedUrl = new URL(`http://${hostFmt}`);
    targetType = 'ip';
  } else if (expectedType === 'domain') {
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      throw new Error('Domain input must not include http:// or https:// (select URL target type instead).');
    }
    if (net.isIP(trimmed)) {
      throw new Error('IP address supplied when Domain target type was selected (select IP Address target type).');
    }
    if (trimmed.includes('/')) {
      throw new Error('Domain input must not include URL paths (select URL target type instead).');
    }
    const [hostnameOnly, portPart, ...extra] = trimmed.split(':');
    if (extra.length > 0 || (portPart !== undefined && (!/^\d+$/.test(portPart) || Number(portPart) < 1 || Number(portPart) > 65535))) {
      throw new Error('Invalid port specified in domain target.');
    }
    const domainRegex = /^(localhost|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$/;
    if (!domainRegex.test(hostnameOnly)) {
      throw new Error('Invalid domain name format.');
    }
    try {
      parsedUrl = new URL(`http://${trimmed}`);
    } catch {
      throw new Error('Invalid host or port format.');
    }
    targetType = 'domain';
  } else if (expectedType === 'url') {
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
      throw new Error('URL target must begin with http:// or https://.');
    }
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      throw new Error('Invalid URL format.');
    }
    targetType = 'url';
  } else if (expectedType === 'local_lab') {
    const candidate = trimmed.startsWith('http://') || trimmed.startsWith('https://') ? trimmed : `http://${trimmed}`;
    try {
      parsedUrl = new URL(candidate);
    } catch {
      throw new Error('Invalid Local Lab target format.');
    }
    const h = parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (h !== '127.0.0.1' && h !== 'localhost' && h !== '::1') {
      throw new Error('Local Lab Target must point to a local loopback lab endpoint (127.0.0.1 or localhost).');
    }
    targetType = trimmed.startsWith('http://') || trimmed.startsWith('https://') ? 'url' : net.isIP(h) ? 'ip' : 'domain';
  } else if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      throw new Error('Invalid URL format.');
    }
    targetType = 'url';
  } else if (net.isIP(trimmed)) {
    if (isBlockedIp(trimmed)) {
      throw new Error('Target IP falls in a restricted link-local, metadata, or multicast range.');
    }
    const hostFmt = net.isIPv6(trimmed) ? `[${trimmed}]` : trimmed;
    parsedUrl = new URL(`http://${hostFmt}`);
    targetType = 'ip';
  } else {
    // Domain / host:port validation (no scheme or path slashes allowed without scheme)
    if (trimmed.includes('/')) {
      throw new Error('Include http:// or https:// when specifying a URL path.');
    }
    const hostnameOnly = trimmed.split(':')[0];
    const domainRegex = /^(localhost|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$/;
    if (!domainRegex.test(hostnameOnly)) {
      throw new Error('Invalid domain, IP, or HTTP(S) URL format.');
    }
    try {
      parsedUrl = new URL(`http://${trimmed}`);
    } catch {
      throw new Error('Invalid host or port format.');
    }
    targetType = 'domain';
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS targets are permitted.');
  }

  if (parsedUrl.username || parsedUrl.password) {
    throw new Error('Embedded credentials in target URL are prohibited.');
  }

  const hostname = parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (BLOCKED_HOSTNAMES.has(hostname) || isBlockedIp(hostname)) {
    throw new Error('Target hostname or IP is blocked by SSRF policy.');
  }

  // Strip trailing slash from base path unless root
  const cleanPath = parsedUrl.pathname === '/' ? '' : parsedUrl.pathname.replace(/\/+$/, '');
  const base_url = `${parsedUrl.protocol}//${parsedUrl.host}${cleanPath}`;

  return {
    target_input: trimmed,
    normalized_host: hostname,
    target_type: targetType,
    base_url,
  };
}

export async function resolveDnsWithTimeout(host: string, timeoutMs = 3000) {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      dns.lookup(host, { all: true }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`DNS lookup timed out for ${host} after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function assertSafeOutboundUrl(urlStr: string, allowedHost?: string): Promise<void> {
  const u = new URL(urlStr);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`Unsafe protocol blocked: ${u.protocol}`);
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const expectedHost = (allowedHost || host).toLowerCase();
  if (host !== expectedHost) {
    throw new Error(`Cross-origin redirect or host mismatch blocked (${host} !== ${expectedHost}).`);
  }
  if (BLOCKED_HOSTNAMES.has(host) || isBlockedIp(host)) {
    throw new Error(`Blocked destination host: ${host}`);
  }
  if (!net.isIP(host) && host !== 'localhost') {
    try {
      const records = await resolveDnsWithTimeout(host, 3000);
      for (const rec of records) {
        if (isBlockedIp(rec.address)) {
          throw new Error(`DNS resolution returned blocked IP ${rec.address}`);
        }
      }
    } catch (err) {
      if (err instanceof Error && (err.message.startsWith('DNS resolution returned blocked IP') || err.message.includes('timed out'))) {
        throw err;
      }
      // Let actual fetch handle unreachable host errors cleanly
    }
  }
}
