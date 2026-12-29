import type { Scan, ScanStageRecord, ServerErrorLog, SystemHealthResponse } from './types';

const SESSION_STORAGE_KEY = 'aegis_vapt_session_token';
const CSRF_STORAGE_KEY = 'aegis_vapt_csrf_token';

function readStorage(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key: string, value: string | null) {
  try {
    if (value) {
      window.sessionStorage.setItem(key, value);
    } else {
      window.sessionStorage.removeItem(key);
    }
  } catch {
    // Ignore storage restrictions in sandboxed contexts
  }
}

let sessionTokenCache: string | null = readStorage(SESSION_STORAGE_KEY);
let csrfTokenCache: string | null = readStorage(CSRF_STORAGE_KEY);
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function setAuthTokens(sessionToken: string | null, csrfToken: string | null) {
  sessionTokenCache = sessionToken;
  csrfTokenCache = csrfToken;
  writeStorage(SESSION_STORAGE_KEY, sessionToken);
  writeStorage(CSRF_STORAGE_KEY, csrfToken);
}

export function setCsrfToken(token: string | null) {
  csrfTokenCache = token;
  writeStorage(CSRF_STORAGE_KEY, token);
}

export function clearAuthTokens() {
  setAuthTokens(null, null);
}

export interface ApiRequestOptions extends RequestInit {
  timeoutMs?: number;
}

function resolveDefaultTimeout(url: string): number {
  if (
    url.includes('/ai/') ||
    url.includes('/analyze') ||
    url.includes('/research') ||
    url.includes('/reports/')
  ) {
    return 45_000;
  }
  return 20_000;
}

async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const externalSignal = options.signal;
  const onExternalAbort = () => controller.abort();

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
      credentials: 'same-origin',
    });
  } catch (err) {
    if (timedOut) {
      throw new ApiError(`Request timed out after ${Math.round(timeoutMs / 1000)}s`, 408);
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function apiRequest<T>(url: string, options: ApiRequestOptions = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (sessionTokenCache) {
    headers.set('Authorization', `Bearer ${sessionTokenCache}`);
  }
  const method = (options.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && csrfTokenCache) {
    headers.set('X-CSRF-Token', csrfTokenCache);
  }

  const timeoutMs = options.timeoutMs ?? resolveDefaultTimeout(url);
  const { timeoutMs: _ignored, ...fetchOpts } = options;
  const res = await fetchWithTimeout(url, { ...fetchOpts, headers }, timeoutMs);

  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    if (
      res.status === 401 &&
      unauthorizedHandler &&
      !url.includes('/api/auth/login') &&
      !url.includes('/api/auth/register') &&
      !url.includes('/api/auth/me')
    ) {
      clearAuthTokens();
      unauthorizedHandler();
    }
    const errMsg = (data as { error?: string })?.error || `Request failed with HTTP ${res.status}`;
    throw new ApiError(errMsg, res.status);
  }

  return data as T;
}

export async function downloadAuthorizedFile(url: string, fallbackFilename: string): Promise<void> {
  const headers = new Headers();
  if (sessionTokenCache) {
    headers.set('Authorization', `Bearer ${sessionTokenCache}`);
  }
  const res = await fetchWithTimeout(url, { method: 'GET', headers }, 45_000);
  if (!res.ok) {
    if (res.status === 401 && unauthorizedHandler) {
      clearAuthTokens();
      unauthorizedHandler();
    }
    let errMsg = `Download failed with HTTP ${res.status}`;
    try {
      const txt = await res.text();
      if (txt) {
        const parsed = JSON.parse(txt) as { error?: string };
        if (parsed?.error) errMsg = parsed.error;
      }
    } catch {
      // Keep default error message
    }
    throw new ApiError(errMsg, res.status);
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = fallbackFilename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

export function recoverScan(scanId: number): Promise<{
  recovered: boolean;
  remainingModules: string[];
  scan: Scan;
  stages: ScanStageRecord[];
}> {
  return apiRequest(`/api/scans/${scanId}/recover`, { method: 'POST' });
}

export function fetchSystemHealth(): Promise<SystemHealthResponse> {
  return apiRequest('/api/system/health');
}

export function fetchErrorLogs(params?: {
  category?: string;
  moduleName?: string;
  resolved?: 'ALL' | 'true' | 'false';
  scanId?: string;
  limit?: number;
}): Promise<{ errors: ServerErrorLog[] }> {
  const qs = new URLSearchParams();
  if (params?.category && params.category !== 'ALL') qs.set('category', params.category);
  if (params?.moduleName && params.moduleName !== 'ALL') qs.set('module_name', params.moduleName);
  if (params?.resolved && params.resolved !== 'ALL') qs.set('resolved', params.resolved);
  if (params?.scanId && params.scanId.trim()) qs.set('scan_id', params.scanId.trim());
  if (params?.limit) qs.set('limit', String(params.limit));
  const query = qs.toString();
  return apiRequest(`/api/errors${query ? `?${query}` : ''}`);
}

export function resolveErrorLogEntry(id: number): Promise<{ resolved: boolean; id: number }> {
  return apiRequest(`/api/errors/${id}/resolve`, { method: 'PATCH' });
}
