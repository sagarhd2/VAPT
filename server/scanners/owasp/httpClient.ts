import { assertSafeOutboundUrl } from '../../security.ts';
import type { OwaspAuthTestContext } from '../../types.ts';

export interface ControlledHttpResponse {
  url: string;
  method: string;
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  durationMs: number;
}

export class ControlledHttpClient {
  private readonly allowedHost: string;
  private readonly maxRequests: number;
  private readonly delayMs: number;
  private readonly timeoutMs: number;
  private readonly signal?: AbortSignal;
  private requestCount = 0;
  private lastRequestAt = 0;

  constructor(options: {
    allowedHost: string;
    maxRequests?: number;
    delayMs?: number;
    timeoutMs?: number;
    signal?: AbortSignal;
  }) {
    this.allowedHost = options.allowedHost;
    this.maxRequests = Math.min(Math.max(options.maxRequests ?? 45, 5), 100);
    this.delayMs = Math.min(Math.max(options.delayMs ?? 30, 0), 500);
    this.timeoutMs = Math.min(Math.max(options.timeoutMs ?? 4500, 500), 10000);
    this.signal = options.signal;
  }

  public getRequestsUsed(): number {
    return this.requestCount;
  }

  private async pace(): Promise<void> {
    if (this.signal?.aborted) {
      throw new Error('HTTP request aborted by scan cancellation or timeout.');
    }
    if (this.delayMs <= 0) return;
    const elapsed = Date.now() - this.lastRequestAt;
    if (elapsed < this.delayMs) {
      await new Promise<void>((resolve, reject) => {
        const waitMs = this.delayMs - elapsed;
        const onAbort = () => {
          clearTimeout(timer);
          reject(new Error('HTTP request aborted by scan cancellation or timeout.'));
        };
        const timer = setTimeout(() => {
          this.signal?.removeEventListener('abort', onAbort);
          resolve();
        }, waitMs);
        this.signal?.addEventListener('abort', onAbort, { once: true });
      });
    }
  }

  public async request(
    url: string,
    opts?: {
      method?: 'GET' | 'HEAD' | 'OPTIONS' | 'POST';
      authContext?: OwaspAuthTestContext;
      extraHeaders?: Record<string, string>;
      body?: string;
    }
  ): Promise<ControlledHttpResponse> {
    if (this.signal?.aborted) {
      throw new Error('HTTP request aborted by scan cancellation or timeout.');
    }
    if (this.requestCount >= this.maxRequests) {
      throw new Error(`Controlled request budget exhausted (${this.maxRequests} requests).`);
    }

    await assertSafeOutboundUrl(url, this.allowedHost);
    await this.pace();

    this.requestCount += 1;
    this.lastRequestAt = Date.now();

    const method = opts?.method || 'GET';
    const headers = new Headers({
      'User-Agent': 'AegisVAPT-OWASP-Assessor/3.0',
      Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.8',
    });

    if (opts?.authContext?.cookie) {
      headers.set('Cookie', opts.authContext.cookie);
    }
    if (opts?.authContext?.authorizationHeader) {
      headers.set('Authorization', opts.authContext.authorizationHeader);
    }
    if (opts?.authContext?.customHeaderName && opts?.authContext?.customHeaderValue) {
      headers.set(opts.authContext.customHeaderName, opts.authContext.customHeaderValue);
    }
    if (opts?.extraHeaders) {
      for (const [k, v] of Object.entries(opts.extraHeaders)) {
        headers.set(k, v);
      }
    }

    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), this.timeoutMs);
    const mergedSignal = this.signal
      ? AbortSignal.any([this.signal, timeoutController.signal])
      : timeoutController.signal;
    const started = Date.now();

    try {
      const res = await fetch(url, {
        method,
        redirect: 'manual',
        signal: mergedSignal,
        headers,
        body: method === 'POST' ? opts?.body : undefined,
      });

      const body = method === 'HEAD' ? '' : await res.text();
      const headersObj: Record<string, string> = {};
      res.headers.forEach((value, key) => {
        headersObj[key.toLowerCase()] = value;
      });

      const setCookies =
        typeof res.headers.getSetCookie === 'function'
          ? res.headers.getSetCookie()
          : res.headers.get('set-cookie')
            ? [res.headers.get('set-cookie') as string]
            : [];

      return {
        url,
        method,
        status: res.status,
        headers: headersObj,
        setCookies,
        body,
        durationMs: Date.now() - started,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
