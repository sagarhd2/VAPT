import { GoogleGenAI, type GenerateContentConfig } from '@google/genai';
import { logServerError, redactSensitiveText } from './errorLogger.ts';

export const GEMINI_MODEL = 'gemini-4-hydrogen';

export type GeminiErrorCategory =
  | 'gemini_auth_error'
  | 'gemini_quota_exhausted'
  | 'gemini_rate_limit'
  | 'gemini_model_error'
  | 'gemini_timeout'
  | 'gemini_malformed_json'
  | 'gemini_empty_response'
  | 'gemini_network_error'
  | 'gemini_error';

export interface GeminiHealthSnapshot {
  configured: boolean;
  model: string;
  status: 'healthy' | 'degraded' | 'unconfigured' | 'error';
  lastErrorCategory: string | null;
  lastErrorMessage: string | null;
  lastErrorAt: string | null;
  lastSuccessAt: string | null;
  totalCalls: number;
  failedCalls: number;
}

const healthState = {
  lastErrorCategory: null as string | null,
  lastErrorMessage: null as string | null,
  lastErrorAt: null as string | null,
  lastSuccessAt: null as string | null,
  totalCalls: 0,
  failedCalls: 0,
};

export function createGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    const err = new Error('GEMINI_API_KEY is not configured in server secrets.');
    healthState.lastErrorCategory = 'gemini_auth_error';
    healthState.lastErrorMessage = err.message;
    healthState.lastErrorAt = new Date().toISOString();
    throw err;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export function classifyGeminiError(err: unknown): {
  category: GeminiErrorCategory;
  retryable: boolean;
  userMessage: string;
} {
  const raw = redactSensitiveText(err instanceof Error ? err.message : String(err));
  const lower = raw.toLowerCase();

  if (lower.includes('gemini_api_key is not configured')) {
    return {
      category: 'gemini_auth_error',
      retryable: false,
      userMessage: 'GEMINI_API_KEY is missing from server environment configuration.',
    };
  }
  if (/\b(401|403)\b/.test(raw) || lower.includes('permission_denied') || lower.includes('api key not valid') || lower.includes('unauthenticated')) {
    return {
      category: 'gemini_auth_error',
      retryable: false,
      userMessage: `Gemini authentication/permission error: ${raw}`,
    };
  }
  if (/\b404\b/.test(raw) || lower.includes('model') && lower.includes('not found')) {
    return {
      category: 'gemini_model_error',
      retryable: false,
      userMessage: `Gemini model "${GEMINI_MODEL}" unavailable or not found: ${raw}`,
    };
  }
  if (/\b429\b/.test(raw) || lower.includes('resource_exhausted') || lower.includes('quota')) {
    const isHardQuota = lower.includes('quota') || lower.includes('resource_exhausted') || lower.includes('billing') || lower.includes('daily');
    return {
      category: isHardQuota ? 'gemini_quota_exhausted' : 'gemini_rate_limit',
      retryable: !isHardQuota,
      userMessage: isHardQuota
        ? 'Gemini API quota exhausted (429 RESOURCE_EXHAUSTED); deterministic scanner evidence and correlations remain intact.'
        : `Gemini API rate limited: ${raw}`,
    };
  }
  if (lower.includes('timed out') || lower.includes('timeout') || lower.includes('aborterror')) {
    return {
      category: 'gemini_timeout',
      retryable: true,
      userMessage: `Gemini API request timed out: ${raw}`,
    };
  }
  if (lower.includes('malformed json') || lower.includes('unexpected token') || lower.includes('non-object json')) {
    return {
      category: 'gemini_malformed_json',
      retryable: true,
      userMessage: `Gemini returned malformed JSON output: ${raw}`,
    };
  }
  if (lower.includes('empty response')) {
    return {
      category: 'gemini_empty_response',
      retryable: true,
      userMessage: raw,
    };
  }
  if (/\b(500|502|503|504)\b/.test(raw) || /econnreset|enotfound|etimedout|fetch failed|socket/i.test(raw)) {
    return {
      category: 'gemini_network_error',
      retryable: true,
      userMessage: `Transient Gemini network/service error: ${raw}`,
    };
  }
  if (/\b400\b/.test(raw) || lower.includes('invalid_argument') || lower.includes('token')) {
    return {
      category: 'gemini_model_error',
      retryable: false,
      userMessage: `Gemini request rejected (400/input limits): ${raw}`,
    };
  }
  return {
    category: 'gemini_error',
    retryable: false,
    userMessage: raw || 'Gemini AI request failed.',
  };
}

export function extractAndParseJsonObject(rawText: string): Record<string, unknown> {
  if (!rawText || !rawText.trim()) {
    throw new Error('Empty response received from Gemini API.');
  }
  const stripped = rawText.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();
  const tryParse = (candidate: string): unknown => JSON.parse(candidate);

  let parsed: unknown;
  try {
    parsed = tryParse(stripped);
  } catch {
    const firstBrace = stripped.indexOf('{');
    const lastBrace = stripped.lastIndexOf('}');
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      parsed = tryParse(stripped.slice(firstBrace, lastBrace + 1));
    } else {
      throw new Error('Malformed JSON response from Gemini API.');
    }
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Gemini API returned non-object JSON payload.');
  }
  return parsed as Record<string, unknown>;
}

export async function generateGeminiContentWithResilience(params: {
  operationName: string;
  prompt: string;
  config?: GenerateContentConfig;
  timeoutMs?: number;
  maxAttempts?: number;
  scanId?: number | null;
  signal?: AbortSignal;
}): Promise<{ text: string; retryCount: number }> {
  const ai = createGeminiClient();
  const timeoutMs = params.timeoutMs ?? 25000;
  const maxAttempts = Math.min(3, Math.max(1, params.maxAttempts ?? 3));
  let lastCategory: GeminiErrorCategory = 'gemini_error';
  let lastMessage = 'Unknown Gemini error';
  let lastErr: unknown;

  healthState.totalCalls += 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (params.signal?.aborted) {
      throw new Error(`${params.operationName} aborted by caller`);
    }

    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), timeoutMs);
    const mergedSignal = params.signal
      ? AbortSignal.any([params.signal, timeoutController.signal])
      : timeoutController.signal;

    try {
      const responsePromise = ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: params.prompt,
        config: {
          ...(params.config || {}),
          abortSignal: mergedSignal,
        },
      });

      const response = await Promise.race([
        responsePromise,
        new Promise<never>((_, reject) => {
          mergedSignal.addEventListener(
            'abort',
            () => reject(new Error(`${params.operationName} timed out after ${timeoutMs}ms`)),
            { once: true }
          );
        }),
      ]);

      const text = response.text;
      if (!text || !text.trim()) {
        const cand = response.candidates?.[0];
        const finishReason = cand?.finishReason || 'unknown';
        const blockReason = response.promptFeedback?.blockReason || 'none';
        const partsCount = cand?.content?.parts?.length ?? 0;
        throw new Error(
          `Empty response from Gemini API (finishReason=${finishReason}, blockReason=${blockReason}, parts=${partsCount}).`
        );
      }

      healthState.lastSuccessAt = new Date().toISOString();
      return { text, retryCount: attempt - 1 };
    } catch (err) {
      lastErr = err;
      const classified = classifyGeminiError(err);
      lastCategory = classified.category;
      lastMessage = classified.userMessage;

      if (!classified.retryable || attempt >= maxAttempts || params.signal?.aborted) {
        healthState.failedCalls += 1;
        healthState.lastErrorCategory = classified.category;
        healthState.lastErrorMessage = classified.userMessage;
        healthState.lastErrorAt = new Date().toISOString();

        logServerError({
          scanId: params.scanId ?? null,
          moduleName: 'gemini_ai',
          functionName: params.operationName,
          errorCategory: classified.category,
          error: err,
          message: classified.userMessage,
          retryCount: attempt - 1,
          recoveryStatus: 'deterministic_fallback_preserved',
        });

        throw new Error(classified.userMessage);
      }

      const backoffMs = Math.min(4000, 600 * Math.pow(2, attempt - 1) + Math.floor(Math.random() * 250));
      await new Promise((r) => setTimeout(r, backoffMs));
    } finally {
      clearTimeout(timer);
    }
  }

  healthState.failedCalls += 1;
  healthState.lastErrorCategory = lastCategory;
  healthState.lastErrorMessage = lastMessage;
  healthState.lastErrorAt = new Date().toISOString();
  throw lastErr instanceof Error ? lastErr : new Error(lastMessage);
}

export function getGeminiHealthSnapshot(): GeminiHealthSnapshot {
  const configured = Boolean(process.env.GEMINI_API_KEY?.trim());
  let status: GeminiHealthSnapshot['status'] = 'healthy';

  if (!configured) {
    status = 'unconfigured';
  } else if (healthState.lastErrorAt) {
    const errTime = new Date(healthState.lastErrorAt).getTime();
    const successTime = healthState.lastSuccessAt ? new Date(healthState.lastSuccessAt).getTime() : 0;
    if (errTime > successTime) {
      status =
        healthState.lastErrorCategory === 'gemini_auth_error' ||
        healthState.lastErrorCategory === 'gemini_model_error'
          ? 'error'
          : 'degraded';
    }
  }

  return {
    configured,
    model: GEMINI_MODEL,
    status,
    lastErrorCategory: healthState.lastErrorCategory,
    lastErrorMessage: healthState.lastErrorMessage,
    lastErrorAt: healthState.lastErrorAt,
    lastSuccessAt: healthState.lastSuccessAt,
    totalCalls: healthState.totalCalls,
    failedCalls: healthState.failedCalls,
  };
}
