import fs from 'node:fs';
import path from 'node:path';
import { db, DB_PATH, getDbRecoveryInfo } from './db.ts';

export type ErrorCategory =
  | 'database_corruption'
  | 'database_error'
  | 'server_restart_interruption'
  | 'scanner_timeout'
  | 'scanner_failure'
  | 'dns_resolution_error'
  | 'network_error'
  | 'gemini_auth_error'
  | 'gemini_quota_exhausted'
  | 'gemini_rate_limit'
  | 'gemini_model_error'
  | 'gemini_malformed_json'
  | 'gemini_timeout'
  | 'gemini_error'
  | 'api_validation_error'
  | 'internal_server_error'
  | 'pdf_export_error'
  | 'research_engine_error';

export interface ServerErrorLogInput {
  scanId?: number | null;
  moduleName: string;
  functionName: string;
  errorCategory: ErrorCategory | string;
  error?: unknown;
  message?: string;
  retryCount?: number;
  recoveryStatus?: string;
}

export interface ServerErrorLogRecord {
  id: number;
  timestamp: string;
  scan_id: number | null;
  module_name: string;
  function_name: string;
  error_category: string;
  error_message: string;
  stack_trace: string | null;
  retry_count: number;
  recovery_status: string;
  resolved: number;
  resolved_at: string | null;
}

export function redactSensitiveText(input: string): string {
  if (!input) return '';
  return input
    .replace(/(GEMINI_API_KEY|API_KEY|Authorization|Cookie|Set-Cookie|X-CSRF-Token)\s*[:=]\s*([^\s,;]+)/gi, '$1=[REDACTED]')
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, 'AIza[REDACTED]')
    .replace(/sk-[A-Za-z0-9_-]{16,}/g, 'sk-[REDACTED]')
    .replace(/(password|passwd|secret|token)=([^&\s]+)/gi, '$1=[REDACTED]');
}

function getLogFilePath(): string {
  const dir = DB_PATH === ':memory:' ? path.resolve(process.cwd(), 'data') : path.dirname(DB_PATH);
  return path.join(dir, 'server_errors.log');
}

export function logServerError(entry: ServerErrorLogInput): void {
  const timestamp = new Date().toISOString();
  const rawMessage =
    entry.message ||
    (entry.error instanceof Error ? entry.error.message : typeof entry.error === 'string' ? entry.error : 'Unknown error');
  const rawStack = entry.error instanceof Error ? entry.error.stack || null : null;

  const sanitizedMessage = redactSensitiveText(rawMessage).slice(0, 1500);
  const sanitizedStack = rawStack ? redactSensitiveText(rawStack).slice(0, 3000) : null;
  const retryCount = Number.isFinite(entry.retryCount) ? Math.max(0, Number(entry.retryCount)) : 0;
  const recoveryStatus = entry.recoveryStatus || 'none';

  // Write structured single-line log to file (skip during memory-only unit tests unless disk path exists)
  try {
    if (DB_PATH !== ':memory:') {
      const logPath = getLogFilePath();
      const dir = path.dirname(logPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const line = JSON.stringify({
        timestamp,
        scan_id: entry.scanId ?? null,
        module: entry.moduleName,
        function: entry.functionName,
        category: entry.errorCategory,
        message: sanitizedMessage,
        retry_count: retryCount,
        recovery_status: recoveryStatus,
      });
      fs.appendFileSync(logPath, `${line}\n`, 'utf8');
    }
  } catch {
    // Do not throw if disk file logging is unavailable
  }

  // Persist to SQLite error_logs table
  try {
    if (db.open) {
      db.prepare(`
        INSERT INTO error_logs (
          timestamp, scan_id, module_name, function_name, error_category,
          error_message, stack_trace, retry_count, recovery_status, resolved
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
      `).run(
        timestamp,
        entry.scanId ?? null,
        entry.moduleName,
        entry.functionName,
        entry.errorCategory,
        sanitizedMessage,
        sanitizedStack,
        retryCount,
        recoveryStatus
      );
    }
  } catch {
    // Fallback to stderr only if DB write fails
    console.error(`[ErrorLogger] ${timestamp} [${entry.moduleName}.${entry.functionName}] ${entry.errorCategory}: ${sanitizedMessage}`);
  }
}

export function getRecentErrorLogs(filters?: {
  category?: string;
  moduleName?: string;
  resolved?: boolean;
  scanId?: number;
  limit?: number;
}): ServerErrorLogRecord[] {
  const where: string[] = [];
  const params: unknown[] = [];

  if (filters?.category) {
    where.push('error_category = ?');
    params.push(filters.category);
  }
  if (filters?.moduleName) {
    where.push('module_name = ?');
    params.push(filters.moduleName);
  }
  if (typeof filters?.resolved === 'boolean') {
    where.push('resolved = ?');
    params.push(filters.resolved ? 1 : 0);
  }
  if (typeof filters?.scanId === 'number' && Number.isFinite(filters.scanId)) {
    where.push('scan_id = ?');
    params.push(filters.scanId);
  }

  const limit = Math.min(200, Math.max(1, filters?.limit ?? 100));
  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  return db
    .prepare(`SELECT * FROM error_logs ${whereSql} ORDER BY id DESC LIMIT ?`)
    .all(...params, limit) as ServerErrorLogRecord[];
}

export function resolveErrorLog(id: number): boolean {
  const res = db
    .prepare('UPDATE error_logs SET resolved = 1, resolved_at = ? WHERE id = ?')
    .run(new Date().toISOString(), id);
  return res.changes > 0;
}

export function checkDatabaseHealth(): {
  status: 'healthy' | 'recovered' | 'error';
  dbPath: string;
  latencyMs: number;
  integrityCheck: string;
  recoveryInfo: ReturnType<typeof getDbRecoveryInfo>;
  error: string | null;
} {
  const started = Date.now();
  const recoveryInfo = getDbRecoveryInfo();
  try {
    db.prepare('SELECT 1 as ok').get();
    const row = db.pragma('integrity_check(1)') as Array<Record<string, string>>;
    const checkVal = row?.[0] ? String(Object.values(row[0])[0]) : 'unknown';
    const latencyMs = Date.now() - started;
    if (checkVal !== 'ok') {
      return {
        status: 'error',
        dbPath: DB_PATH === ':memory:' ? ':memory:' : path.basename(DB_PATH),
        latencyMs,
        integrityCheck: checkVal,
        recoveryInfo,
        error: `SQLite integrity check returned ${checkVal}`,
      };
    }
    return {
      status: recoveryInfo.recoveredFromCorruption ? 'recovered' : 'healthy',
      dbPath: DB_PATH === ':memory:' ? ':memory:' : path.basename(DB_PATH),
      latencyMs,
      integrityCheck: checkVal,
      recoveryInfo,
      error: null,
    };
  } catch (err) {
    return {
      status: 'error',
      dbPath: DB_PATH === ':memory:' ? ':memory:' : path.basename(DB_PATH),
      latencyMs: Date.now() - started,
      integrityCheck: 'failed',
      recoveryInfo,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
