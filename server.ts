import 'dotenv/config';
import express from 'express';
import rateLimit from 'express-rate-limit';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { answerFindingQuestion, generateFindingExplanation, generateScanExecutiveSummary } from './server/aiEngine.ts';
import { buildAndPersistAssetInventory } from './server/correlationEngine.ts';
import { db, hashPasswordSync, initDatabase } from './server/db.ts';
import {
  AUTHORIZED_RESEARCH_PRESETS,
  revisitResearchHypothesis,
  runDeepResearchSession,
} from './server/deepResearchEngine.ts';
import {
  checkDatabaseHealth,
  getRecentErrorLogs,
  logServerError,
  redactSensitiveText,
  resolveErrorLog,
} from './server/errorLogger.ts';
import { getGeminiHealthSnapshot } from './server/geminiClient.ts';
import { retrieveKnowledgeForFindingSync, searchKnowledgeBase, toKnowledgeAttributions } from './server/knowledgeRag.ts';
import { labRouter } from './server/labRoutes.ts';
import { runMultiAgentAnalysis } from './server/multiAgentAi.ts';
import {
  canStartNewScan,
  cancelScanExecution,
  enqueueAndRunScan,
  getActiveScanCount,
  getOrchestratorHealthMetrics,
  getScanProgress,
  getScanStages,
  recoverInterruptedScan,
} from './server/orchestrator.ts';
import { buildScanHtmlReport } from './server/htmlReport.ts';
import { buildScanPdfBuffer } from './server/pdfReport.ts';
import { buildDeepResearchPdfBuffer } from './server/researchPdfReport.ts';
import { OWASP_2025_CATEGORIES } from './server/scanners/owasp/categories.ts';
import { detectToolAvailability } from './server/scanners/toolCheck.ts';
import {
  TARGET_GITHUB_REPO,
  ensureBaselineKnowledgeSeeded,
  getKnowledgeOverviewMetrics,
  getSyncHistory,
  ingestMarkdownSkillDocuments,
  syncGitHubBugBountySkillsRepository,
} from './server/skillIngestion.ts';
import {
  type AuthenticatedRequest,
  SESSION_COOKIE_NAME,
  createSession,
  extractSessionId,
  parseTargetTypeFromRequest,
  recordAuditLog,
  requireAuth,
  requireRole,
  validateAndNormalizeTarget,
  verifyCsrf,
  verifyPassword,
} from './server/security.ts';
import type {
  CustomScanEngine,
  FindingCorrelationRecord,
  FindingRecord,
  LlmAnalysisRecord,
  ProjectRecord,
  RemediationStatus,
  ScanAssetRecord,
  ScanCoverageRecord,
  ScanExecutionOptions,
  ScanModuleResultRecord,
  ScanProfile,
  ScanRecord,
  ScanSettingsConfig,
  ScannerExecutionLogRecord,
  ScannerModuleResult,
  TargetInputType,
  TargetRecord,
  UserRole,
} from './server/types.ts';

initDatabase();
void ensureBaselineKnowledgeSeeded().catch((err) => {
  console.warn('[AegisKnowledge] Baseline knowledge seed warning:', err instanceof Error ? err.message : err);
});

function resolveListenPort(): number {
  const portIdx = process.argv.indexOf('--port');
  if (portIdx !== -1 && process.argv[portIdx + 1]) {
    const parsed = Number(process.argv[portIdx + 1]);
    if (Number.isInteger(parsed) && parsed > 0) return parsed;
  }
  for (const arg of process.argv) {
    if (arg.startsWith('--port=')) {
      const parsed = Number(arg.slice('--port='.length));
      if (Number.isInteger(parsed) && parsed > 0) return parsed;
    }
  }
  return Number(process.env.PORT || process.env.DEFAULT_APP_PORT || 3000);
}

function resolveListenHost(): string {
  const hostIdx = process.argv.indexOf('--host');
  if (hostIdx !== -1 && process.argv[hostIdx + 1]) {
    return process.argv[hostIdx + 1];
  }
  for (const arg of process.argv) {
    if (arg.startsWith('--host=')) {
      return arg.slice('--host='.length);
    }
  }
  return process.env.HOST || '0.0.0.0';
}

const app = express();
const PORT = resolveListenPort();
const HOST = resolveListenHost();

app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function asyncHandler(
  fn: (req: AuthenticatedRequest, res: express.Response, next: express.NextFunction) => Promise<unknown>
) {
  return (req: AuthenticatedRequest, res: express.Response, next: express.NextFunction) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

// Security response headers for the VAPT platform itself
app.use((req, res, next) => {
  // Do not apply strict app hardening headers to the deliberate training lab endpoints
  if (!req.path.startsWith('/lab')) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  }
  next();
});

const authLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please wait a minute.' },
});

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Scan trigger rate limit exceeded. Please wait before launching another scan.' },
});

// Mount isolated Local Practice Lab
app.use('/lab', labRouter);

function setSessionCookie(req: express.Request, res: express.Response, sessionId: string) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.cookie(SESSION_COOKIE_NAME, sessionId, {
    httpOnly: true,
    sameSite: isHttps ? 'none' : 'lax',
    secure: isHttps,
    maxAge: 1000 * 60 * 60 * 12,
    path: '/',
  });
}

// ---------------- AUTHENTICATION ----------------
app.get('/api/auth/me', (req, res) => {
  const sessionId = extractSessionId(req);
  if (!sessionId) {
    return res.json({ user: null, csrfToken: null });
  }

  const row = db
    .prepare(`
      SELECT s.csrf_token, s.expires_at, u.id, u.email, u.name, u.role, u.created_at
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ?
    `)
    .get(sessionId) as
    | { csrf_token: string; expires_at: string; id: number; email: string; name: string; role: UserRole; created_at: string }
    | undefined;

  if (!row || new Date(row.expires_at).getTime() < Date.now()) {
    if (row) db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
    return res.json({ user: null, csrfToken: null });
  }

  return res.json({
    user: { id: row.id, email: row.email, name: row.name, role: row.role, created_at: row.created_at },
    csrfToken: row.csrf_token,
  });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const user = db
    .prepare('SELECT id, email, name, password_hash, salt, role, created_at FROM users WHERE email = ?')
    .get(email) as
    | { id: number; email: string; name: string; password_hash: string; salt: string; role: UserRole; created_at: string }
    | undefined;

  if (!user || !verifyPassword(password, user.password_hash, user.salt)) {
    recordAuditLog(null, 'AUTH_FAILED', 'auth', `Failed login attempt for ${email}`);
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const { sessionId, csrfToken } = createSession(user.id);
  recordAuditLog(user.id, 'AUTH_LOGIN', 'auth', `User ${user.email} signed in`);

  setSessionCookie(req, res, sessionId);

  return res.json({
    user: { id: user.id, email: user.email, name: user.name, role: user.role, created_at: user.created_at },
    csrfToken,
    sessionToken: sessionId,
  });
});

app.post('/api/auth/register', authLimiter, (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'A valid email address is required.' });
  }
  if (!name || name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters long.' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'An account with this email already exists.' });
  }

  const { hash, salt } = hashPasswordSync(password);
  const now = new Date().toISOString();
  const insert = db
    .prepare('INSERT INTO users (email, name, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(email, name, hash, salt, 'analyst', now);

  const userId = Number(insert.lastInsertRowid);
  const { sessionId, csrfToken } = createSession(userId);
  recordAuditLog(userId, 'AUTH_REGISTER', `user:${userId}`, `Registered analyst account ${email}`);

  setSessionCookie(req, res, sessionId);

  return res.status(201).json({
    user: { id: userId, email, name, role: 'analyst', created_at: now },
    csrfToken,
    sessionToken: sessionId,
  });
});

app.post('/api/auth/logout', requireAuth, verifyCsrf, (req: AuthenticatedRequest, res) => {
  if (req.sessionId) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(req.sessionId);
  }
  recordAuditLog(req.user?.id || null, 'AUTH_LOGOUT', 'auth', 'User signed out');
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.clearCookie(SESSION_COOKIE_NAME, {
    path: '/',
    sameSite: isHttps ? 'none' : 'lax',
    secure: isHttps,
  });
  return res.json({ ok: true });
});

// ---------------- TOOL AVAILABILITY ----------------
app.get('/api/tools', requireAuth, async (_req, res) => {
  const tools = await detectToolAvailability();
  res.json({
    tools,
    activeScans: getActiveScanCount(),
    maxConcurrentScans: 2,
  });
});

// ---------------- DASHBOARD ANALYTICS ----------------
app.get('/api/dashboard', requireAuth, (req, res) => {
  const { scan_id, target_id, date_from, date_to, status } = req.query;

  const targetIdFilter = typeof target_id === 'string' && target_id !== 'ALL' && Number.isInteger(Number(target_id))
    ? Number(target_id)
    : null;
  let scanIdFilter = typeof scan_id === 'string' && scan_id !== 'ALL' && scan_id !== 'CURRENT' && Number.isInteger(Number(scan_id))
    ? Number(scan_id)
    : null;

  if (scan_id === 'CURRENT') {
    const latestScan = (targetIdFilter
      ? db.prepare("SELECT id FROM scans WHERE target_id = ? AND status = 'completed' ORDER BY id DESC LIMIT 1").get(targetIdFilter)
      : db.prepare("SELECT id FROM scans WHERE status = 'completed' ORDER BY id DESC LIMIT 1").get()) as { id: number } | undefined;
    if (latestScan) {
      scanIdFilter = latestScan.id;
    }
  }

  const totalAssets = (db.prepare('SELECT COUNT(*) as c FROM targets').get() as { c: number }).c;
  const totalScans = (db.prepare('SELECT COUNT(*) as c FROM scans').get() as { c: number }).c;
  const activeScans = (db.prepare("SELECT COUNT(*) as c FROM scans WHERE status IN ('queued', 'running')").get() as { c: number }).c;

  const findConditions: string[] = ["remediation_status != 'FALSE_POSITIVE'"];
  const findParams: unknown[] = [];

  if (scanIdFilter !== null) {
    findConditions.push('scan_id = ?');
    findParams.push(scanIdFilter);
  }
  if (targetIdFilter !== null) {
    findConditions.push('target_id = ?');
    findParams.push(targetIdFilter);
  }
  if (typeof date_from === 'string' && date_from.trim()) {
    findConditions.push('created_at >= ?');
    findParams.push(date_from.trim());
  }
  if (typeof date_to === 'string' && date_to.trim()) {
    findConditions.push('created_at <= ?');
    findParams.push(`${date_to.trim()}T23:59:59.999Z`);
  }
  if (typeof status === 'string' && status !== 'ALL') {
    if (['CONFIRMED', 'POTENTIAL', 'NEEDS_MANUAL_REVIEW', 'NOT_TESTED', 'ERROR'].includes(status)) {
      findConditions.push('COALESCE(validation_status, detection_status, verification_status) = ?');
      findParams.push(status);
    } else if (['OPEN', 'IN_PROGRESS', 'RESOLVED'].includes(status)) {
      findConditions.push('remediation_status = ?');
      findParams.push(status);
    }
  }

  const whereFindings = `WHERE ${findConditions.join(' AND ')}`;
  const activeFindingsRows = db
    .prepare(`SELECT severity, verification_status, detection_status, validation_status, remediation_status FROM findings ${whereFindings}`)
    .all(...findParams) as Array<{
    severity: string;
    verification_status: string;
    detection_status: string | null;
    validation_status: string | null;
    remediation_status: string;
  }>;

  const allFindingsCount = (db.prepare('SELECT COUNT(*) as c FROM findings').get() as { c: number }).c;

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const verificationCounts = { CONFIRMED: 0, SUSPECTED: 0, OBSERVED: 0, INFORMATIONAL: 0 };
  const validationCounts = { CONFIRMED: 0, POTENTIAL: 0, NEEDS_MANUAL_REVIEW: 0, NOT_TESTED: 0, ERROR: 0 };
  let confirmedFindings = 0;
  let potentialFindings = 0;

  for (const row of activeFindingsRows) {
    if (row.severity in severityCounts) {
      severityCounts[row.severity as keyof typeof severityCounts] += 1;
    }
    if (row.verification_status in verificationCounts) {
      verificationCounts[row.verification_status as keyof typeof verificationCounts] += 1;
    }
    const vStat = row.validation_status || (row.detection_status === 'CONFIRMED' || row.verification_status === 'CONFIRMED' ? 'CONFIRMED' : row.verification_status === 'SUSPECTED' || row.detection_status === 'POTENTIAL' ? 'POTENTIAL' : 'CONFIRMED');
    if (vStat in validationCounts) {
      validationCounts[vStat as keyof typeof validationCounts] += 1;
    }
    if (vStat === 'CONFIRMED' && row.severity !== 'INFO') {
      confirmedFindings += 1;
    } else if ((vStat === 'POTENTIAL' || vStat === 'NEEDS_MANUAL_REVIEW') && row.severity !== 'INFO') {
      potentialFindings += 1;
    }
  }

  const assetScopeConds: string[] = [];
  const assetScopeParams: unknown[] = [];
  if (scanIdFilter !== null) {
    assetScopeConds.push('scan_id = ?');
    assetScopeParams.push(scanIdFilter);
  }
  if (targetIdFilter !== null) {
    assetScopeConds.push('target_id = ?');
    assetScopeParams.push(targetIdFilter);
  }
  const assetExtraSql = assetScopeConds.length > 0 ? ` AND ${assetScopeConds.join(' AND ')}` : '';

  const countAssetByType = (assetType: string, reachableOnly = false) =>
    (
      db
        .prepare(
          `SELECT COUNT(DISTINCT identifier) as c FROM scan_assets WHERE asset_type = ?${
            reachableOnly ? ' AND reachable = 1' : ''
          }${assetExtraSql}`
        )
        .get(assetType, ...assetScopeParams) as { c: number }
    ).c;

  const discoveredSubdomains = countAssetByType('subdomain');
  const liveHosts = Math.max(countAssetByType('host', true), countAssetByType('subdomain', true));
  const openPorts = countAssetByType('port_service');
  const identifiedServices = (
    db
      .prepare(`SELECT COUNT(DISTINCT identifier) as c FROM scan_assets WHERE asset_type = 'port_service' AND identifier NOT LIKE '%(Unidentified)%'${assetExtraSql}`)
      .get(...assetScopeParams) as { c: number }
  ).c;
  const discoveredEndpoints = countAssetByType('endpoint');
  const discoveredDirectories = countAssetByType('directory');
  const technologiesDetected = countAssetByType('technology');
  const mappedAssetsTotal = (
    db
      .prepare(`SELECT COUNT(*) as c FROM scan_assets WHERE 1=1${assetExtraSql}`)
      .get(...assetScopeParams) as { c: number }
  ).c;
  const correlationsCount = (db.prepare('SELECT COUNT(*) as c FROM finding_correlations').get() as { c: number }).c;

  const covConds: string[] = [];
  const covParams: unknown[] = [];
  if (scanIdFilter !== null) {
    covConds.push('sc.scan_id = ?');
    covParams.push(scanIdFilter);
  } else if (targetIdFilter !== null) {
    covConds.push('s.target_id = ?');
    covParams.push(targetIdFilter);
  }
  const covWhere = covConds.length > 0 ? `WHERE ${covConds.join(' AND ')}` : '';
  const coverageRows = db
    .prepare(`SELECT sc.* FROM scan_coverage sc JOIN scans s ON s.id = sc.scan_id ${covWhere} ORDER BY sc.scan_id DESC LIMIT 20`)
    .all(...covParams) as ScanCoverageRecord[];

  const latestCoverage = coverageRows[0] || null;
  const averageCoveragePct =
    coverageRows.length > 0
      ? Math.round(coverageRows.reduce((acc, r) => acc + r.coverage_percentage, 0) / coverageRows.length)
      : 0;

  const llmStatsRows = db
    .prepare("SELECT COALESCE(llm_status, 'pending') as status, COUNT(*) as c FROM scans GROUP BY COALESCE(llm_status, 'pending')")
    .all() as Array<{ status: string; c: number }>;
  const llmStats = { completed: 0, skipped: 0, failed: 0, pending: 0 };
  for (const r of llmStatsRows) {
    if (r.status in llmStats) llmStats[r.status as keyof typeof llmStats] = r.c;
  }

  const recentScannerLogs = db
    .prepare(`
      SELECT l.*, s.scan_profile
      FROM scanner_execution_logs l
      JOIN scans s ON s.id = l.scan_id
      ORDER BY l.id DESC
      LIMIT 15
    `)
    .all();

  const recentScans = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host,
             sc.coverage_percentage, sc.assessment_outcome,
             (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.remediation_status != 'FALSE_POSITIVE') as finding_count
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      LEFT JOIN scan_coverage sc ON sc.scan_id = s.id
      ORDER BY s.id DESC
      LIMIT 8
    `)
    .all();

  const trendScans = db
    .prepare(`
      SELECT s.id, s.started_at, t.name as target_name,
        SUM(CASE WHEN f.severity = 'CRITICAL' AND f.remediation_status != 'FALSE_POSITIVE' THEN 1 ELSE 0 END) as critical,
        SUM(CASE WHEN f.severity = 'HIGH' AND f.remediation_status != 'FALSE_POSITIVE' THEN 1 ELSE 0 END) as high,
        SUM(CASE WHEN f.severity = 'MEDIUM' AND f.remediation_status != 'FALSE_POSITIVE' THEN 1 ELSE 0 END) as medium,
        SUM(CASE WHEN f.severity = 'LOW' AND f.remediation_status != 'FALSE_POSITIVE' THEN 1 ELSE 0 END) as low
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      LEFT JOIN findings f ON f.scan_id = s.id
      WHERE s.status = 'completed'
      GROUP BY s.id
      ORDER BY s.id DESC
      LIMIT 10
    `)
    .all()
    .reverse();

  res.json({
    appliedFilters: {
      scan_id: scanIdFilter,
      target_id: targetIdFilter,
      date_from: typeof date_from === 'string' ? date_from : null,
      date_to: typeof date_to === 'string' ? date_to : null,
      status: typeof status === 'string' ? status : 'ALL',
    },
    totalAssets,
    mappedAssetsTotal,
    totalScans,
    activeScans,
    totalFindings: activeFindingsRows.length,
    totalFindingsIncludingFalsePositives: allFindingsCount,
    confirmedFindings,
    potentialFindings,
    discoveredSubdomains,
    liveHosts,
    openPorts,
    identifiedServices,
    discoveredEndpoints,
    discoveredDirectories,
    technologiesDetected,
    correlationsCount,
    scanCoverage: {
      averageCoveragePct,
      latestCoverage,
    },
    llmStats,
    recentScannerLogs,
    severityCounts,
    verificationCounts,
    validationCounts,
    recentScans,
    trendScans,
  });
});

// ---------------- REAL NOTIFICATIONS & GLOBAL SEARCH ----------------
app.get('/api/notifications', requireAuth, (_req, res) => {
  const recentScans = db
    .prepare(`
      SELECT s.id, s.status, s.scan_profile, s.completed_at, s.started_at, s.error_message, t.name as target_name
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      ORDER BY s.id DESC
      LIMIT 8
    `)
    .all() as Array<{
    id: number;
    status: string;
    scan_profile: string;
    completed_at: string | null;
    started_at: string;
    error_message: string | null;
    target_name: string;
  }>;

  const failedModules = db
    .prepare(`
      SELECT l.id, l.scan_id, l.engine_name, l.error_message, l.completed_at, l.started_at
      FROM scanner_execution_logs l
      WHERE l.status = 'failed'
      ORDER BY l.id DESC
      LIMIT 6
    `)
    .all() as Array<{
    id: number;
    scan_id: number;
    engine_name: string;
    error_message: string | null;
    completed_at: string | null;
    started_at: string;
  }>;

  const highSeverityFindings = db
    .prepare(`
      SELECT f.id, f.scan_id, f.title, f.severity, f.validation_status, f.created_at, t.name as target_name
      FROM findings f
      JOIN targets t ON t.id = f.target_id
      WHERE f.severity IN ('CRITICAL', 'HIGH') AND f.remediation_status = 'OPEN'
      ORDER BY f.id DESC
      LIMIT 6
    `)
    .all() as Array<{
    id: number;
    scan_id: number;
    title: string;
    severity: string;
    validation_status: string | null;
    created_at: string;
    target_name: string;
  }>;

  const notifications = [
    ...failedModules.map((m) => ({
      id: `mod-${m.id}`,
      type: 'error' as const,
      title: `Module ${m.engine_name} failed in Scan #${m.scan_id}`,
      detail: m.error_message || 'Execution error logged.',
      timestamp: m.completed_at || m.started_at,
      targetTab: 'history',
      scanId: m.scan_id,
    })),
    ...highSeverityFindings.map((f) => ({
      id: `find-${f.id}`,
      type: 'alert' as const,
      title: `[${f.severity}] ${f.title}`,
      detail: `${f.target_name} · ${f.validation_status || 'POTENTIAL'}`,
      timestamp: f.created_at,
      targetTab: 'findings',
      scanId: f.scan_id,
    })),
    ...recentScans.map((s) => ({
      id: `scan-${s.id}`,
      type: s.status === 'failed' ? ('error' as const) : ('info' as const),
      title: `Scan #${s.id} (${s.scan_profile.toUpperCase()}) ${s.status}`,
      detail: s.error_message || s.target_name,
      timestamp: s.completed_at || s.started_at,
      targetTab: 'history',
      scanId: s.id,
    })),
  ]
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    .slice(0, 15);

  res.json({ notifications });
});

app.get('/api/search', requireAuth, (req, res) => {
  const rawQ = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  if (!rawQ) {
    return res.json({ targets: [], findings: [], assets: [], scans: [] });
  }
  const q = `%${rawQ}%`;

  const targets = db
    .prepare('SELECT id, name, base_url, normalized_host, environment FROM targets WHERE name LIKE ? OR base_url LIKE ? OR normalized_host LIKE ? LIMIT 6')
    .all(q, q, q);

  const findings = db
    .prepare(`
      SELECT f.id, f.finding_uid, f.title, f.severity, f.validation_status, f.affected_component, f.scan_id, t.name as target_name
      FROM findings f
      JOIN targets t ON t.id = f.target_id
      WHERE f.title LIKE ? OR f.affected_component LIKE ? OR f.category LIKE ? OR f.finding_uid LIKE ?
      ORDER BY f.id DESC
      LIMIT 8
    `)
    .all(q, q, q, q);

  const assets = db
    .prepare(`
      SELECT DISTINCT a.asset_type, a.identifier, a.target_id, t.name as target_name, a.scan_id
      FROM scan_assets a
      JOIN targets t ON t.id = a.target_id
      WHERE a.identifier LIKE ?
      ORDER BY a.id DESC
      LIMIT 10
    `)
    .all(q);

  const scans = db
    .prepare(`
      SELECT s.id, s.scan_profile, s.status, s.started_at, t.name as target_name
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE CAST(s.id AS TEXT) LIKE ? OR s.scan_profile LIKE ? OR t.name LIKE ?
      ORDER BY s.id DESC
      LIMIT 6
    `)
    .all(q, q, q);

  res.json({ targets, findings, assets, scans });
});

// ---------------- TARGET & ALLOWLIST MANAGEMENT ----------------
app.get('/api/targets', requireAuth, (_req, res) => {
  const targets = db
    .prepare(`
      SELECT t.*,
             (SELECT COUNT(*) FROM scans s WHERE s.target_id = t.id) as scan_count,
             (SELECT COUNT(*) FROM findings f WHERE f.target_id = t.id AND f.remediation_status != 'FALSE_POSITIVE') as active_findings
      FROM targets t
      ORDER BY t.id DESC
    `)
    .all();
  res.json({ targets });
});

app.post('/api/targets', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const targetInput = typeof req.body?.target_input === 'string' ? req.body.target_input.trim() : '';
  const authorizationNote = typeof req.body?.authorization_note === 'string' ? req.body.authorization_note.trim() : '';
  const environment = req.body?.environment === 'staging' || req.body?.environment === 'internal' ? req.body.environment : 'lab';
  const authorizedConfirmed = req.body?.authorized === true;

  if (!name || name.length < 2 || name.length > 100) {
    return res.status(400).json({ error: 'Asset name must be between 2 and 100 characters.' });
  }
  if (!authorizedConfirmed) {
    return res.status(400).json({ error: 'Explicit authorization confirmation is required before adding a target to the allowlist.' });
  }
  if (!authorizationNote || authorizationNote.length < 6) {
    return res.status(400).json({ error: 'Provide an authorization scope/owner note (minimum 6 characters).' });
  }

  let validated;
  try {
    validated = validateAndNormalizeTarget(targetInput);
  } catch (err) {
    return res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target input.' });
  }

  const now = new Date().toISOString();
  const insert = db
    .prepare(`
      INSERT INTO targets (name, target_input, normalized_host, target_type, base_url, authorized, authorization_note, environment, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
    `)
    .run(
      name,
      validated.target_input,
      validated.normalized_host,
      validated.target_type,
      validated.base_url,
      authorizationNote,
      environment,
      req.user!.id,
      now
    );

  const createdId = Number(insert.lastInsertRowid);
  recordAuditLog(req.user!.id, 'TARGET_ADDED', `target:${createdId}`, `Added authorized target ${validated.base_url}`);
  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(createdId);
  return res.status(201).json({ target });
});

app.delete('/api/targets/:id', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid target ID.' });

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(id) as TargetRecord | undefined;
  if (!target) return res.status(404).json({ error: 'Target not found.' });

  db.prepare('DELETE FROM targets WHERE id = ?').run(id);
  recordAuditLog(req.user!.id, 'TARGET_DELETED', `target:${id}`, `Removed target ${target.base_url}`);
  res.json({ ok: true });
});

// ---------------- PROJECTS MANAGEMENT ----------------
app.get('/api/projects', requireAuth, (_req, res) => {
  const projects = db
    .prepare(`
      SELECT p.*,
             (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) as scan_count,
             (SELECT MAX(s.started_at) FROM scans s WHERE s.project_id = p.id) as last_scanned_at
      FROM projects p
      ORDER BY p.id DESC
    `)
    .all() as ProjectRecord[];
  res.json({ projects });
});

app.post('/api/projects', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';

  if (!name || name.length < 2 || name.length > 100) {
    return res.status(400).json({ error: 'Project Name must be between 2 and 100 characters.' });
  }
  if (description.length > 1000) {
    return res.status(400).json({ error: 'Project description cannot exceed 1000 characters.' });
  }

  const existing = db.prepare('SELECT * FROM projects WHERE LOWER(name) = LOWER(?)').get(name) as ProjectRecord | undefined;
  if (existing) {
    return res.status(200).json({ project: existing, existing: true });
  }

  const now = new Date().toISOString();
  const insert = db
    .prepare('INSERT INTO projects (name, description, created_by, created_at) VALUES (?, ?, ?, ?)')
    .run(name, description || null, req.user!.id, now);
  const projectId = Number(insert.lastInsertRowid);
  recordAuditLog(req.user!.id, 'PROJECT_CREATED', `project:${projectId}`, `Created project "${name}"`);
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) as ProjectRecord;
  return res.status(201).json({ project });
});

// ---------------- SCANS & COMPARISON ----------------
app.get('/api/scans', requireAuth, (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
  const offset = (page - 1) * limit;
  const { status, target_id, project_id, profile, search } = req.query;

  const conds: string[] = [];
  const params: unknown[] = [];
  if (typeof status === 'string' && status !== 'ALL') {
    conds.push('s.status = ?');
    params.push(status);
  }
  if (typeof target_id === 'string' && target_id !== 'ALL' && Number.isInteger(Number(target_id))) {
    conds.push('s.target_id = ?');
    params.push(Number(target_id));
  }
  if (typeof project_id === 'string' && project_id !== 'ALL' && Number.isInteger(Number(project_id))) {
    conds.push('s.project_id = ?');
    params.push(Number(project_id));
  }
  if (typeof profile === 'string' && profile !== 'ALL') {
    conds.push('s.scan_profile = ?');
    params.push(profile);
  }
  if (typeof search === 'string' && search.trim()) {
    conds.push(
      '(t.name LIKE ? OR t.base_url LIKE ? OR s.scan_profile LIKE ? OR COALESCE(s.project_name, \'\') LIKE ? OR COALESCE(s.scan_name, \'\') LIKE ? OR CAST(s.id AS TEXT) = ?)'
    );
    const q = `%${search.trim()}%`;
    params.push(q, q, q, q, q, search.trim());
  }

  const whereClause = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
  const total = (
    db.prepare(`SELECT COUNT(*) as c FROM scans s JOIN targets t ON t.id = s.target_id ${whereClause}`).get(...params) as {
      c: number;
    }
  ).c;

  const scans = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host,
             sc.coverage_percentage, sc.assessment_outcome,
             (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.remediation_status != 'FALSE_POSITIVE') as finding_count
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      LEFT JOIN scan_coverage sc ON sc.scan_id = s.id
      ${whereClause}
      ORDER BY s.id DESC
      LIMIT ? OFFSET ?
    `)
    .all(...params, limit, offset);

  res.json({ scans, total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) });
});

app.get('/api/scans/compare', requireAuth, (req, res) => {
  const scanAId = Number(req.query.a);
  const scanBId = Number(req.query.b);
  if (!Number.isInteger(scanAId) || !Number.isInteger(scanBId)) {
    return res.status(400).json({ error: 'Provide valid numeric scan IDs "a" and "b".' });
  }

  const scanA = db.prepare('SELECT s.*, t.name as target_name, t.base_url as target_url FROM scans s JOIN targets t ON t.id = s.target_id WHERE s.id = ?').get(scanAId);
  const scanB = db.prepare('SELECT s.*, t.name as target_name, t.base_url as target_url FROM scans s JOIN targets t ON t.id = s.target_id WHERE s.id = ?').get(scanBId);

  if (!scanA || !scanB) {
    return res.status(404).json({ error: 'One or both scans could not be found.' });
  }

  const findingsA = db.prepare("SELECT * FROM findings WHERE scan_id = ? AND remediation_status != 'FALSE_POSITIVE'").all(scanAId) as FindingRecord[];
  const findingsB = db.prepare("SELECT * FROM findings WHERE scan_id = ? AND remediation_status != 'FALSE_POSITIVE'").all(scanBId) as FindingRecord[];

  const keyOf = (f: FindingRecord) => `${f.scanner_module}::${f.title}::${f.affected_component}`;
  const mapA = new Map(findingsA.map((f) => [keyOf(f), f]));
  const mapB = new Map(findingsB.map((f) => [keyOf(f), f]));

  const newFindings = findingsB.filter((f) => !mapA.has(keyOf(f)));
  const resolvedFindings = findingsA.filter((f) => !mapB.has(keyOf(f)));
  const persistentFindings = findingsB.filter((f) => mapA.has(keyOf(f)));

  res.json({
    baselineScan: scanA,
    comparisonScan: scanB,
    newFindings,
    resolvedFindings,
    persistentFindings,
  });
});

function parseScanSettings(raw: unknown, body: Record<string, unknown>): ScanSettingsConfig | undefined {
  const s = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : null;
  if (!s && body.ai_analysis_enabled === undefined && body.report_enabled === undefined) {
    return undefined;
  }

  const intensityRaw = typeof s?.intensity === 'string' ? s.intensity.trim().toLowerCase() : 'standard';
  if (intensityRaw !== 'conservative' && intensityRaw !== 'standard' && intensityRaw !== 'comprehensive') {
    throw new Error('Scan intensity must be conservative, standard, or comprehensive.');
  }

  let maxDurationSec = 300;
  if (s?.max_duration_sec !== undefined) {
    const n = Number(s.max_duration_sec);
    if (!Number.isFinite(n) || n < 30 || n > 3600) {
      throw new Error('Maximum scan duration must be between 30 and 3600 seconds.');
    }
    maxDurationSec = Math.round(n);
  }

  let rateLimitRps = 5;
  if (s?.rate_limit_rps !== undefined) {
    const n = Number(s.rate_limit_rps);
    if (!Number.isFinite(n) || n < 1 || n > 20) {
      throw new Error('Request rate limit must be between 1 and 20 requests/sec.');
    }
    rateLimitRps = Math.round(n);
  }

  let concurrentLimit = 2;
  if (s?.concurrent_limit !== undefined) {
    const n = Number(s.concurrent_limit);
    if (!Number.isInteger(n) || n < 1 || n > 3) {
      throw new Error('Concurrent task limit must be an integer between 1 and 3.');
    }
    concurrentLimit = n;
  }

  const aiAnalysisEnabled =
    typeof body.ai_analysis_enabled === 'boolean'
      ? body.ai_analysis_enabled
      : typeof body.enable_ai_analysis === 'boolean'
        ? body.enable_ai_analysis
        : typeof s?.ai_analysis_enabled === 'boolean'
          ? s.ai_analysis_enabled
          : true;

  const reportEnabled =
    typeof body.report_enabled === 'boolean'
      ? body.report_enabled
      : typeof s?.report_enabled === 'boolean'
        ? s.report_enabled
        : true;

  return {
    intensity: intensityRaw,
    max_duration_sec: maxDurationSec,
    rate_limit_rps: rateLimitRps,
    concurrent_limit: concurrentLimit,
    follow_redirects: Boolean(s?.follow_redirects),
    ai_analysis_enabled: aiAnalysisEnabled,
    report_enabled: reportEnabled,
  };
}

function parseScanExecutionOptions(body: Record<string, unknown> | undefined): ScanExecutionOptions {
  const options: ScanExecutionOptions = {};
  if (!body) return options;

  const validCustomEngines = new Set<CustomScanEngine>([
    'network',
    'subdomain',
    'web_recon',
    'directory',
    'http',
    'tls',
    'technology',
    'owasp',
    'deep_research',
    'llm',
  ]);

  if (Array.isArray(body.selected_modules)) {
    const rawList = body.selected_modules.filter((m): m is string => typeof m === 'string' && m.trim().length > 0);
    options.rawSelectedModules = rawList;
    const filtered = rawList.filter((m): m is CustomScanEngine => validCustomEngines.has(m as CustomScanEngine));
    if (filtered.length > 0) {
      options.selectedModules = filtered;
    }
  }

  if (typeof body.enable_ai_analysis === 'boolean') {
    options.enableAiAnalysis = body.enable_ai_analysis;
  } else if (typeof body.ai_analysis_enabled === 'boolean') {
    options.enableAiAnalysis = body.ai_analysis_enabled;
  }

  if (typeof body.report_enabled === 'boolean') {
    options.reportEnabled = body.report_enabled;
  }

  const settings = parseScanSettings(body.scan_settings, body);
  if (settings) {
    options.scanSettings = settings;
    if (settings.ai_analysis_enabled !== undefined && options.enableAiAnalysis === undefined) {
      options.enableAiAnalysis = settings.ai_analysis_enabled;
    }
    if (settings.report_enabled !== undefined && options.reportEnabled === undefined) {
      options.reportEnabled = settings.report_enabled;
    }
  }

  if (body.port_options && typeof body.port_options === 'object') {
    const po = body.port_options as Record<string, unknown>;
    options.portOptions = {
      ports: Array.isArray(po.ports) ? po.ports.map(Number).filter((n) => Number.isInteger(n)) : undefined,
      portStart: typeof po.port_start === 'number' ? po.port_start : undefined,
      portEnd: typeof po.port_end === 'number' ? po.port_end : undefined,
      timeoutMs: typeof po.timeout_ms === 'number' ? po.timeout_ms : undefined,
    };
  }

  if (body.directory_options && typeof body.directory_options === 'object') {
    const doOpts = body.directory_options as Record<string, unknown>;
    options.directoryOptions = {
      maxPaths: typeof doOpts.max_paths === 'number' ? doOpts.max_paths : undefined,
      delayMs: typeof doOpts.delay_ms === 'number' ? doOpts.delay_ms : undefined,
      wordlistPaths: Array.isArray(doOpts.wordlist_paths)
        ? doOpts.wordlist_paths.filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
        : undefined,
    };
  }

  if (body.subdomain_options && typeof body.subdomain_options === 'object') {
    const so = body.subdomain_options as Record<string, unknown>;
    options.subdomainOptions = {
      enablePassiveCt: typeof so.enable_passive_ct === 'boolean' ? so.enable_passive_ct : undefined,
      maxCandidates: typeof so.max_candidates === 'number' ? so.max_candidates : undefined,
      timeoutMs: typeof so.timeout_ms === 'number' ? so.timeout_ms : undefined,
    };
  }

  if (body.web_recon_options && typeof body.web_recon_options === 'object') {
    const wo = body.web_recon_options as Record<string, unknown>;
    options.webReconOptions = {
      maxPages: typeof wo.max_pages === 'number' ? wo.max_pages : undefined,
      maxScripts: typeof wo.max_scripts === 'number' ? wo.max_scripts : undefined,
      timeoutMs: typeof wo.timeout_ms === 'number' ? wo.timeout_ms : undefined,
    };
  }

  if (body.owasp_options && typeof body.owasp_options === 'object') {
    const oo = body.owasp_options as Record<string, unknown>;
    const parseAuthCtx = (raw: unknown) => {
      if (!raw || typeof raw !== 'object') return undefined;
      const ctx = raw as Record<string, unknown>;
      const roleLabel = typeof ctx.role_label === 'string' ? ctx.role_label.trim() : 'test-user';
      return {
        roleLabel,
        cookie: typeof ctx.cookie === 'string' && ctx.cookie.trim() ? ctx.cookie.trim() : undefined,
        authorizationHeader:
          typeof ctx.authorization_header === 'string' && ctx.authorization_header.trim()
            ? ctx.authorization_header.trim()
            : undefined,
        customHeaderName:
          typeof ctx.custom_header_name === 'string' && ctx.custom_header_name.trim()
            ? ctx.custom_header_name.trim()
            : undefined,
        customHeaderValue:
          typeof ctx.custom_header_value === 'string' && ctx.custom_header_value.trim()
            ? ctx.custom_header_value.trim()
            : undefined,
      };
    };

    options.owaspOptions = {
      modules: Array.isArray(oo.modules)
        ? (oo.modules.filter((m) => typeof m === 'string') as ScanExecutionOptions['owaspOptions'] extends infer T
            ? T extends { modules?: infer M }
              ? M
              : never
            : never)
        : undefined,
      maxRequests: typeof oo.max_requests === 'number' ? oo.max_requests : undefined,
      delayMs: typeof oo.delay_ms === 'number' ? oo.delay_ms : undefined,
      timeoutMs: typeof oo.timeout_ms === 'number' ? oo.timeout_ms : undefined,
      userContext: parseAuthCtx(oo.user_context),
      adminContext: parseAuthCtx(oo.admin_context),
      protectedEndpoints: Array.isArray(oo.protected_endpoints)
        ? oo.protected_endpoints.filter((e): e is string => typeof e === 'string' && e.trim().length > 0)
        : undefined,
    };
  }
  return options;
}

const ALL_SELECTABLE_MODULE_IDS = new Set([
  'full',
  'network',
  'subdomain',
  'web_recon',
  'directory',
  'technology',
  'http',
  'tls',
  'owasp',
  'deep_research',
  'llm',
]);

function launchProfileScan(profileOverride?: ScanProfile) {
  return (req: AuthenticatedRequest, res: express.Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const validProfiles: ScanProfile[] = [
      'full',
      'network',
      'web',
      'recon',
      'owasp',
      'config',
      'custom',
      'ports',
      'tls',
      'technology',
      'directory',
      'owasp-full',
      'owasp-sqli',
      'owasp-xss',
      'owasp-access-control',
      'owasp-auth',
      'owasp-misconfig',
    ];

    const isUnifiedNewScan =
      !profileOverride &&
      (typeof body.target === 'string' ||
        typeof body.target_type === 'string' ||
        typeof body.project_name === 'string' ||
        typeof body.scan_name === 'string');

    let target: TargetRecord | undefined;
    let profile: ScanProfile = (profileOverride || body.scan_profile) as ScanProfile;
    let projectRecord: ProjectRecord | null = null;
    let scanName: string | null = typeof body.scan_name === 'string' ? body.scan_name.trim() : null;
    const description = typeof body.description === 'string' ? body.description.trim() : null;
    let parsedTargetType: TargetInputType | null = null;
    let targetInputRaw: string | null = null;

    let options: ScanExecutionOptions;
    try {
      options = parseScanExecutionOptions(body);
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid scan settings.' });
    }

    if (isUnifiedNewScan) {
      // 1. Validate Project Name or Project ID
      const projectIdNum = body.project_id !== undefined && body.project_id !== null ? Number(body.project_id) : null;
      const projectNameRaw = typeof body.project_name === 'string' ? body.project_name.trim() : '';

      if (projectIdNum && Number.isInteger(projectIdNum)) {
        const foundProj = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectIdNum) as ProjectRecord | undefined;
        if (!foundProj) {
          return res.status(404).json({ error: 'Selected project not found.' });
        }
        projectRecord = foundProj;
      } else {
        if (!projectNameRaw || projectNameRaw.length < 2 || projectNameRaw.length > 100) {
          return res.status(400).json({ error: 'Project Name must be between 2 and 100 characters.' });
        }
        const existingProj = db
          .prepare('SELECT * FROM projects WHERE LOWER(name) = LOWER(?)')
          .get(projectNameRaw) as ProjectRecord | undefined;
        if (existingProj) {
          projectRecord = existingProj;
        } else {
          const now = new Date().toISOString();
          const ins = db
            .prepare('INSERT INTO projects (name, description, created_by, created_at) VALUES (?, ?, ?, ?)')
            .run(projectNameRaw, description || null, req.user!.id, now);
          projectRecord = db
            .prepare('SELECT * FROM projects WHERE id = ?')
            .get(Number(ins.lastInsertRowid)) as ProjectRecord;
          recordAuditLog(req.user!.id, 'PROJECT_CREATED', `project:${projectRecord.id}`, `Created project "${projectRecord.name}"`);
        }
      }

      // 2. Validate Scan Name
      if (!scanName || scanName.length < 2 || scanName.length > 120) {
        return res.status(400).json({ error: 'Scan Name must be between 2 and 120 characters.' });
      }

      // 3. Validate Target Type & Target Input
      parsedTargetType = parseTargetTypeFromRequest(body.target_type);
      const rawTarget = typeof body.target === 'string' ? body.target.trim() : '';

      if (body.target_id && !rawTarget) {
        const tid = Number(body.target_id);
        if (!Number.isInteger(tid)) {
          return res.status(400).json({ error: 'Invalid target_id.' });
        }
        target = db.prepare('SELECT * FROM targets WHERE id = ?').get(tid) as TargetRecord | undefined;
        if (!target) {
          return res.status(404).json({ error: 'Target not found in authorized allowlist.' });
        }
        targetInputRaw = target.target_input;
        parsedTargetType = parsedTargetType || (target.environment === 'lab' ? 'local_lab' : target.target_type);
      } else {
        if (!parsedTargetType) {
          return res.status(400).json({ error: 'Select a valid Target Type (IP Address, Domain, URL, or Local Lab Target).' });
        }
        if (!rawTarget) {
          return res.status(400).json({ error: 'Target input is required.' });
        }
        targetInputRaw = rawTarget;

        let validated;
        try {
          validated = validateAndNormalizeTarget(rawTarget, parsedTargetType);
        } catch (err) {
          return res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target format.' });
        }

        if (body.authorized === false) {
          return res.status(403).json({
            error: 'Explicit authorization scope confirmation is required before starting a scan.',
          });
        }

        const existingTarget = (
          validated.target_type === 'url'
            ? db
                .prepare('SELECT * FROM targets WHERE base_url = ? ORDER BY id DESC LIMIT 1')
                .get(validated.base_url)
            : db
                .prepare(
                  'SELECT * FROM targets WHERE base_url = ? OR (normalized_host = ? AND target_type = ?) ORDER BY id DESC LIMIT 1'
                )
                .get(validated.base_url, validated.normalized_host, validated.target_type)
        ) as TargetRecord | undefined;

        if (existingTarget) {
          if (!existingTarget.authorized) {
            return res.status(403).json({
              error: 'Target is listed as unauthorized in the security allowlist. Scanning is prohibited.',
            });
          }
          target = existingTarget;
        } else {
          // Brand-new target: strictly require explicit authorization confirmation
          if (body.authorized !== true) {
            return res.status(403).json({
              error: 'Target is not in the authorized allowlist. Confirm explicit authorization scope before launching a scan.',
            });
          }
          const authNote =
            typeof body.authorization_note === 'string' && body.authorization_note.trim().length >= 6
              ? body.authorization_note.trim()
              : `Operator ${req.user!.email} explicitly confirmed authorization for project "${projectRecord.name}" (${scanName}).`;

          const env = parsedTargetType === 'local_lab' ? 'lab' : 'internal';
          const now = new Date().toISOString();
          const insTarget = db
            .prepare(`
              INSERT INTO targets (name, target_input, normalized_host, target_type, base_url, authorized, authorization_note, environment, created_by, created_at)
              VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
            `)
            .run(
              `${projectRecord.name} — ${validated.normalized_host}`,
              validated.target_input,
              validated.normalized_host,
              validated.target_type,
              validated.base_url,
              authNote,
              env,
              req.user!.id,
              now
            );
          const newTargetId = Number(insTarget.lastInsertRowid);
          recordAuditLog(req.user!.id, 'TARGET_ADDED', `target:${newTargetId}`, `Authorized target ${validated.base_url} via New Scan`);
          target = db.prepare('SELECT * FROM targets WHERE id = ?').get(newTargetId) as TargetRecord;
        }
      }

      // 4. Validate Selected Scan Modules
      const rawMods = Array.isArray(body.selected_modules)
        ? body.selected_modules.filter((m): m is string => typeof m === 'string' && m.trim().length > 0)
        : [];
      if (rawMods.length === 0) {
        return res.status(400).json({ error: 'Select at least one scan module before starting.' });
      }
      const invalidMods = rawMods.filter((m) => !ALL_SELECTABLE_MODULE_IDS.has(m));
      if (invalidMods.length > 0) {
        return res.status(400).json({ error: `Unsupported scan module(s): ${invalidMods.join(', ')}` });
      }

      const aiEnabled = options.scanSettings?.ai_analysis_enabled ?? options.enableAiAnalysis ?? true;
      if (rawMods.includes('full')) {
        profile = 'full';
        const mods: CustomScanEngine[] = [
          'subdomain',
          'network',
          'web_recon',
          'technology',
          'directory',
          'http',
          'tls',
          'owasp',
        ];
        if (aiEnabled) mods.push('llm');
        if (rawMods.includes('deep_research')) mods.push('deep_research');
        options.selectedModules = mods;
      } else {
        profile = 'custom';
        const customMods = rawMods.filter((m): m is CustomScanEngine => m !== 'full');
        if (aiEnabled && !customMods.includes('llm')) {
          customMods.push('llm');
        }
        options.selectedModules = customMods;
      }
      options.rawSelectedModules = rawMods;
    } else {
      // Legacy profile endpoint flow (backward compatibility preserved)
      const targetId = Number(body.target_id);
      if (!Number.isInteger(targetId)) {
        return res.status(400).json({ error: 'Valid target_id is required.' });
      }
      if (!validProfiles.includes(profile)) {
        return res.status(400).json({
          error: 'Invalid scan profile.',
        });
      }
      if (profile === 'custom' && (!Array.isArray(body.selected_modules) || body.selected_modules.length === 0)) {
        return res.status(400).json({ error: 'Select at least one scanner engine in selected_modules for a custom scan.' });
      }

      target = db.prepare('SELECT * FROM targets WHERE id = ?').get(targetId) as TargetRecord | undefined;
      if (!target) {
        return res.status(404).json({ error: 'Target not found in authorized allowlist.' });
      }
    }

    if (!target.authorized) {
      return res.status(403).json({ error: 'Scanning prohibited: target is not authorized.' });
    }
    if (!canStartNewScan()) {
      return res.status(429).json({ error: 'Maximum concurrent scan limit reached. Please wait for running scans to finish.' });
    }

    options.projectId = projectRecord?.id ?? null;
    options.projectName = projectRecord?.name ?? null;
    options.scanName = scanName || null;
    options.description = description || null;
    options.targetInputRaw = targetInputRaw || target.target_input;
    options.targetType = parsedTargetType || target.target_type;

    try {
      const scanId = enqueueAndRunScan(target, profile, req.user!.id, options);
      const scan = db
        .prepare(`
          SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
          FROM scans s
          JOIN targets t ON t.id = s.target_id
          WHERE s.id = ?
        `)
        .get(scanId);
      return res.status(202).json({ scan, project: projectRecord, stages: getScanStages(scanId) });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to start scan.';
      const statusCode = msg.includes('already running') ? 409 : 400;
      return res.status(statusCode).json({ error: msg });
    }
  };
}

app.post('/api/scans/:id/cancel', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  try {
    const result = cancelScanExecution(id, req.user!.id);
    return res.json({ scan: result.scan, stages: getScanStages(id) });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to cancel scan.';
    return res.status(msg.includes('not found') ? 404 : 400).json({ error: msg });
  }
});

app.post('/api/scans/:id/recover', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  try {
    const result = recoverInterruptedScan(id, req.user!.id);
    const scan = db
      .prepare(`
        SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
        FROM scans s
        JOIN targets t ON t.id = s.target_id
        WHERE s.id = ?
      `)
      .get(id);
    return res.status(202).json({
      recovered: result.recovered,
      remainingModules: result.remainingModules,
      scan,
      stages: getScanStages(id),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to recover scan.';
    const code = msg.includes('not found') ? 404 : msg.includes('Maximum concurrent') ? 429 : 400;
    return res.status(code).json({ error: msg });
  }
});

app.get('/api/scans/:id/status', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db
    .prepare(`
      SELECT s.id, s.project_id, s.project_name, s.scan_name, s.description, s.target_id,
             s.target_input_raw, s.target_type, s.status, s.scan_profile, s.started_at,
             s.completed_at, s.duration_ms, s.llm_status, s.report_reference, s.error_message,
             t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(id) as Partial<ScanRecord> | undefined;

  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id);

  res.json({
    ...scan,
    progress: getScanProgress(id),
    stages: getScanStages(id),
    executionLogs,
  });
});

app.get('/api/scans/:id/results', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(id) as ScanRecord | undefined;

  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id);
  const rawModules = db
    .prepare('SELECT * FROM scan_module_results WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScanModuleResultRecord[];

  const moduleResults = rawModules.map((m) => ({
    ...m,
    metadata: safeJsonParse(m.metadata_json, null),
  }));
  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id);
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id);
  const llmAnalyses = db.prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC').all(id);
  const correlations = db.prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC').all(id);

  res.json({
    scan,
    findings,
    moduleResults,
    executionLogs,
    assets,
    llmAnalyses,
    correlations,
    stages: getScanStages(id),
    progress: getScanProgress(id),
  });
});

app.get('/api/scans/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(id) as ScanRecord | undefined;

  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id);
  const rawModules = db
    .prepare('SELECT * FROM scan_module_results WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScanModuleResultRecord[];

  const moduleResults = rawModules.map((m) => ({
    ...m,
    metadata: safeJsonParse(m.metadata_json, null),
  }));

  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id);
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id);
  const llmAnalyses = db.prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC').all(id);
  const correlations = db.prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC').all(id);

  res.json({
    scan,
    findings,
    moduleResults,
    executionLogs,
    assets,
    llmAnalyses,
    correlations,
    stages: getScanStages(id),
    progress: getScanProgress(id),
  });
});

app.get('/api/scans/:id/timeline', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });
  const scan = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(id);
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id);
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id);
  const llmAnalyses = db.prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC').all(id);
  const correlations = db.prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC').all(id);

  res.json({
    scan,
    executionLogs,
    assets,
    llmAnalyses,
    correlations,
    stages: getScanStages(id),
    progress: getScanProgress(id),
  });
});

app.get('/api/scans/:id/assets', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id) as ScanAssetRecord[];
  res.json({ scan_id: id, total: assets.length, assets });
});

app.get('/api/scans/:id/coverage', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });
  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const coverage = db.prepare('SELECT * FROM scan_coverage WHERE scan_id = ?').get(id) as ScanCoverageRecord | undefined;
  const executionLogs = db.prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC').all(id);
  res.json({ scan_id: id, coverage: coverage || null, executionLogs });
});

// ---------------- PHASE 5: DISCOVERED ASSETS EXPLORER API ----------------
app.get('/api/assets/discovered', requireAuth, (req, res) => {
  const { asset_type, target_id, scan_id, reachable, search, sort_by, sort_dir } = req.query;
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
  const offset = (page - 1) * limit;

  const conds: string[] = [];
  const params: unknown[] = [];

  if (typeof asset_type === 'string' && asset_type !== 'ALL') {
    const types = asset_type.split(',').map((t) => t.trim()).filter(Boolean);
    if (types.length === 1) {
      conds.push('a.asset_type = ?');
      params.push(types[0]);
    } else if (types.length > 1) {
      conds.push(`a.asset_type IN (${types.map(() => '?').join(', ')})`);
      params.push(...types);
    }
  }
  if (typeof target_id === 'string' && target_id !== 'ALL' && Number.isInteger(Number(target_id))) {
    conds.push('a.target_id = ?');
    params.push(Number(target_id));
  }
  if (typeof scan_id === 'string' && scan_id !== 'ALL' && Number.isInteger(Number(scan_id))) {
    conds.push('a.scan_id = ?');
    params.push(Number(scan_id));
  }
  if (reachable === '1' || reachable === 'true') {
    conds.push('a.reachable = 1');
  } else if (reachable === '0' || reachable === 'false') {
    conds.push('a.reachable = 0');
  }
  if (typeof search === 'string' && search.trim()) {
    conds.push('(a.identifier LIKE ? OR a.metadata_json LIKE ? OR t.name LIKE ?)');
    const q = `%${search.trim()}%`;
    params.push(q, q, q);
  }

  const whereClause = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
  const dirSql = sort_dir === 'asc' ? 'ASC' : 'DESC';
  const orderColMap: Record<string, string> = {
    identifier: 'a.identifier',
    asset_type: 'a.asset_type',
    reachable: 'a.reachable',
    created_at: 'a.created_at',
    scan_id: 'a.scan_id',
  };
  const orderCol = (typeof sort_by === 'string' && orderColMap[sort_by]) || 'a.id';

  const total = (
    db.prepare(`SELECT COUNT(*) as c FROM scan_assets a JOIN targets t ON t.id = a.target_id ${whereClause}`).get(...params) as {
      c: number;
    }
  ).c;

  const assets = db
    .prepare(`
      SELECT a.*, t.name as target_name, t.base_url as target_url, s.scan_profile
      FROM scan_assets a
      JOIN targets t ON t.id = a.target_id
      JOIN scans s ON s.id = a.scan_id
      ${whereClause}
      ORDER BY ${orderCol} ${dirSql}, a.id DESC
      LIMIT ? OFFSET ?
    `)
    .all(...params, limit, offset);

  const typeCountsRows = db
    .prepare('SELECT asset_type, COUNT(DISTINCT identifier) as c FROM scan_assets GROUP BY asset_type')
    .all() as Array<{ asset_type: string; c: number }>;
  const typeCounts: Record<string, number> = {};
  for (const r of typeCountsRows) {
    typeCounts[r.asset_type] = r.c;
  }

  res.json({
    assets,
    total,
    page,
    limit,
    totalPages: Math.max(1, Math.ceil(total / limit)),
    typeCounts,
  });
});

app.post('/api/scans/:id/analyze', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });
  if (scan.status !== 'completed') {
    return res.status(400).json({ error: 'Wait for scan completion before running multi-agent AI analysis.' });
  }

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord | undefined;
  if (!target) return res.status(404).json({ error: 'Associated target not found.' });

  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id) as FindingRecord[];
  const rawModules = db
    .prepare('SELECT * FROM scan_module_results WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScanModuleResultRecord[];

  const reconstructedModules: ScannerModuleResult[] = rawModules.map((m) => ({
    target: target.base_url,
    scan_type: m.module_name,
    timestamp: m.created_at,
    status: (m.status as ScannerModuleResult['status']) || 'completed',
    duration_ms: m.duration_ms,
    tool_used: m.tool_used,
    metadata: safeJsonParse(m.metadata_json, undefined),
    findings: [],
    error: m.error_message || undefined,
  }));

  try {
    const assetSummary = buildAndPersistAssetInventory(id, target, reconstructedModules);
    const result = await runMultiAgentAnalysis({
      scan,
      target,
      assetSummary,
      moduleResults: reconstructedModules,
      findings,
    });

    const llmAnalyses = db.prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC').all(id);
    const correlations = db.prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC').all(id);

    return res.json({
      llmStatus: result.llmStatus,
      llmAnalyses,
      correlations,
      finalMarkdownSummary: result.finalMarkdownSummary,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Multi-agent analysis failed';
    logServerError({
      scanId: id,
      moduleName: 'api_analyze',
      functionName: 'POST /api/scans/:id/analyze',
      errorCategory: 'gemini_error',
      error: err,
      message: msg,
    });
    return res.status(502).json({ error: redactSensitiveText(msg) });
  }
}));

app.post('/api/scans', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan());
app.post('/api/scans/port', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('ports'));
app.post('/api/scans/network', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('network'));
app.post('/api/scans/http', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('web'));
app.post('/api/scans/web', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('web'));
app.post('/api/scans/recon', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('recon'));
app.post('/api/scans/config', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('config'));
app.post('/api/scans/owasp', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp'));
app.post('/api/scans/custom', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('custom'));
app.post('/api/scans/ssl', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('tls'));
app.post('/api/scans/technology', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('technology'));
app.post('/api/scans/directory', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('directory'));
app.post('/api/scans/full', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('full'));

// ---------------- PHASE 3: OWASP VULNERABILITY ASSESSMENT API ----------------
app.post('/api/owasp/scan', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-full'));
app.post('/api/owasp/sqli', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-sqli'));
app.post('/api/owasp/xss', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-xss'));
app.post('/api/owasp/access-control', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-access-control'));
app.post('/api/owasp/authentication', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-auth'));
app.post('/api/owasp/misconfiguration', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), scanLimiter, launchProfileScan('owasp-misconfig'));

app.get('/api/owasp/categories', requireAuth, (req, res) => {
  const scanIdParam = typeof req.query.scan_id === 'string' && Number.isInteger(Number(req.query.scan_id))
    ? Number(req.query.scan_id)
    : null;

  const rows = (scanIdParam
    ? db
        .prepare(`
          SELECT owasp_code, severity, detection_status, verification_status
          FROM findings
          WHERE scan_id = ? AND owasp_code IS NOT NULL AND remediation_status != 'FALSE_POSITIVE'
        `)
        .all(scanIdParam)
    : db
        .prepare(`
          SELECT owasp_code, severity, detection_status, verification_status
          FROM findings
          WHERE owasp_code IS NOT NULL AND remediation_status != 'FALSE_POSITIVE'
        `)
        .all()) as Array<{
    owasp_code: string;
    severity: string;
    detection_status: string | null;
    verification_status: string;
  }>;

  const categories = OWASP_2025_CATEGORIES.map((cat) => {
    const shortPrefix = cat.code.split(':')[0];
    const matched = rows.filter((r) => r.owasp_code === cat.code || r.owasp_code?.startsWith(`${shortPrefix}:`));
    const confirmedCount = matched.filter((r) => (r.detection_status || r.verification_status) === 'CONFIRMED').length;
    const potentialCount = matched.filter(
      (r) => r.detection_status === 'POTENTIAL' || r.verification_status === 'SUSPECTED'
    ).length;
    const notTestedCount = matched.filter((r) => r.detection_status === 'NOT_TESTED').length;

    return {
      ...cat,
      total_findings: matched.length,
      confirmed_count: confirmedCount,
      potential_count: potentialCount,
      not_tested_count: notTestedCount,
    };
  });

  res.json({ categories });
});

app.get('/api/owasp/findings', requireAuth, (req, res) => {
  const { owasp_code, severity, detection_status, confidence, scan_id, target_id, search } = req.query;
  const conditions: string[] = ['f.owasp_code IS NOT NULL'];
  const params: unknown[] = [];

  if (typeof owasp_code === 'string' && owasp_code !== 'ALL') {
    const prefix = owasp_code.split(':')[0];
    conditions.push('(f.owasp_code = ? OR f.owasp_code LIKE ?)');
    params.push(owasp_code, `${prefix}:%`);
  }
  if (typeof severity === 'string' && severity !== 'ALL') {
    conditions.push('f.severity = ?');
    params.push(severity);
  }
  if (typeof detection_status === 'string' && detection_status !== 'ALL') {
    conditions.push('f.detection_status = ?');
    params.push(detection_status);
  }
  if (typeof confidence === 'string' && confidence !== 'ALL') {
    conditions.push('f.confidence = ?');
    params.push(confidence);
  }
  if (typeof scan_id === 'string' && scan_id !== 'ALL' && Number.isInteger(Number(scan_id))) {
    conditions.push('f.scan_id = ?');
    params.push(Number(scan_id));
  }
  if (typeof target_id === 'string' && target_id !== 'ALL' && Number.isInteger(Number(target_id))) {
    conditions.push('f.target_id = ?');
    params.push(Number(target_id));
  }
  if (typeof search === 'string' && search.trim()) {
    conditions.push('(f.title LIKE ? OR f.evidence LIKE ? OR f.affected_component LIKE ? OR f.finding_uid LIKE ?)');
    const q = `%${search.trim()}%`;
    params.push(q, q, q, q);
  }

  const whereClause = `WHERE ${conditions.join(' AND ')}`;
  const findings = db
    .prepare(`
      SELECT f.*, t.name as target_name, t.base_url as target_url
      FROM findings f
      JOIN targets t ON t.id = f.target_id
      ${whereClause}
      ORDER BY
        CASE f.severity
          WHEN 'CRITICAL' THEN 1
          WHEN 'HIGH' THEN 2
          WHEN 'MEDIUM' THEN 3
          WHEN 'LOW' THEN 4
          ELSE 5
        END,
        f.id DESC
      LIMIT 300
    `)
    .all(...params);

  res.json({ findings });
});

app.get('/api/owasp/findings/:finding_id', requireAuth, (req, res) => {
  const param = req.params.finding_id;
  const numericId = Number(param);
  const finding = (Number.isInteger(numericId)
    ? db
        .prepare('SELECT f.*, t.name as target_name, t.base_url as target_url FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.id = ?')
        .get(numericId)
    : db
        .prepare('SELECT f.*, t.name as target_name, t.base_url as target_url FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.finding_uid = ? ORDER BY f.id DESC LIMIT 1')
        .get(param)) as FindingRecord | undefined;

  if (!finding) {
    return res.status(404).json({ error: 'OWASP finding not found.' });
  }
  return res.json({ finding });
});

app.get('/api/owasp/scan/:scan_id', requireAuth, (req, res) => {
  const scanId = Number(req.params.scan_id);
  if (!Number.isInteger(scanId)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url, t.normalized_host
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      WHERE s.id = ?
    `)
    .get(scanId) as ScanRecord | undefined;

  if (!scan) return res.status(404).json({ error: 'OWASP scan not found.' });

  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(scanId) as FindingRecord[];
  const rawModules = db
    .prepare('SELECT * FROM scan_module_results WHERE scan_id = ? ORDER BY id ASC')
    .all(scanId) as ScanModuleResultRecord[];

  const moduleResults = rawModules.map((m) => ({
    ...m,
    metadata: safeJsonParse(m.metadata_json, null),
  }));

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const detectionCounts: Record<string, number> = {};
  for (const f of findings) {
    severityCounts[f.severity] += 1;
    const ds = f.detection_status || f.verification_status;
    detectionCounts[ds] = (detectionCounts[ds] || 0) + 1;
  }

  return res.json({
    scan,
    findings,
    moduleResults,
    severityCounts,
    detectionCounts,
    progress: getScanProgress(scanId),
  });
});

// ---------------- VULNERABILITY MANAGEMENT ----------------
app.get('/api/findings', requireAuth, (req, res) => {
  const {
    severity,
    confidence,
    validation_status,
    verification_status,
    phase6_status,
    remediation_status,
    category,
    cve,
    cwe,
    asset_id,
    scanner_module,
    scan_id,
    target_id,
    date_from,
    date_to,
    search,
    sort_by,
    sort_dir,
  } = req.query;

  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(300, Math.max(1, Number(req.query.limit) || 50));
  const offset = (page - 1) * limit;

  const conditions: string[] = [];
  const params: unknown[] = [];

  if (typeof severity === 'string' && severity !== 'ALL') {
    conditions.push('f.severity = ?');
    params.push(severity);
  }
  if (typeof confidence === 'string' && confidence !== 'ALL') {
    conditions.push('f.confidence = ?');
    params.push(confidence);
  }
  if (typeof validation_status === 'string' && validation_status !== 'ALL') {
    conditions.push('COALESCE(f.validation_status, f.detection_status, f.verification_status) = ?');
    params.push(validation_status);
  }
  if (typeof verification_status === 'string' && verification_status !== 'ALL') {
    conditions.push('f.verification_status = ?');
    params.push(verification_status);
  }
  if (typeof phase6_status === 'string' && phase6_status !== 'ALL') {
    if (phase6_status === 'FALSE_POSITIVE') {
      conditions.push("(f.phase6_status = 'FALSE_POSITIVE' OR f.remediation_status = 'FALSE_POSITIVE')");
    } else {
      conditions.push('COALESCE(f.phase6_status, f.validation_status, f.verification_status) = ?');
      params.push(phase6_status);
    }
  }
  if (typeof remediation_status === 'string' && remediation_status !== 'ALL') {
    conditions.push('f.remediation_status = ?');
    params.push(remediation_status);
  }
  if (typeof category === 'string' && category !== 'ALL') {
    conditions.push('f.category = ?');
    params.push(category);
  }
  if (typeof cve === 'string' && cve !== 'ALL') {
    if (cve === 'HAS_CVE') {
      conditions.push('f.cve_id IS NOT NULL');
    } else {
      conditions.push('f.cve_id = ?');
      params.push(cve);
    }
  }
  if (typeof cwe === 'string' && cwe !== 'ALL') {
    conditions.push('f.cwe_id = ?');
    params.push(cwe);
  }
  if (typeof asset_id === 'string' && asset_id !== 'ALL') {
    conditions.push('f.asset_id = ?');
    params.push(asset_id);
  }
  if (typeof scanner_module === 'string' && scanner_module !== 'ALL') {
    conditions.push('f.scanner_module = ?');
    params.push(scanner_module);
  }
  if (typeof scan_id === 'string' && scan_id !== 'ALL' && Number.isInteger(Number(scan_id))) {
    conditions.push('f.scan_id = ?');
    params.push(Number(scan_id));
  }
  if (typeof target_id === 'string' && target_id !== 'ALL' && Number.isInteger(Number(target_id))) {
    conditions.push('f.target_id = ?');
    params.push(Number(target_id));
  }
  if (typeof date_from === 'string' && date_from.trim()) {
    conditions.push('f.created_at >= ?');
    params.push(date_from.trim());
  }
  if (typeof date_to === 'string' && date_to.trim()) {
    conditions.push('f.created_at <= ?');
    params.push(`${date_to.trim()}T23:59:59.999Z`);
  }
  if (typeof search === 'string' && search.trim()) {
    conditions.push('(f.title LIKE ? OR f.category LIKE ? OR f.evidence LIKE ? OR f.affected_component LIKE ? OR f.finding_uid LIKE ? OR f.cve_id LIKE ? OR f.cwe_id LIKE ?)');
    const q = `%${search.trim()}%`;
    params.push(q, q, q, q, q, q, q);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const dirSql = sort_dir === 'asc' ? 'ASC' : 'DESC';

  const severityCaseSql = `CASE f.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END`;
  const orderColMap: Record<string, string> = {
    severity: severityCaseSql,
    priority: 'COALESCE(f.remediation_priority_rank, 5)',
    cvss: 'COALESCE(f.cvss_score, 0)',
    title: 'f.title',
    confidence: 'f.confidence',
    validation_status: 'COALESCE(f.validation_status, f.verification_status)',
    scanner_module: 'f.scanner_module',
    created_at: 'f.created_at',
    affected_component: 'f.affected_component',
  };
  const orderExpr = (typeof sort_by === 'string' && orderColMap[sort_by]) || severityCaseSql;
  const effectiveDir = sort_by === 'severity' || sort_by === 'priority' || !sort_by ? (sort_dir === 'desc' ? 'DESC' : 'ASC') : dirSql;

  const total = (
    db
      .prepare(`SELECT COUNT(*) as c FROM findings f JOIN targets t ON t.id = f.target_id ${whereClause}`)
      .get(...params) as { c: number }
  ).c;

  const findings = db
    .prepare(`
      SELECT f.*, t.name as target_name, t.base_url as target_url
      FROM findings f
      JOIN targets t ON t.id = f.target_id
      ${whereClause}
      ORDER BY ${orderExpr} ${effectiveDir}, f.id DESC
      LIMIT ? OFFSET ?
    `)
    .all(...params, limit, offset);

  res.json({
    findings,
    total,
    page,
    limit,
    totalPages: Math.max(1, Math.ceil(total / limit)),
  });
});

app.patch('/api/findings/:id', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const status = req.body?.remediation_status as RemediationStatus | undefined;
  const phase6Status = req.body?.phase6_status as string | undefined;
  const validStatuses: RemediationStatus[] = ['OPEN', 'IN_PROGRESS', 'RESOLVED', 'FALSE_POSITIVE'];
  const validPhase6 = ['CONFIRMED', 'POTENTIAL', 'UNVERIFIED', 'INFORMATIONAL', 'NOT_TESTED', 'FALSE_POSITIVE'];

  if (!Number.isInteger(id) || (!status && !phase6Status)) {
    return res.status(400).json({ error: 'Valid finding ID and update field required.' });
  }
  if (status && !validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid remediation_status.' });
  }
  if (phase6Status && !validPhase6.includes(phase6Status)) {
    return res.status(400).json({ error: 'Invalid phase6_status.' });
  }

  const existing = db.prepare('SELECT * FROM findings WHERE id = ?').get(id) as FindingRecord | undefined;
  if (!existing) return res.status(404).json({ error: 'Finding not found.' });

  const now = new Date().toISOString();
  const nextRemStatus = status || (phase6Status === 'FALSE_POSITIVE' ? 'FALSE_POSITIVE' : existing.remediation_status);
  const nextPhase6Status =
    phase6Status ||
    (status === 'FALSE_POSITIVE' ? 'FALSE_POSITIVE' : existing.phase6_status || existing.validation_status || 'POTENTIAL');
  const nextKind =
    phase6Status === 'CONFIRMED' ? 'manually_verified_vulnerability' : existing.finding_kind || 'potential_vulnerability';

  db.prepare(`
    UPDATE findings
    SET remediation_status = ?,
        phase6_status = ?,
        finding_kind = ?,
        last_verified_at = ?,
        updated_at = ?
    WHERE id = ?
  `).run(nextRemStatus, nextPhase6Status, nextKind, now, now, id);
  recordAuditLog(
    req.user!.id,
    'FINDING_UPDATED',
    `finding:${id}`,
    `Updated status (remediation=${nextRemStatus}, verification=${nextPhase6Status})`
  );

  const updated = db.prepare('SELECT f.*, t.name as target_name, t.base_url as target_url FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.id = ?').get(id);
  return res.json({ finding: updated });
});

// ---------------- GEMINI AI SECURITY ENGINE ----------------
app.post('/api/ai/explain-finding/:id', requireAuth, verifyCsrf, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid finding ID.' });

  const finding = db
    .prepare('SELECT f.*, t.name as target_name, t.base_url as target_url FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.id = ?')
    .get(id) as FindingRecord | undefined;

  if (!finding) return res.status(404).json({ error: 'Finding not found.' });

  try {
    const analysis = await generateFindingExplanation(finding);
    const now = new Date().toISOString();
    db.prepare('UPDATE findings SET ai_explanation = ?, ai_remediation_code = ?, updated_at = ? WHERE id = ?').run(
      JSON.stringify(analysis),
      analysis.secure_code_example,
      now,
      id
    );
    const updated = db
      .prepare('SELECT f.*, t.name as target_name, t.base_url as target_url FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.id = ?')
      .get(id);
    return res.json({ analysis, finding: updated });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'AI analysis failed';
    return res.status(502).json({ error: msg });
  }
});

app.post('/api/ai/summarize-scan/:id', requireAuth, verifyCsrf, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });
  if (scan.status !== 'completed') {
    return res.status(400).json({ error: 'Wait for scan completion before generating AI executive summary.' });
  }

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord;
  const findings = db.prepare("SELECT * FROM findings WHERE scan_id = ? AND remediation_status != 'FALSE_POSITIVE'").all(id) as FindingRecord[];

  try {
    const summary = await generateScanExecutiveSummary(scan, target, findings);
    db.prepare('UPDATE scans SET ai_summary = ? WHERE id = ?').run(summary, id);
    return res.json({ ai_summary: summary });
  } catch (err) {
    return res.status(502).json({ error: err instanceof Error ? err.message : 'AI summary failed' });
  }
});

app.post('/api/ai/chat', requireAuth, verifyCsrf, async (req, res) => {
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  const scanId = req.body?.scan_id ? Number(req.body.scan_id) : null;

  if (!question || question.length > 1500) {
    return res.status(400).json({ error: 'Question must be between 1 and 1500 characters.' });
  }

  let scan: ScanRecord | null = null;
  let target: TargetRecord | null = null;
  let findings: FindingRecord[] = [];

  if (scanId && Number.isInteger(scanId)) {
    scan = (db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId) as ScanRecord | undefined) || null;
    if (scan) {
      target = (db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord | undefined) || null;
      findings = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(scanId) as FindingRecord[];
    }
  } else {
    findings = db.prepare('SELECT * FROM findings ORDER BY id DESC LIMIT 30').all() as FindingRecord[];
  }

  try {
    const answer = await answerFindingQuestion(question, scan, target, findings);
    return res.json({ answer });
  } catch (err) {
    return res.status(502).json({ error: err instanceof Error ? err.message : 'AI Q&A failed' });
  }
});

// ---------------- PHASE 4: DEEP VULNERABILITY RESEARCH ENGINE ----------------
app.get('/api/research/presets', requireAuth, (_req, res) => {
  res.json({ presets: AUTHORIZED_RESEARCH_PRESETS });
});

app.get('/api/research/sessions', requireAuth, (_req, res) => {
  const sessions = db
    .prepare(
      `SELECT rs.*, s.scan_profile, t.name as target_name, t.base_url as target_url,
              (SELECT COUNT(*) FROM research_hypotheses rh WHERE rh.session_id = rs.id) as hypothesis_count
       FROM research_sessions rs
       LEFT JOIN scans s ON s.id = rs.scan_id
       LEFT JOIN targets t ON t.id = rs.target_id
       ORDER BY rs.id DESC
       LIMIT 30`
    )
    .all();
  res.json({ sessions });
});

app.get('/api/research/sessions/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid research session ID.' });
  const session = db
    .prepare(
      `SELECT rs.*, s.scan_profile, t.name as target_name, t.base_url as target_url
       FROM research_sessions rs
       LEFT JOIN scans s ON s.id = rs.scan_id
       LEFT JOIN targets t ON t.id = rs.target_id
       WHERE rs.id = ?`
    )
    .get(id);
  if (!session) return res.status(404).json({ error: 'Research session not found.' });
  const hypotheses = db
    .prepare('SELECT * FROM research_hypotheses WHERE session_id = ? ORDER BY id ASC')
    .all(id);
  res.json({ session, hypotheses });
});

app.post('/api/research/run', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
  const scanId = req.body?.scan_id ? Number(req.body.scan_id) : null;
  const targetId = req.body?.target_id ? Number(req.body.target_id) : null;
  const codebaseScope = typeof req.body?.codebase_scope === 'string' && req.body.codebase_scope.trim()
    ? req.body.codebase_scope.trim()
    : 'server/labRoutes.ts';
  const enableOsvLookup = Boolean(req.body?.enable_osv_lookup);
  const enableBenignLocalHttp = Boolean(req.body?.enable_benign_local_http);
  const enableAiReasoning = req.body?.enable_ai_reasoning !== false;

  try {
    const out = await runDeepResearchSession({
      scanId,
      targetId,
      codebaseScope,
      enableOsvLookup,
      enableBenignLocalHttp,
      enableAiReasoning,
      createdBy: req.user!.id,
    });
    const session = db.prepare('SELECT * FROM research_sessions WHERE id = ?').get(out.sessionId);
    const hypotheses = db.prepare('SELECT * FROM research_hypotheses WHERE session_id = ? ORDER BY id ASC').all(out.sessionId);
    return res.status(201).json({ session, hypotheses, llmStatus: out.llmStatus, errorNote: out.errorNote || null });
  } catch (err) {
    return res.status(400).json({ error: err instanceof Error ? err.message : 'Deep research execution failed' });
  }
});

app.post(
  '/api/research/sessions/:id/hypotheses/:hypId/revisit',
  requireAuth,
  verifyCsrf,
  requireRole(['admin', 'analyst']),
  async (req: AuthenticatedRequest, res) => {
    const sessionId = Number(req.params.id);
    const hypId = Number(req.params.hypId);
    const note = typeof req.body?.evidence_note === 'string' ? req.body.evidence_note.trim() : '';
    if (!Number.isInteger(sessionId) || !Number.isInteger(hypId) || !note) {
      return res.status(400).json({ error: 'Valid session ID, hypothesis ID, and evidence_note are required.' });
    }
    try {
      const updated = await revisitResearchHypothesis(sessionId, hypId, note, req.user!.id);
      return res.json(updated);
    } catch (err) {
      return res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to revisit hypothesis' });
    }
  }
);

app.get('/api/research/sessions/:id/report/json', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid research session ID.' });
  const session = db.prepare('SELECT * FROM research_sessions WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!session) return res.status(404).json({ error: 'Research session not found.' });
  const hypotheses = db.prepare('SELECT * FROM research_hypotheses WHERE session_id = ? ORDER BY id ASC').all(id);

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="aegisvapt-phase4-research-${id}.json"`);
  return res.send(
    JSON.stringify(
      {
        exported_at: new Date().toISOString(),
        report_schema_version: 'phase4-1.0',
        executive_summary: session.executive_summary,
        software_inventory: safeJsonParse(session.software_inventory_json, []),
        technology_and_dependency_analysis: safeJsonParse(session.dependency_analysis_json, []),
        source_code_review_results: safeJsonParse(session.code_review_summary_json, {}),
        security_sensitive_components: safeJsonParse(session.sensitive_components_json, []),
        vulnerability_hypotheses: hypotheses,
        known_cve_correlations: safeJsonParse(session.advisory_correlations_json, []),
        rejected_advisories: safeJsonParse(session.rejected_advisories_json, []),
        cross_source_correlations: safeJsonParse(session.cross_correlations_json, []),
        safe_validation_results: safeJsonParse(session.safe_validation_summary_json, {}),
        rejected_false_positives: safeJsonParse(session.rejected_false_positives_json, []),
        quality_control_summary: safeJsonParse(session.quality_control_summary_json, {}),
        remaining_uncertainties: safeJsonParse(session.remaining_uncertainties_json, []),
      },
      null,
      2
    )
  );
});

app.get('/api/research/sessions/:id/report/pdf', requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid research session ID.' });
  const session = db.prepare('SELECT * FROM research_sessions WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!session) return res.status(404).json({ error: 'Research session not found.' });
  const hypotheses = db
    .prepare('SELECT * FROM research_hypotheses WHERE session_id = ? ORDER BY id ASC')
    .all(id) as Array<Record<string, unknown>>;

  try {
    const pdfBuf = await buildDeepResearchPdfBuffer({ session, hypotheses });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="aegisvapt-phase4-research-${id}.pdf"`);
    return res.send(pdfBuf);
  } catch (err) {
    return res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build Phase 4 PDF report' });
  }
});

// ---------------- REPORTS & EXPORTS ----------------
app.get('/api/reports/scan/:id/pdf', requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord;
  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id) as FindingRecord[];
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id) as ScanAssetRecord[];
  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScannerExecutionLogRecord[];
  const llmAnalyses = db
    .prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as LlmAnalysisRecord[];
  const correlations = db
    .prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as FindingCorrelationRecord[];
  const coverage = db
    .prepare('SELECT * FROM scan_coverage WHERE scan_id = ?')
    .get(id) as ScanCoverageRecord | undefined;

  try {
    const pdfBuf = await buildScanPdfBuffer(scan, target, findings, {
      assets,
      executionLogs,
      llmAnalyses,
      correlations,
      coverage: coverage || null,
    });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="aegisvapt-scan-${scan.id}.pdf"`);
    return res.send(pdfBuf);
  } catch (err) {
    return res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build PDF report' });
  }
});

app.get('/api/reports/scan/:id/html', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord;
  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id) as FindingRecord[];
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id) as ScanAssetRecord[];
  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScannerExecutionLogRecord[];
  const llmAnalyses = db
    .prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as LlmAnalysisRecord[];
  const correlations = db
    .prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as FindingCorrelationRecord[];
  const coverage = db
    .prepare('SELECT * FROM scan_coverage WHERE scan_id = ?')
    .get(id) as ScanCoverageRecord | undefined;

  const html = buildScanHtmlReport(scan, target, findings, {
    assets,
    executionLogs,
    llmAnalyses,
    correlations,
    coverage: coverage || null,
  });

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;");
  res.setHeader('Content-Disposition', `attachment; filename="aegisvapt-scan-${scan.id}.html"`);
  return res.send(html);
});

app.get('/api/reports/scan/:id/json', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid scan ID.' });

  const scan = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as ScanRecord | undefined;
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(scan.target_id) as TargetRecord;
  const findings = db.prepare('SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC').all(id) as FindingRecord[];
  const assets = db.prepare('SELECT * FROM scan_assets WHERE scan_id = ? ORDER BY id ASC').all(id) as ScanAssetRecord[];
  const executionLogs = db
    .prepare('SELECT * FROM scanner_execution_logs WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as ScannerExecutionLogRecord[];
  const llmAnalyses = db
    .prepare('SELECT * FROM llm_analyses WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as LlmAnalysisRecord[];
  const correlations = db
    .prepare('SELECT * FROM finding_correlations WHERE scan_id = ? ORDER BY id ASC')
    .all(id) as FindingCorrelationRecord[];
  const coverage = db
    .prepare('SELECT * FROM scan_coverage WHERE scan_id = ?')
    .get(id) as ScanCoverageRecord | undefined;

  const enrichedFindings = findings.map((f) => {
    const parsedAi = safeJsonParse<Record<string, unknown>>(f.ai_explanation, {});
    const storedKs = safeJsonParse<Array<Record<string, unknown>>>(f.knowledge_sources_json, []);
    const ksList =
      Array.isArray(parsedAi.knowledge_sources) && parsedAi.knowledge_sources.length > 0
        ? parsedAi.knowledge_sources
        : storedKs.length > 0
          ? storedKs
          : toKnowledgeAttributions(retrieveKnowledgeForFindingSync(f, 2));
    const retest = Array.isArray(parsedAi.retest_recommendations)
      ? parsedAi.retest_recommendations
      : [
          (ksList[0] as { retest_recommendation?: string } | undefined)?.retest_recommendation ||
            `Re-run ${f.scanner_module} against ${f.affected_component}`,
        ];
    return {
      ...f,
      simple_english_explanation:
        typeof parsedAi.simple_english_explanation === 'string'
          ? parsedAi.simple_english_explanation
          : typeof parsedAi.plain_explanation === 'string'
            ? parsedAi.plain_explanation
            : null,
      false_positive_considerations:
        typeof parsedAi.false_positive_considerations === 'string'
          ? parsedAi.false_positive_considerations
          : (ksList[0] as { false_positive_indicators?: string } | undefined)?.false_positive_indicators || null,
      retest_recommendation: retest,
      knowledge_sources: ksList,
    };
  });

  const findingLinks = db
    .prepare(
      `SELECT fkl.*, vk.title as knowledge_title, ss.repository, ss.file_path, ss.author, ss.license
       FROM finding_knowledge_links fkl
       JOIN findings f ON f.id = fkl.finding_id
       JOIN vulnerability_knowledge vk ON vk.knowledge_id = fkl.knowledge_id
       JOIN skill_sources ss ON ss.source_id = vk.source_id
       WHERE f.scan_id = ?
       ORDER BY fkl.id ASC`
    )
    .all(id);

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="aegisvapt-scan-${scan.id}.json"`);
  return res.send(
    JSON.stringify(
      {
        exported_at: new Date().toISOString(),
        report_schema_version: '2.2',
        target: {
          id: target.id,
          name: target.name,
          base_url: target.base_url,
          normalized_host: target.normalized_host,
          environment: target.environment,
          authorization_note: target.authorization_note,
        },
        scan,
        scan_coverage: coverage || null,
        asset_inventory: {
          total_assets: assets.length,
          subdomains: assets.filter((a) => a.asset_type === 'subdomain'),
          hosts: assets.filter((a) => a.asset_type === 'host'),
          ports_and_services: assets.filter((a) => a.asset_type === 'port_service'),
          endpoints: assets.filter((a) => a.asset_type === 'endpoint'),
          parameters: assets.filter((a) => a.asset_type === 'parameter'),
          forms: assets.filter((a) => a.asset_type === 'form'),
          directories: assets.filter((a) => a.asset_type === 'directory'),
          technologies: assets.filter((a) => a.asset_type === 'technology'),
        },
        execution_timeline: executionLogs,
        findings: enrichedFindings,
        finding_knowledge_links: findingLinks,
        finding_correlations: correlations,
        llm_multi_agent_analyses: llmAnalyses,
      },
      null,
      2
    )
  );
});

app.get('/api/reports/history/json', requireAuth, (_req, res) => {
  const scans = db
    .prepare(`
      SELECT s.*, t.name as target_name, t.base_url as target_url
      FROM scans s
      JOIN targets t ON t.id = s.target_id
      ORDER BY s.id DESC
    `)
    .all();
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="aegisvapt-scan-history.json"');
  return res.send(JSON.stringify({ exported_at: new Date().toISOString(), scans }, null, 2));
});

app.get('/api/audit-logs', requireAuth, (_req, res) => {
  const logs = db
    .prepare(`
      SELECT a.*, u.email as user_email
      FROM audit_logs a
      LEFT JOIN users u ON u.id = a.user_id
      ORDER BY a.id DESC
      LIMIT 60
    `)
    .all();
  res.json({ logs });
});

// ---------------- SYSTEM HEALTH & RELIABILITY MONITORING ----------------
app.get('/api/system/health', requireAuth, asyncHandler(async (_req, res) => {
  const dbHealth = checkDatabaseHealth();
  const geminiHealth = getGeminiHealthSnapshot();
  const workerMetrics = getOrchestratorHealthMetrics();
  const tools = await detectToolAvailability();

  const failedScans = (db.prepare("SELECT COUNT(*) as c FROM scans WHERE status = 'failed'").get() as { c: number }).c;
  const interruptedScans = (
    db.prepare("SELECT COUNT(*) as c FROM scans WHERE recovery_status IN ('interrupted', 'failed_recoverable')").get() as {
      c: number;
    }
  ).c;
  const timedOutModules = (
    db.prepare("SELECT COUNT(*) as c FROM scanner_execution_logs WHERE status = 'timeout'").get() as { c: number }
  ).c;
  const failedModules = (
    db.prepare("SELECT COUNT(*) as c FROM scanner_execution_logs WHERE status = 'failed'").get() as { c: number }
  ).c;
  const unresolvedErrors = (
    db.prepare('SELECT COUNT(*) as c FROM error_logs WHERE resolved = 0').get() as { c: number }
  ).c;
  const totalScans = (db.prepare('SELECT COUNT(*) as c FROM scans').get() as { c: number }).c;
  const recentErrors = getRecentErrorLogs({ limit: 30 });

  const overallStatus =
    dbHealth.status === 'error'
      ? 'degraded'
      : geminiHealth.status === 'error' || interruptedScans > 0 || unresolvedErrors > 5
        ? 'degraded'
        : 'healthy';

  res.json({
    status: overallStatus,
    checkedAt: new Date().toISOString(),
    uptimeSeconds: Math.round(process.uptime()),
    backend: {
      status: 'healthy',
      nodeVersion: process.version,
      pid: process.pid,
    },
    database: dbHealth,
    gemini: geminiHealth,
    scannerEngine: {
      status: workerMetrics.activeScans <= workerMetrics.maxConcurrentScans ? 'healthy' : 'busy',
      tools,
    },
    backgroundWorker: workerMetrics,
    counters: {
      totalScans,
      activeScans: workerMetrics.activeScans,
      interruptedScans,
      failedScans,
      timedOutModules,
      failedModules,
      unresolvedErrors,
    },
    recentErrors,
  });
}));

app.get('/api/errors', requireAuth, (req, res) => {
  const category = typeof req.query.category === 'string' && req.query.category !== 'ALL' ? req.query.category : undefined;
  const moduleName = typeof req.query.module_name === 'string' && req.query.module_name !== 'ALL' ? req.query.module_name : undefined;
  const resolved =
    req.query.resolved === 'true' ? true : req.query.resolved === 'false' ? false : undefined;
  const scanId =
    typeof req.query.scan_id === 'string' && Number.isInteger(Number(req.query.scan_id))
      ? Number(req.query.scan_id)
      : undefined;
  const limit = Number(req.query.limit) || 100;

  const errors = getRecentErrorLogs({ category, moduleName, resolved, scanId, limit });
  res.json({ errors });
});

app.patch('/api/errors/:id/resolve', requireAuth, verifyCsrf, requireRole(['admin', 'analyst']), (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid error log ID.' });
  const ok = resolveErrorLog(id);
  if (!ok) return res.status(404).json({ error: 'Error log entry not found.' });
  return res.json({ resolved: true, id });
});

// ---------------- WEB VULNERABILITY KNOWLEDGE ENGINE ----------------
app.get('/api/knowledge/overview', requireAuth, asyncHandler(async (_req, res) => {
  await ensureBaselineKnowledgeSeeded();
  res.json({ overview: getKnowledgeOverviewMetrics(), repository_url: TARGET_GITHUB_REPO });
}));

app.get('/api/knowledge/categories', requireAuth, asyncHandler(async (_req, res) => {
  await ensureBaselineKnowledgeSeeded();
  const categories = db
    .prepare(
      `SELECT vc.category_id, vc.category_name, vc.description,
              COUNT(vk.knowledge_id) as knowledge_count
       FROM vulnerability_categories vc
       LEFT JOIN vulnerability_knowledge vk ON vk.category_id = vc.category_id
       GROUP BY vc.category_id
       ORDER BY vc.category_id ASC`
    )
    .all();
  res.json({ categories });
}));

app.get('/api/knowledge/search', requireAuth, asyncHandler(async (req, res) => {
  await ensureBaselineKnowledgeSeeded();
  const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const category = typeof req.query.category === 'string' && req.query.category !== 'ALL' ? req.query.category : undefined;
  const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 28));
  const useGemini = req.query.semantic === 'gemini';

  const items = await searchKnowledgeBase(q, {
    categoryName: category,
    topK: limit,
    useGeminiEmbedding: useGemini,
  });
  res.json({ items, total: items.length });
}));

app.get('/api/knowledge/items/:id', requireAuth, asyncHandler(async (req, res) => {
  await ensureBaselineKnowledgeSeeded();
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid knowledge ID.' });

  const item = db
    .prepare(
      `SELECT vk.*, vc.category_name, ss.repository, ss.file_path, ss.author, ss.license
       FROM vulnerability_knowledge vk
       JOIN vulnerability_categories vc ON vc.category_id = vk.category_id
       JOIN skill_sources ss ON ss.source_id = vk.source_id
       WHERE vk.knowledge_id = ?`
    )
    .get(id);

  if (!item) return res.status(404).json({ error: 'Knowledge record not found.' });

  const versions = db
    .prepare('SELECT * FROM knowledge_versions WHERE knowledge_id = ? ORDER BY version DESC')
    .all(id);
  const embeddings = db
    .prepare('SELECT embedding_id, embedding_model, created_at FROM knowledge_embeddings WHERE knowledge_id = ?')
    .all(id);

  res.json({ item, versions, embeddings });
}));

app.get('/api/knowledge/sync-history', requireAuth, asyncHandler(async (_req, res) => {
  await ensureBaselineKnowledgeSeeded();
  const history = getSyncHistory(30);
  const rejectedSources = db
    .prepare(
      `SELECT source_id, repository, file_path, author, license, rejection_reason, last_synced
       FROM skill_sources
       WHERE review_status = 'rejected'
       ORDER BY source_id DESC
       LIMIT 50`
    )
    .all();
  res.json({ history, rejected_sources: rejectedSources });
}));

app.post(
  '/api/knowledge/sync',
  requireAuth,
  verifyCsrf,
  requireRole(['admin']),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const useGemini = Boolean(req.body?.use_gemini_embeddings);
    const result = await syncGitHubBugBountySkillsRepository({
      preferGeminiEmbeddings: useGemini,
    });
    recordAuditLog(
      req.user!.id,
      'KNOWLEDGE_SYNC',
      TARGET_GITHUB_REPO,
      `Synced ${TARGET_GITHUB_REPO}: status=${result.status}, processed=${result.files_processed}, accepted=${result.files_accepted}, rejected=${result.files_rejected}, duplicates=${result.duplicates_skipped}`
    );
    res.json({
      sync: result,
      overview: getKnowledgeOverviewMetrics(),
    });
  })
);

app.post(
  '/api/knowledge/ingest',
  requireAuth,
  verifyCsrf,
  requireRole(['admin']),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const filePath = typeof req.body?.file_path === 'string' ? req.body.file_path.trim() : '';
    const content = typeof req.body?.content === 'string' ? req.body.content : '';
    const repository =
      typeof req.body?.repository === 'string' && req.body.repository.trim()
        ? req.body.repository.trim()
        : TARGET_GITHUB_REPO;
    const author = typeof req.body?.author === 'string' && req.body.author.trim() ? req.body.author.trim() : 'S1N6H';
    const license =
      typeof req.body?.license === 'string' && req.body.license.trim()
        ? req.body.license.trim()
        : 'Repository License';

    if (!filePath || !content) {
      return res.status(400).json({ error: 'Both file_path and Markdown content are required.' });
    }
    await ensureBaselineKnowledgeSeeded();
    const result = await ingestMarkdownSkillDocuments({
      repository,
      documents: [{ filePath, content, author, license }],
      defaultAuthor: author,
      defaultLicense: license,
      recordSyncHistory: true,
    });
    recordAuditLog(
      req.user!.id,
      'KNOWLEDGE_INGEST',
      filePath,
      `Ingested skill markdown ${filePath}: accepted=${result.files_accepted}, rejected=${result.files_rejected}, duplicates=${result.duplicates_skipped}`
    );
    return res.status(result.files_rejected > 0 && result.files_accepted === 0 ? 422 : 201).json({
      sync: result,
      overview: getKnowledgeOverviewMetrics(),
    });
  })
);

// Explicit JSON 404 handler for unknown /api/* routes so clients never receive HTML error pages
app.use('/api/*', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// Global Express JSON error middleware
app.use((err: unknown, req: express.Request, res: express.Response, _next: express.NextFunction) => {
  const isSyntaxErr = err instanceof SyntaxError && 'status' in err;
  const status = isSyntaxErr ? 400 : 500;
  const rawMessage = err instanceof Error ? err.message : 'Unexpected server error';
  const cleanMessage = isSyntaxErr ? 'Invalid JSON request payload.' : redactSensitiveText(rawMessage);

  if (!isSyntaxErr) {
    logServerError({
      moduleName: 'express_api',
      functionName: `${req.method} ${req.path}`,
      errorCategory: 'internal_server_error',
      error: err,
      message: cleanMessage,
    });
  }

  if (res.headersSent) return;
  res.status(status).json({ error: cleanMessage });
});

// ---------------- VITE / STATIC SPA SERVING ----------------
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR === 'true' ? false : undefined,
        ws: process.env.DISABLE_HMR === 'true' ? false : undefined,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/lab')) return next();
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const httpServer = app.listen(PORT, HOST, () => {
    console.log(`AegisVAPT server listening on http://${HOST}:${PORT}`);
  });
  httpServer.on('error', (err) => {
    console.error('[AegisVAPT] HTTP server listen error:', err);
    process.exit(1);
  });
}

if (!process.env.NODE_TEST_CONTEXT && process.env.AEGIS_TEST_IMPORT !== '1') {
  process.on('unhandledRejection', (reason) => {
    const msg = redactSensitiveText(reason instanceof Error ? reason.message : String(reason));
    console.error('[AegisVAPT] Unhandled promise rejection:', msg);
    logServerError({
      moduleName: 'process',
      functionName: 'unhandledRejection',
      errorCategory: 'unhandled_rejection',
      error: reason,
      message: msg,
    });
  });

  startServer().catch((err) => {
    console.error('Fatal server startup error:', err);
    process.exit(1);
  });
}

export { app };

