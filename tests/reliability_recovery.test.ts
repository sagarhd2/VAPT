import './testDbSetup.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import express from 'express';
import { labRouter } from '../server/labRoutes.ts';
import { assertSafeOutboundUrl } from '../server/security.ts';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { db, initDatabase, closeDatabaseGracefully } = await import('../server/db.ts');
const { redactSensitiveText, logServerError, getRecentErrorLogs } = await import('../server/errorLogger.ts');
const { classifyGeminiError, extractAndParseJsonObject, getGeminiHealthSnapshot } = await import('../server/geminiClient.ts');
const { enqueueAndRunScan, cancelScanExecution, recoverInterruptedScan } = await import('../server/orchestrator.ts');
const { runPortScan } = await import('../server/scanners/portScanner.ts');
const { runWebReconScan } = await import('../server/scanners/webReconScanner.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

async function startIsolatedLabServer() {
  const labApp = express();
  labApp.use('/lab', labRouter);
  const srv = http.createServer(labApp);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address() as { port: number };
  return { server: srv, labUrl: `http://127.0.0.1:${addr.port}/lab`, port: addr.port };
}

async function startTestAppServer() {
  const { app } = await import('../server.ts');
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address() as { port: number };
  return { server: srv, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('SQLite auto-quarantine and schema recovery handles malformed DB + dirty WAL/SHM cleanly', () => {
  const corruptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-corrupt-db-'));
  const corruptDbPath = path.join(corruptDir, 'corrupt.db');
  try {
    fs.writeFileSync(corruptDbPath, 'CORRUPT_SQLITE_HEADER_BYTES_FOR_TESTING_RECOVERY_000000');
    fs.writeFileSync(`${corruptDbPath}-wal`, 'CORRUPT_WAL_BYTES');
    fs.writeFileSync(`${corruptDbPath}-shm`, 'CORRUPT_SHM_BYTES');

    const probeScript = `
      import('./server/db.ts').then(({ initDatabase, getDbRecoveryInfo, db, closeDatabaseGracefully }) => {
        initDatabase();
        const info = getDbRecoveryInfo();
        const errLogs = db.prepare("SELECT error_category, recovery_status FROM error_logs").all();
        const out = JSON.stringify({ info, errLogs, open: db.open });
        closeDatabaseGracefully();
        console.log(out);
      });
    `;

    const stdout = execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', probeScript], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        AEGIS_DB_PATH: corruptDbPath,
        AEGIS_TEST_IMPORT: '1',
      },
      encoding: 'utf8',
    });

    const parsed = JSON.parse(stdout.trim().split('\n').pop() || '{}') as {
      info: { recoveredFromCorruption: boolean; quarantineDir: string | null };
      errLogs: Array<{ error_category: string; recovery_status: string }>;
      open: boolean;
    };

    assert.equal(parsed.open, true);
    assert.equal(parsed.info.recoveredFromCorruption, true);
    assert.ok(parsed.info.quarantineDir && fs.existsSync(parsed.info.quarantineDir));
    assert.ok(parsed.errLogs.some((e) => e.error_category === 'database_corruption'));
  } finally {
    fs.rmSync(corruptDir, { recursive: true, force: true });
  }
});

test('Scanner and DNS resilience: unreachable targets fail explicitly without hanging or fabricating success', async () => {
  await assert.rejects(
    () => assertSafeOutboundUrl('http://169.254.169.254/latest/meta-data/', '169.254.169.254'),
    /Blocked destination host/i
  );

  const portRes = await runPortScan('nonexistent.invalid.testdomain.local', 'http://nonexistent.invalid.testdomain.local', {
    ports: [80],
    timeoutMs: 300,
  });
  assert.equal(portRes.status, 'failed');
  assert.match(portRes.error || '', /DNS resolution failed/i);

  const reconRes = await runWebReconScan('http://127.0.0.1:1', '127.0.0.1', { maxPages: 2, timeoutMs: 400 });
  assert.equal(reconRes.status, 'failed');
  assert.ok(reconRes.error && reconRes.error.length > 0);
});

test('Gemini resilience: classifies auth, hard quota vs rate limit, malformed JSON, and preserves redaction', () => {
  assert.equal(classifyGeminiError(new Error('401 Unauthorized invalid api key')).category, 'gemini_auth_error');
  assert.equal(classifyGeminiError(new Error('401 Unauthorized invalid api key')).retryable, false);

  const hardQuota = classifyGeminiError(new Error('429 RESOURCE_EXHAUSTED daily quota exceeded'));
  assert.equal(hardQuota.category, 'gemini_quota_exhausted');
  assert.equal(hardQuota.retryable, false);

  const rateLimit = classifyGeminiError(new Error('HTTP 429 Too Many Requests try again shortly'));
  assert.equal(rateLimit.category, 'gemini_rate_limit');
  assert.equal(rateLimit.retryable, true);

  assert.throws(() => extractAndParseJsonObject(''), /Empty response/);
  assert.throws(() => extractAndParseJsonObject('not valid json at all'), /Malformed JSON/);

  const extracted = extractAndParseJsonObject('```json\n{"status":"ok","count":2}\n```');
  assert.equal(extracted.status, 'ok');
  assert.equal(extracted.count, 2);

  const snapshot = getGeminiHealthSnapshot();
  assert.equal(snapshot.model, 'gemini-4-hydrogen');

  const redacted = redactSensitiveText(
    'Failed call with GEMINI_API_KEY=AIzaSyTestSecretKey1234567890123 and Bearer jwt_secret_token_999'
  );
  assert.ok(!redacted.includes('AIzaSyTestSecretKey1234567890123'));
  assert.ok(!redacted.includes('jwt_secret_token_999'));
  assert.ok(redacted.includes('[REDACTED]'));
});

test('Interrupted scan recovery preserves prior findings without duplication and resumes remaining modules', async () => {
  initDatabase();
  const { server: labServer, labUrl } = await startIsolatedLabServer();
  const { server: apiServer, baseUrl } = await startTestAppServer();

  try {
    const adminUser = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get() as { id: number };
    const now = new Date().toISOString();
    const targetIns = db
      .prepare(
        `INSERT INTO targets (name, target_input, normalized_host, target_type, base_url, authorized, authorization_note, environment, created_by, created_at)
         VALUES (?, ?, '127.0.0.1', 'url', ?, 1, 'Recovery test fixture', 'lab', ?, ?)`
      )
      .run('Recovery Fixture Lab', labUrl, labUrl, adminUser.id, now);
    const targetId = Number(targetIns.lastInsertRowid);

    // Seed an interrupted scan with 1 completed module (HTTP_SECURITY) + 1 existing finding + remaining WEB_RECON stage
    const scanConfig = JSON.stringify({
      selectedModules: ['http', 'web_recon'],
      enableAiAnalysis: false,
      reportEnabled: false,
    });
    const stages = [
      {
        stage_key: 'target_validation',
        label: 'Target validation',
        engine_name: 'TARGET_VALIDATION',
        status: 'completed',
        items_discovered: 1,
        duration_ms: 5,
        error_message: null,
        started_at: now,
        completed_at: now,
      },
      {
        stage_key: 'host_verification',
        label: 'Host verification',
        engine_name: 'HOST_VERIFICATION',
        status: 'completed',
        items_discovered: 1,
        duration_ms: 10,
        error_message: null,
        started_at: now,
        completed_at: now,
      },
      {
        stage_key: 'endpoint_discovery',
        label: 'Endpoint discovery',
        engine_name: 'WEB_RECON',
        status: 'interrupted',
        items_discovered: 0,
        duration_ms: 0,
        error_message: 'Interrupted by server restart',
        started_at: now,
        completed_at: now,
      },
      {
        stage_key: 'web_assessment',
        label: 'Web assessment',
        engine_name: 'HTTP_SECURITY',
        status: 'completed',
        items_discovered: 1,
        duration_ms: 12,
        error_message: null,
        started_at: now,
        completed_at: now,
      },
    ];

    const scanIns = db
      .prepare(
        `INSERT INTO scans (target_id, scan_name, target_input_raw, target_type, scan_profile, status, recovery_status, started_at, completed_at, tools_used, selected_modules_json, configuration_json, stages_json, created_by)
         VALUES (?, 'Interrupted Recovery Scan', ?, 'url', 'custom', 'failed', 'interrupted', ?, ?, '["HTTP Security"]', '["http","web_recon"]', ?, ?, ?)`
      )
      .run(targetId, labUrl, now, now, scanConfig, JSON.stringify(stages), adminUser.id);
    const scanId = Number(scanIns.lastInsertRowid);

    db.prepare(
      `INSERT INTO scan_module_results (scan_id, module_name, status, duration_ms, tool_used, metadata_json, created_at)
       VALUES (?, 'HTTP_SECURITY', 'completed', 12, 'HTTP Security', '{}', ?)`
    ).run(scanId, now);

    db.prepare(
      `INSERT INTO findings (
        scan_id, target_id, finding_uid, title, category, owasp_code, scanner_module,
        severity, confidence, verification_status, detection_status, validation_status,
        remediation_status, remediation_priority, affected_component, evidence,
        impact, business_impact, remediation, limitations, created_at, updated_at
      ) VALUES (?, ?, 'AEGIS-PRE-1', 'Existing Pre-Crash Header Finding', 'Security Misconfiguration', 'A02:2025', 'HTTP_SECURITY',
        'LOW', 'HIGH', 'OBSERVED', 'CONFIRMED', 'CONFIRMED', 'OPEN', 'P3', ?, 'Missing X-Frame-Options',
        'Clickjacking risk', 'Low', 'Add X-Frame-Options', 'Header observation', ?, ?)`
    ).run(scanId, targetId, labUrl, now, now);

    // Log a secret-bearing error to test sanitization & /api/errors + /api/system/health
    logServerError({
      scanId,
      moduleName: 'test_harness',
      functionName: 'recoveryTest',
      errorCategory: 'server_restart_interruption',
      message: 'Synthetic interruption with GEMINI_API_KEY=AIzaSyDummyLeakKey09876543210',
      recoveryStatus: 'recoverable',
    });

    // Register a fresh analyst user via HTTP to verify /api/system/health, /api/errors, /api/scans/:id/recover, and error status codes
    const email = `reliability_${Date.now()}@aegis-test.local`;
    const regRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Reliability Tester', email, password: 'TestUser#2026!' }),
    });
    assert.equal(regRes.status, 201);
    const regData = (await regRes.json()) as { sessionToken: string; csrfToken: string; user: { id: number } };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regData.sessionToken}`,
      'X-CSRF-Token': regData.csrfToken,
    };

    // Unauthenticated access returns 401 JSON
    const unauthHealth = await fetch(`${baseUrl}/api/system/health`);
    assert.equal(unauthHealth.status, 401);

    // Unknown API path returns 404 JSON
    const notFoundApi = await fetch(`${baseUrl}/api/nonexistent-endpoint-check`, { headers: authHeaders });
    assert.equal(notFoundApi.status, 404);
    const notFoundBody = (await notFoundApi.json()) as { error: string };
    assert.ok(notFoundBody.error);

    // Invalid JSON returns clean 400 JSON
    const badJsonRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: '{not-valid-json',
    });
    assert.equal(badJsonRes.status, 400);

    // Trigger recovery via POST /api/scans/:id/recover
    const recRes = await fetch(`${baseUrl}/api/scans/${scanId}/recover`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(recRes.status, 202);
    const recBody = (await recRes.json()) as { recovered: boolean; remainingModules: string[] };
    assert.equal(recBody.recovered, true);
    assert.ok(recBody.remainingModules.includes('web_recon'));
    assert.ok(!recBody.remainingModules.includes('http'));

    // Wait for recovered scan to finish
    let finalStatus = 'running';
    for (let i = 0; i < 40; i++) {
      const stRes = await fetch(`${baseUrl}/api/scans/${scanId}/status`, {
        headers: { Authorization: `Bearer ${regData.sessionToken}` },
      });
      const stData = (await stRes.json()) as { status: string };
      finalStatus = stData.status;
      if (finalStatus === 'completed' || finalStatus === 'failed') break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.equal(finalStatus, 'completed');

    // Verify existing pre-crash finding was preserved exactly once without duplication
    const preserved = db
      .prepare("SELECT * FROM findings WHERE scan_id = ? AND title = 'Existing Pre-Crash Header Finding'")
      .all(scanId);
    assert.equal(preserved.length, 1);

    // Verify /api/system/health and /api/errors with redaction + resolve action
    const healthRes = await fetch(`${baseUrl}/api/system/health`, {
      headers: { Authorization: `Bearer ${regData.sessionToken}` },
    });
    assert.equal(healthRes.status, 200);
    const healthData = (await healthRes.json()) as {
      database: { status: string; integrityCheck: string };
      gemini: { model: string };
      counters: { totalScans: number };
    };
    assert.equal(healthData.database.integrityCheck, 'ok');
    assert.equal(healthData.gemini.model, 'gemini-4-hydrogen');
    assert.ok(healthData.counters.totalScans >= 1);

    const errRes = await fetch(`${baseUrl}/api/errors?scan_id=${scanId}`, {
      headers: { Authorization: `Bearer ${regData.sessionToken}` },
    });
    assert.equal(errRes.status, 200);
    const errBody = (await errRes.json()) as { errors: Array<{ id: number; error_message: string; resolved: number }> };
    assert.ok(errBody.errors.length >= 1);
    assert.ok(!errBody.errors[0].error_message.includes('AIzaSyDummyLeakKey09876543210'));

    const resolveRes = await fetch(`${baseUrl}/api/errors/${errBody.errors[0].id}/resolve`, {
      method: 'PATCH',
      headers: authHeaders,
    });
    assert.equal(resolveRes.status, 200);
    const recentAfterResolve = getRecentErrorLogs({ scanId });
    assert.equal(recentAfterResolve.find((e) => e.id === errBody.errors[0].id)?.resolved, 1);

    // Test AbortController cancellation through orchestrator directly
    const targetRow = db.prepare('SELECT * FROM targets WHERE id = ?').get(targetId) as never;
    const cancelScanId = enqueueAndRunScan(targetRow, 'web', adminUser.id, { enableAiAnalysis: false, reportEnabled: false });
    const cancelOut = cancelScanExecution(cancelScanId, adminUser.id);
    assert.equal(cancelOut.scan.status, 'cancelled');
    // Allow background promise microtasks/finally to settle before deleting target or closing DB
    await new Promise((r) => setTimeout(r, 250));

    // Also verify direct recoverInterruptedScan validation for already completed scan throws cleanly
    assert.throws(() => recoverInterruptedScan(scanId, adminUser.id), /already completed/i);

    db.prepare('DELETE FROM targets WHERE id = ?').run(targetId);
  } finally {
    labServer.closeAllConnections?.();
    apiServer.closeAllConnections?.();
    await new Promise<void>((resolve) => labServer.close(() => resolve()));
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
  }
});
