import './testDbSetup.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import { labRouter } from '../server/labRoutes.ts';
import { parseTargetTypeFromRequest, validateAndNormalizeTarget } from '../server/security.ts';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { db, closeDatabaseGracefully } = await import('../server/db.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

async function startTestAppServer() {
  const { app } = await import('../server.ts');
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address() as { port: number };
  return { server: srv, baseUrl: `http://127.0.0.1:${addr.port}` };
}

async function startIsolatedLabServer() {
  const labApp = express();
  labApp.use('/lab', labRouter);
  const srv = http.createServer(labApp);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address() as { port: number };
  return { server: srv, labUrl: `http://127.0.0.1:${addr.port}/lab`, port: addr.port };
}

async function waitForScanDone(baseUrl: string, token: string, scanId: number, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await fetch(`${baseUrl}/api/scans/${scanId}/status`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      status: string;
      stages: Array<{ stage_key: string; status: string }>;
      report_reference: string | null;
    };
    if (data.status === 'completed' || data.status === 'failed' || data.status === 'cancelled') {
      return data;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for Scan #${scanId}`);
}

test('New Scan Target Validation: strict type matching without silent input mutation', () => {
  assert.equal(parseTargetTypeFromRequest('IP Address'), 'ip');
  assert.equal(parseTargetTypeFromRequest('Domain'), 'domain');
  assert.equal(parseTargetTypeFromRequest('URL'), 'url');
  assert.equal(parseTargetTypeFromRequest('Local Lab Target'), 'local_lab');
  assert.equal(parseTargetTypeFromRequest('unknown'), null);

  const ipRes = validateAndNormalizeTarget('127.0.0.1', 'ip');
  assert.equal(ipRes.target_type, 'ip');
  assert.equal(ipRes.normalized_host, '127.0.0.1');

  const domainRes = validateAndNormalizeTarget('example.org', 'domain');
  assert.equal(domainRes.target_type, 'domain');
  assert.equal(domainRes.normalized_host, 'example.org');

  const urlRes = validateAndNormalizeTarget('http://127.0.0.1:3000/lab', 'url');
  assert.equal(urlRes.target_type, 'url');
  assert.equal(urlRes.base_url, 'http://127.0.0.1:3000/lab');

  // Strict mismatch rejections
  assert.throws(() => validateAndNormalizeTarget('http://127.0.0.1:3000', 'ip'), /IPv4/i);
  assert.throws(() => validateAndNormalizeTarget('127.0.0.1', 'domain'), /Domain target type/i);
  assert.throws(() => validateAndNormalizeTarget('example.org', 'url'), /http:\/\/ or https:\/\//i);
  assert.throws(() => validateAndNormalizeTarget('http://169.254.169.254/latest/meta-data/', 'url'));
});

test('End-to-End New Scan Workflow: projects, authorization, validation, execution stages, cancellation, and PDF report', async () => {
  const { server: apiServer, baseUrl } = await startTestAppServer();
  const { server: labServer, labUrl, port: labPort } = await startIsolatedLabServer();

  let createdUserId: number | null = null;
  let createdProjectId: number | null = null;
  const createdTargetIds: number[] = [];

  try {
    // 1. Register isolated analyst account
    const email = `newscan_tester_${Date.now()}@aegisvapt.local`;
    const regRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, name: 'New Scan QA', password: 'StrongTestPassword#2026' }),
    });
    assert.equal(regRes.status, 201);
    const regData = (await regRes.json()) as {
      user: { id: number };
      sessionToken: string;
      csrfToken: string;
    };
    createdUserId = regData.user.id;
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regData.sessionToken}`,
      'X-CSRF-Token': regData.csrfToken,
    };

    // 2. Create project & verify duplicate handling
    const projectName = `QA Project ${Date.now()}`;
    const projCreateRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: projectName, description: 'Automated workflow test project' }),
    });
    assert.equal(projCreateRes.status, 201);
    const projCreateData = (await projCreateRes.json()) as { project: { id: number; name: string } };
    createdProjectId = projCreateData.project.id;

    const projDupRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: projectName }),
    });
    assert.equal(projDupRes.status, 200);
    const projDupData = (await projDupRes.json()) as { project: { id: number }; existing?: boolean };
    assert.equal(projDupData.project.id, createdProjectId);
    assert.equal(projDupData.existing, true);

    // 3. Reject malformed inputs (missing scan_name, target_type mismatch, empty modules, bad limits)
    const badMissingName = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'x',
        target_type: 'url',
        target: labUrl,
        authorized: true,
        selected_modules: ['http'],
      }),
    });
    assert.equal(badMissingName.status, 400);

    const badMismatch = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'Mismatch Test',
        target_type: 'ip',
        target: labUrl,
        authorized: true,
        selected_modules: ['http'],
      }),
    });
    assert.equal(badMismatch.status, 400);

    const badEmptyModules = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'No Modules Test',
        target_type: 'url',
        target: labUrl,
        authorized: true,
        selected_modules: [],
      }),
    });
    assert.equal(badEmptyModules.status, 400);

    const badSettings = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'Bad Duration Test',
        target_type: 'url',
        target: labUrl,
        authorized: true,
        selected_modules: ['http'],
        scan_settings: { max_duration_sec: 9999 },
      }),
    });
    assert.equal(badSettings.status, 400);

    // 4. Reject unauthorized new target (403)
    const unauthTargetRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'Unauthorized Scope Test',
        target_type: 'url',
        target: labUrl,
        authorized: false,
        selected_modules: ['http'],
      }),
    });
    assert.equal(unauthTargetRes.status, 403);

    // 5. Launch authorized scan against ephemeral isolated /lab endpoint
    const launchRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        project_name: projectName,
        scan_name: 'Initial Web & Tech Assessment',
        description: 'Testing unified New Scan endpoint',
        target_type: 'url',
        target: labUrl,
        authorized: true,
        authorization_note: 'Local ephemeral HTTP lab test fixture',
        selected_modules: ['http', 'technology'],
        scan_settings: {
          intensity: 'conservative',
          max_duration_sec: 120,
          rate_limit_rps: 5,
          concurrent_limit: 1,
          follow_redirects: false,
          ai_analysis_enabled: false,
          report_enabled: true,
        },
      }),
    });
    assert.equal(launchRes.status, 202);
    const launchData = (await launchRes.json()) as {
      scan: { id: number; target_id: number; project_name: string; scan_name: string };
      stages: Array<{ stage_key: string; status: string }>;
    };
    createdTargetIds.push(launchData.scan.target_id);
    assert.equal(launchData.scan.project_name, projectName);
    assert.equal(launchData.scan.scan_name, 'Initial Web & Tech Assessment');
    assert.equal(launchData.stages.length, 10);

    // Poll until completed
    const completedStatus = await waitForScanDone(baseUrl, regData.sessionToken, launchData.scan.id);
    assert.equal(completedStatus.status, 'completed');
    assert.equal(completedStatus.report_reference, `/api/reports/scan/${launchData.scan.id}/pdf`);

    const stageMap = new Map(completedStatus.stages.map((s) => [s.stage_key, s.status]));
    assert.equal(stageMap.get('target_validation'), 'completed');
    assert.equal(stageMap.get('web_assessment'), 'completed');
    assert.equal(stageMap.get('report_generation'), 'completed');
    assert.equal(stageMap.get('network_assessment'), 'skipped');
    assert.equal(stageMap.get('gemini_ai_analysis'), 'skipped');

    // Download generated PDF report
    const pdfRes = await fetch(`${baseUrl}${completedStatus.report_reference}`, {
      headers: { Authorization: `Bearer ${regData.sessionToken}` },
    });
    assert.equal(pdfRes.status, 200);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 4).toString('ascii'), '%PDF');

    // Verify scan history filtering by project_id & search by scan_name
    const histRes = await fetch(
      `${baseUrl}/api/scans?project_id=${createdProjectId}&search=${encodeURIComponent('Initial Web')}`,
      { headers: { Authorization: `Bearer ${regData.sessionToken}` } }
    );
    assert.equal(histRes.status, 200);
    const histData = (await histRes.json()) as { scans: Array<{ id: number; scan_name: string }> };
    assert.equal(histData.scans.length, 1);
    assert.equal(histData.scans[0].id, launchData.scan.id);

    // 6. Launch a multi-engine scan and test cancellation
    const secondLaunchRes = await fetch(`${baseUrl}/api/scans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        project_id: createdProjectId,
        scan_name: 'Multi-Engine Cancellation Check',
        target_type: 'url',
        target: labUrl,
        authorized: true,
        selected_modules: ['subdomain', 'network', 'web_recon', 'directory', 'http', 'tls', 'owasp'],
        scan_settings: {
          intensity: 'standard',
          max_duration_sec: 120,
          rate_limit_rps: 2,
          concurrent_limit: 1,
          ai_analysis_enabled: false,
          report_enabled: true,
        },
        port_options: { ports: [labPort], timeout_ms: 400 },
      }),
    });
    assert.equal(secondLaunchRes.status, 202);
    const secondData = (await secondLaunchRes.json()) as { scan: { id: number } };

    // Immediately cancel & verify final state
    const cancelRes = await fetch(`${baseUrl}/api/scans/${secondData.scan.id}/cancel`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.ok(cancelRes.status === 200 || cancelRes.status === 400);
    const secondFinal = await waitForScanDone(baseUrl, regData.sessionToken, secondData.scan.id);
    if (cancelRes.status === 200) {
      assert.equal(secondFinal.status, 'cancelled');
    } else {
      assert.equal(secondFinal.status, 'completed');
    }
  } finally {
    if (createdUserId) {
      db.prepare('DELETE FROM audit_logs WHERE user_id = ?').run(createdUserId);
      db.prepare('DELETE FROM scans WHERE created_by = ?').run(createdUserId);
      db.prepare('DELETE FROM research_sessions WHERE created_by = ?').run(createdUserId);
      for (const tid of createdTargetIds) {
        db.prepare('DELETE FROM targets WHERE id = ?').run(tid);
      }
      db.prepare('DELETE FROM targets WHERE created_by = ?').run(createdUserId);
      if (createdProjectId) {
        db.prepare('DELETE FROM projects WHERE id = ?').run(createdProjectId);
      }
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(createdUserId);
      db.prepare('DELETE FROM users WHERE id = ?').run(createdUserId);
    }
    labServer.closeAllConnections?.();
    apiServer.closeAllConnections?.();
    await new Promise<void>((resolve) => labServer.close(() => resolve()));
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
  }
});
