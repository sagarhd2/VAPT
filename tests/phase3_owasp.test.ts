import './testDbSetup.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  buildEvidenceFinding,
  deduplicateFindings,
  redactSensitiveData,
} from '../server/scanners/owasp/evidenceEngine.ts';
import { runOwaspOrchestratedAssessment } from '../server/scanners/owasp/owaspOrchestrator.ts';
import { analyzeReflectionContext } from '../server/scanners/owasp/xssEngine.ts';
import type { TargetRecord } from '../server/types.ts';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { db, initDatabase, closeDatabaseGracefully } = await import('../server/db.ts');
const { enqueueAndRunScan } = await import('../server/orchestrator.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

function startFixtureServer(): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const parsed = new URL(req.url || '/', 'http://127.0.0.1');

      if (req.method === 'OPTIONS') {
        res.writeHead(204, { Allow: 'GET, POST, OPTIONS, TRACE' });
        res.end();
        return;
      }

      if (parsed.pathname === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'fixture_sid=secret_cookie_value_999; Path=/',
          'Access-Control-Allow-Origin': '*',
          'X-Debug-Token': 'dbg-1234',
        });
        res.end(`<!doctype html>
          <html><body>
            <a href="/search?q=hello">Search</a>
            <a href="/encoded?q=hello">Encoded</a>
            <a href="/plain?q=hello">Plain</a>
            <a href="/item?id=1">SQLi Item</a>
            <a href="/crash?x=1">Crash 500</a>
            <a href="/profile?id=1">Profile</a>
            <form action="/login" method="POST">
              <input type="text" name="username" />
              <input type="password" name="password" />
            </form>
            <script src="https://cdn.example.com/app.js"></script>
          </body></html>`);
        return;
      }

      if (parsed.pathname === '/search') {
        const q = parsed.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<p>Result: ${q}</p>`);
        return;
      }

      if (parsed.pathname === '/encoded') {
        const raw = parsed.searchParams.get('q') || '';
        const enc = raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<p>Safe: ${enc}</p>`);
        return;
      }

      if (parsed.pathname === '/plain') {
        const q = parsed.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`Plain text: ${q}`);
        return;
      }

      if (parsed.pathname === '/item') {
        const id = parsed.searchParams.get('id') || '1';
        if (id.includes("'") || id.includes('"')) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('SQLITE_ERROR: near "\'": syntax error');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`Item ${id}`);
        return;
      }

      if (parsed.pathname === '/crash') {
        const x = parsed.searchParams.get('x') || '1';
        if (x.includes("'")) {
          // Deliberate generic 500 WITHOUT any DB syntax error string
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('Internal Error Occurred');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OK');
        return;
      }

      if (parsed.pathname === '/profile') {
        const id = parsed.searchParams.get('id') || '1';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id, owner_tag: `user-${id}` }));
        return;
      }

      if (parsed.pathname === '/protected') {
        const role = req.headers['x-test-role'];
        if (role === 'admin') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }

      res.writeHead(404);
      res.end('Not Found');
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') throw new Error('Failed to bind');
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((resClose) => server.close(() => resClose())),
      });
    });
  });
}

test('Evidence Engine redacts sensitive secrets and deduplicates findings', () => {
  const raw = 'Authorization: Bearer secret_jwt_token_123; Set-Cookie: session=abc999xyz; HttpOnly password=SuperSecret123';
  const redacted = redactSensitiveData(raw);
  assert.equal(redacted.includes('secret_jwt_token_123'), false);
  assert.equal(redacted.includes('abc999xyz'), false);
  assert.equal(redacted.includes('SuperSecret123'), false);
  assert.equal(redacted.includes('[REDACTED]'), true);

  const f1 = buildEvidenceFinding({
    owasp_code: 'A05:2025',
    category: 'Injection',
    title: 'Duplicate Finding Check',
    scanner_module: 'SQLI_ENGINE',
    affected_url: 'http://127.0.0.1:3000/lab/item?id=',
    http_method: 'GET',
    parameter: 'id',
    severity: 'HIGH',
    confidence: 'MEDIUM',
    detection_status: 'POTENTIAL',
    technical_description: 'Test',
    evidence: 'Short evidence',
    expected_behavior: 'Parameterized',
    actual_behavior: 'Error',
    impact: 'High',
    remediation: 'Use params',
    limitations: 'None',
  });
  const f2 = { ...f1, evidence: 'Detailed longer evidence snippet', detection_status: 'CONFIRMED' as const };
  const deduped = deduplicateFindings([f1, f2]);
  assert.equal(deduped.length, 1);
  assert.equal(deduped[0].detection_status, 'CONFIRMED');
  assert.equal(deduped[0].cvss_score, null);
});

test('XSS Reflection Analyzer distinguishes HTML, attribute, JS, encoded, and plain-text contexts', () => {
  const prefix = 'aegisXssProbe913';
  const marker = `${prefix}<>"'`;

  assert.equal(analyzeReflectionContext(`<p>${marker}</p>`, 'text/html', prefix, marker), 'unsafe_html_body');
  assert.equal(analyzeReflectionContext(`<input value="${marker}">`, 'text/html', prefix, marker), 'unsafe_html_attribute');
  assert.equal(analyzeReflectionContext(`<script>const x = '${marker}';</script>`, 'text/html', prefix, marker), 'unsafe_js_context');
  assert.equal(analyzeReflectionContext(`<p>${prefix}&lt;&gt;&quot;&#39;</p>`, 'text/html', prefix, marker), 'properly_encoded');
  assert.equal(analyzeReflectionContext(`Plain ${marker}`, 'text/plain', prefix, marker), 'plain_text_non_html');
});

test('Full Phase 3 OWASP Orchestrator runs accurately against local vulnerable fixture', async () => {
  const srv = await startFixtureServer();
  try {
    const report = await runOwaspOrchestratedAssessment(srv.url, '127.0.0.1', 'owasp-full', {
      userContext: { roleLabel: 'user', customHeaderName: 'X-Test-Role', customHeaderValue: 'user' },
      adminContext: { roleLabel: 'admin', customHeaderName: 'X-Test-Role', customHeaderValue: 'admin' },
      protectedEndpoints: ['/protected'],
      delayMs: 5,
    });

    assert.ok(report.modules.length >= 8);
    const titles = report.normalized_findings.map((f) => f.title);

    // 1. SQLi error indicator found on ?id=, while ?x= HTTP 500 alone is NOT labeled SQLi
    const sqliHit = report.normalized_findings.find((f) => f.scanner_module === 'SQLI_ENGINE' && f.parameter === 'id');
    assert.ok(sqliHit, 'Expected SQLi indicator on ?id=');
    assert.equal(sqliHit.detection_status, 'POTENTIAL');

    const crashHit = report.normalized_findings.find((f) => f.scanner_module === 'SQLI_ENGINE' && f.parameter === 'x');
    assert.ok(crashHit, 'Expected A10 error handling finding for ?x= HTTP 500');
    assert.equal(crashHit.owasp_code, 'A10:2025');

    // 2. XSS distinguishes unencoded /search vs encoded /encoded vs plain-text /plain
    const unencodedXss = report.normalized_findings.find(
      (f) => f.scanner_module === 'XSS_ENGINE' && f.affected_component.includes('/search')
    );
    assert.equal(unencodedXss?.detection_status, 'POTENTIAL');

    const encodedXss = report.normalized_findings.find(
      (f) => f.scanner_module === 'XSS_ENGINE' && f.affected_component.includes('/encoded')
    );
    assert.equal(encodedXss?.detection_status, 'OBSERVATION');
    assert.equal(encodedXss?.severity, 'INFO');

    const plainXss = report.normalized_findings.find(
      (f) => f.scanner_module === 'XSS_ENGINE' && f.affected_component.includes('/plain')
    );
    assert.equal(plainXss?.detection_status, 'INFORMATIONAL');

    // 3. Cookie secret value redacted & missing flags detected
    const cookieFinding = report.normalized_findings.find(
      (f) => f.scanner_module === 'AUTH_SESSION_ENGINE' && f.title.includes('fixture_sid')
    );
    assert.ok(cookieFinding);
    assert.equal(cookieFinding.evidence.includes('secret_cookie_value_999'), false);

    // 4. Access control protected endpoint & IDOR indicator
    assert.ok(titles.some((t) => t.includes('IDOR') || t.includes('Access Control')));

    // 5. Misconfiguration OPTIONS TRACE & debug header
    assert.ok(titles.some((t) => t.includes('OPTIONS')));
    assert.ok(titles.some((t) => t.includes('Debug')));

    // 6. A09 explicitly marked NOT_TESTED
    const loggingFinding = report.normalized_findings.find((f) => f.owasp_code === 'A09:2025');
    assert.equal(loggingFinding?.detection_status, 'NOT_TESTED');
  } finally {
    await srv.close();
  }
});

test('Phase 3 DB persistence & orchestrator store OWASP findings without breaking Phase 1/2 schema', async () => {
  initDatabase();
  const srv = await startFixtureServer();
  try {
    const adminUser = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get() as { id: number };
    const now = new Date().toISOString();
    const tInsert = db
      .prepare(
        "INSERT INTO targets (name, target_input, normalized_host, target_type, base_url, authorized, authorization_note, environment, created_by, created_at) VALUES (?, ?, '127.0.0.1', 'url', ?, 1, 'Automated Phase 3 test fixture', 'lab', ?, ?)"
      )
      .run('Phase 3 Test Fixture', srv.url, srv.url, adminUser.id, now);
    const targetId = Number(tInsert.lastInsertRowid);
    const target = db.prepare('SELECT * FROM targets WHERE id = ?').get(targetId) as TargetRecord;

    const scanId = enqueueAndRunScan(target, 'owasp-sqli', adminUser.id);
    assert.ok(scanId > 0);

    // Poll until background scan finishes (max 8s)
    let status = 'running';
    for (let i = 0; i < 40; i++) {
      const row = db.prepare('SELECT status FROM scans WHERE id = ?').get(scanId) as { status: string };
      status = row.status;
      if (status === 'completed' || status === 'failed') break;
      await new Promise((r) => setTimeout(r, 150));
    }

    assert.equal(status, 'completed');
    const savedFindings = db.prepare('SELECT * FROM findings WHERE scan_id = ?').all(scanId) as Array<{
      finding_uid: string | null;
      owasp_code: string | null;
      detection_status: string | null;
    }>;
    assert.ok(savedFindings.length >= 1);
    assert.ok(savedFindings[0].finding_uid?.startsWith('AEGIS-'));
    assert.ok(savedFindings[0].owasp_code?.startsWith('A'));
    assert.ok(savedFindings[0].detection_status);

    // Clean up test fixture target (cascade cleans scan + findings)
    db.prepare('DELETE FROM targets WHERE id = ?').run(targetId);
  } finally {
    await srv.close();
  }
});
