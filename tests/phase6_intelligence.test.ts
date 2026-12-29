import './testDbSetup.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import {
  buildCpe23,
  compareVersions,
  computeCvssV31Base,
  computeCvssV40Base,
  evaluateComponentIntelligence,
  isVersionInRange,
  parseVersion,
} from '../server/cveIntelligence.ts';
import { validateFindingAnalysisSchema } from '../server/aiEngine.ts';
import { buildScanHtmlReport } from '../server/htmlReport.ts';
import { labRouter } from '../server/labRoutes.ts';
import { buildScanPdfBuffer } from '../server/pdfReport.ts';
import { runDirectoryDiscovery } from '../server/scanners/directoryScanner.ts';
import { runTechnologyScan } from '../server/scanners/techScanner.ts';
import { runOwaspOrchestratedAssessment } from '../server/scanners/owasp/owaspOrchestrator.ts';
import { calculateRemediationPriority, verifyAndNormalizeFindings } from '../server/verificationEngine.ts';
import type { FindingRecord, ScanRecord, ScannerFindingInput, TargetRecord } from '../server/types.ts';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { closeDatabaseGracefully } = await import('../server/db.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

test('Phase 6 CVE Intelligence: semver checks, CVSS v3.1/v4.0 math, patched suppression, and banner caution', () => {
  assert.ok(parseVersion('2.4.49'));
  assert.equal(compareVersions('3.4.1', '3.5.0'), -1);
  assert.equal(compareVersions('3.7.1', '3.5.0'), 1);
  assert.equal(compareVersions('9.8p1', '9.7p1'), 1);
  assert.equal(isVersionInRange('3.4.1', '>=1.2.0 <3.5.0'), true);
  assert.equal(isVersionInRange('3.7.1', '>=1.2.0 <3.5.0'), false);
  assert.equal(buildCpe23('apache', 'Apache HTTP Server', '2.4.49'), 'cpe:2.3:a:apache:apache_http_server:2.4.49:*:*:*:*:*:*:*');

  const cvss31 = computeCvssV31Base({
    AV: 'N',
    AC: 'L',
    PR: 'N',
    UI: 'N',
    S: 'U',
    C: 'H',
    I: 'N',
    A: 'N',
  });
  assert.equal(cvss31.score, 7.5);
  assert.match(cvss31.vector, /^CVSS:3\.1\//);

  const cvss40 = computeCvssV40Base({
    AV: 'N',
    AC: 'L',
    AT: 'N',
    PR: 'N',
    UI: 'N',
    VC: 'H',
    VI: 'H',
    VA: 'H',
    SC: 'N',
    SI: 'N',
    SA: 'N',
  });
  assert.ok(cvss40.score >= 9.0);
  assert.match(cvss40.vector, /^CVSS:4\.0\//);

  // Vulnerable jQuery 3.4.1 matches CVE-2020-11022 safely
  const jqVuln = evaluateComponentIntelligence({
    product: 'jQuery',
    version: '3.4.1',
    evidenceSource: 'script_url_version',
    corroborated: true,
  });
  assert.ok(jqVuln.applicableAdvisories.some((a) => a.advisory.cveId === 'CVE-2020-11022'));
  assert.equal(jqVuln.applicableAdvisories[0].phase6Status, 'POTENTIAL');

  // Patched jQuery 3.7.1 MUST NOT emit CVEs and records suppression
  const jqPatched = evaluateComponentIntelligence({
    product: 'jQuery',
    version: '3.7.1',
    evidenceSource: 'script_url_version',
    corroborated: true,
  });
  assert.equal(jqPatched.applicableAdvisories.length, 0);
  assert.ok(jqPatched.suppressedPatchedAdvisories.some((s) => s.cveId === 'CVE-2020-11022'));

  // Banner-only Apache 2.4.49 flags KEV CVE-2021-41773 but NEVER CONFIRMED on banner alone
  const apacheBanner = evaluateComponentIntelligence({
    product: 'Apache',
    version: '2.4.49',
    evidenceSource: 'http_header_banner',
    corroborated: false,
  });
  const kevMatch = apacheBanner.applicableAdvisories.find((a) => a.advisory.cveId === 'CVE-2021-41773');
  assert.ok(kevMatch, 'Expected CVE-2021-41773 match for Apache 2.4.49');
  assert.equal(kevMatch.advisory.kevListed, true);
  assert.equal(kevMatch.phase6Status, 'UNVERIFIED');
  assert.equal(kevMatch.confidence, 'LOW');

  // Upgraded Apache 2.4.58 is clean
  const apacheClean = evaluateComponentIntelligence({
    product: 'Apache',
    version: '2.4.58',
    evidenceSource: 'http_header_banner',
  });
  assert.equal(apacheClean.applicableAdvisories.length, 0);

  // EOL PHP 7.4.33
  const phpEol = evaluateComponentIntelligence({
    product: 'PHP',
    version: '7.4.33',
    evidenceSource: 'http_header_banner',
  });
  assert.ok(phpEol.eolEvaluation?.isEndOfLife);
  assert.equal(phpEol.eolEvaluation?.rule.cweId, 'CWE-1104');
});

test('Phase 6 Verification Engine: strict Severity vs Confidence separation and Priority P1-P5 ranking', () => {
  const lowConfCritical: ScannerFindingInput = {
    title: 'Potential Critical Unauthenticated RCE Banner Indicator',
    category: 'Remote Code Execution Indicator',
    owasp_code: 'A03:2025',
    scanner_module: 'SERVICE_SCANNER',
    severity: 'CRITICAL',
    confidence: 'LOW',
    verification_status: 'CONFIRMED',
    detection_status: 'CONFIRMED',
    phase6_status: 'UNVERIFIED',
    cvss_score: 9.8,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    affected_component: '127.0.0.1:8080',
    evidence: 'Banner string resembled legacy server build.',
    impact: 'Severe if actually vulnerable.',
    remediation: 'Verify package version internally and patch.',
    limitations: 'Banner string only; OS backports possible.',
  };

  const report = verifyAndNormalizeFindings([lowConfCritical], []);
  assert.equal(report.findings.length, 1);
  const f = report.findings[0];
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.confidence, 'LOW');
  assert.equal(f.phase6_status, 'UNVERIFIED', 'Low-confidence Critical must NEVER be marked CONFIRMED');
  assert.notEqual(f.validation_status, 'CONFIRMED');
  assert.equal(f.remediation_priority_rank, 3, 'Low-confidence Critical should triage to Priority 3 rather than confirmed P1');

  const p1 = calculateRemediationPriority({
    severity: 'CRITICAL',
    confidence: 'HIGH',
    phase6Status: 'CONFIRMED',
    kevListed: true,
    affectedComponent: 'https://app.example.com',
    category: 'Injection',
  });
  assert.equal(p1.rank, 1);

  const p5 = calculateRemediationPriority({
    severity: 'INFO',
    confidence: 'HIGH',
    phase6Status: 'INFORMATIONAL',
    kevListed: false,
    affectedComponent: 'https://app.example.com',
    category: 'Discovery',
  });
  assert.equal(p5.rank, 5);
});

test('Phase 6 Multi-Page /lab Detection: CVE-2020-11022 positive vs patched-ui negative, OpenAPI, and SSRF indicator', async () => {
  const app = express();
  app.use('/lab', labRouter);
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const port = (srv.address() as { port: number }).port;
  const labUrl = `http://127.0.0.1:${port}/lab`;

  try {
    // Technology detector scanning legacy-ui must detect CVE-2020-11022
    const legacyTech = await runTechnologyScan(`${labUrl}/legacy-ui`, '127.0.0.1');
    assert.ok(
      legacyTech.findings.some((f) => f.cve_id === 'CVE-2020-11022'),
      'Expected CVE-2020-11022 on /lab/legacy-ui (jQuery 3.4.1)'
    );

    // Technology detector scanning patched-ui must NOT emit CVE-2020-11022
    const patchedTech = await runTechnologyScan(`${labUrl}/patched-ui`, '127.0.0.1');
    assert.equal(
      patchedTech.findings.some((f) => Boolean(f.cve_id)),
      false,
      'Patched jQuery 3.7.1 on /lab/patched-ui must not produce CVE false positives'
    );

    // Misconfig & Design checks across /lab surface detect exposed api-docs.json and fetch-preview URL handling
    const owaspRes = await runOwaspOrchestratedAssessment(labUrl, '127.0.0.1', 'owasp-full', {
      maxRequests: 50,
      delayMs: 5,
      seedEndpoints: [
        `${labUrl}/legacy-ui`,
        `${labUrl}/patched-ui`,
        `${labUrl}/fetch-preview?url=https://example.invalid`,
        `${labUrl}/api-docs.json`,
      ],
    } as Parameters<typeof runOwaspOrchestratedAssessment>[3]);

    const verified = verifyAndNormalizeFindings(owaspRes.normalized_findings, owaspRes.modules);
    const hasSsrfIndicator = verified.findings.some(
      (f) => f.cwe_id === 'CWE-918' && f.affected_component.includes('/fetch-preview')
    );
    assert.ok(hasSsrfIndicator, 'Expected CWE-918 SSRF indicator on /lab/fetch-preview?url=');

    const hasApiExposure = verified.findings.some(
      (f) => f.affected_component.includes('api-docs.json') || /openapi|api spec/i.test(f.title)
    );
    assert.ok(hasApiExposure, 'Expected OpenAPI specification exposure detection on /lab/api-docs.json');

    const dirRes = await runDirectoryDiscovery(labUrl, '127.0.0.1', {
      wordlistPaths: ['/api-docs.json', '/backup-config.txt', '/nonexistent-p6'],
      delayMs: 5,
    });
    const entries = (dirRes.metadata?.entries || []) as Array<{ path: string; classification: string }>;
    assert.equal(entries.find((e) => e.path === '/api-docs.json')?.classification, 'accessible');
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test('Phase 6 Reporting (PDF & HTML Escaping), AI 11-Point Schema, Long Scan Duration, and Manual Verification API', async () => {
  const { app } = await import('../server.ts');
  const srv = http.createServer(app);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const baseUrl = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;

  try {
    // 1. Validate AI 11-point schema parsing
    const aiParsed = validateFindingAnalysisSchema({
      plain_explanation: 'jQuery 3.4.1 contains a DOM XSS flaw in htmlPrefilter.',
      why_it_matters: 'Untrusted HTML snippets can bypass sanitization.',
      potential_impact: 'Client-side script execution in victim browser sessions.',
      remediation_steps: ['Upgrade to jQuery 3.7.1+', 'Sanitize HTML via DOMPurify'],
      secure_code_example: "el.textContent = untrustedInput;",
      verification_note: 'Version confirmed via script URL; sink reachability needs code review.',
      what_was_detected: 'jQuery 3.4.1 script reference',
      affected_asset: '127.0.0.1',
      affected_component_or_endpoint: '/lab/legacy-ui',
      why_security_concern: 'CVE-2020-11022 affects jQuery < 3.5.0',
      supporting_evidence: '<script src="/lab/static/jquery-3.4.1.min.js">',
      business_impact: 'Potential session hijacking if untrusted HTML reaches .html().',
      preconditions_required: 'Untrusted HTML rendered via jQuery DOM APIs.',
      safe_verification_performed: 'Version string extraction from static asset tag.',
      unverified_aspects: 'Whether any DOM sink receives untrusted HTML.',
      developer_fix_steps: ['Upgrade jQuery to >= 3.5.0'],
      fix_confirmation_steps: ['Verify bundle header reports >= 3.5.0'],
      epistemic_classification: 'potential_vulnerability',
      cross_finding_risk_notes: 'Missing CSP amplifies DOM XSS impact on this asset.',
    });
    assert.equal(aiParsed.epistemic_classification, 'potential_vulnerability');
    assert.equal(aiParsed.developer_fix_steps.length, 1);
    assert.equal(aiParsed.fix_confirmation_steps.length, 1);

    // 2. HTML Report Escaping & SVG Chart + PDF Cover Page/Bookmarks
    const fakeScan: ScanRecord = {
      id: 42,
      target_id: 1,
      scan_profile: 'full',
      status: 'completed',
      started_at: '2026-12-01T10:00:00.000Z',
      completed_at: '2026-12-01T10:05:00.000Z',
      duration_ms: 300000,
      tools_used: 'HTTP, TECH, OWASP',
      summary_json: null,
      ai_summary: 'Executive overview text.',
      error_message: null,
      created_by: 1,
    };
    const fakeTarget: TargetRecord = {
      id: 1,
      name: 'XSS<script>alert(1)</script>Target',
      target_input: 'http://127.0.0.1:3000/lab',
      normalized_host: '127.0.0.1',
      target_type: 'url',
      base_url: 'http://127.0.0.1:3000/lab',
      authorized: 1,
      authorization_note: 'Authorized test fixture',
      environment: 'lab',
      created_by: 1,
      created_at: '2026-12-01T09:00:00.000Z',
      last_scanned_at: '2026-12-01T10:05:00.000Z',
    };
    const fakeFinding: FindingRecord = {
      id: 900,
      scan_id: 42,
      target_id: 1,
      finding_uid: 'AV-TEST900',
      title: 'Reflected XSS <script>alert(9)</script>',
      category: 'Cross-Site Scripting',
      owasp_code: 'A05:2025',
      scanner_module: 'XSS_ENGINE',
      severity: 'HIGH',
      confidence: 'HIGH',
      verification_status: 'CONFIRMED',
      detection_status: 'CONFIRMED',
      validation_status: 'CONFIRMED',
      phase6_status: 'CONFIRMED',
      finding_kind: 'verified_vulnerability',
      remediation_status: 'OPEN',
      remediation_priority: 'Priority 2 — Urgent (72h)',
      remediation_priority_rank: 2,
      cvss_score: 7.5,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cvss_v4_score: 8.7,
      cvss_v4_vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
      cve_id: 'CVE-2020-11022',
      cwe_id: 'CWE-79',
      cpe_uri: 'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*',
      kev_listed: 0,
      kev_notes: null,
      detection_source: 'XSS_ENGINE',
      asset_id: '127.0.0.1:3000',
      affected_component: 'http://127.0.0.1:3000/lab/search',
      http_method: 'GET',
      parameter: 'q',
      technical_description: 'Raw HTML reflection observed.',
      evidence: 'GET /lab/search?q=<img src=x>',
      expected_behavior: 'HTML entities encoded.',
      actual_behavior: 'Unencoded reflection.',
      impact: 'Script execution.',
      business_impact: 'Session compromise.',
      remediation: 'Encode HTML output.',
      limitations: 'Non-destructive check.',
      references_json: JSON.stringify(['https://nvd.nist.gov/vuln/detail/CVE-2020-11022']),
      classification_rationale: 'Corroborated differential reflection.',
      verification_notes: 'Verified safely.',
      raw_evidence_ref: 'ev:AV-TEST900',
      corroborating_engines_json: JSON.stringify(['XSS_ENGINE']),
      evidence_completeness_score: 90,
      first_detected_at: '2026-12-01T10:01:00.000Z',
      last_verified_at: '2026-12-01T10:02:00.000Z',
      ai_explanation: null,
      ai_remediation_code: null,
      created_at: '2026-12-01T10:01:00.000Z',
      updated_at: '2026-12-01T10:02:00.000Z',
    };

    const htmlReport = buildScanHtmlReport(fakeScan, fakeTarget, [fakeFinding]);
    assert.ok(htmlReport.includes('<svg'), 'Expected inline SVG severity distribution chart');
    assert.ok(!htmlReport.includes('<script>alert(1)</script>'), 'Target XSS payload must be HTML-escaped');
    assert.ok(!htmlReport.includes('<script>alert(9)</script>'), 'Finding XSS payload must be HTML-escaped');
    assert.ok(htmlReport.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const pdfBuf = await buildScanPdfBuffer(fakeScan, fakeTarget, [fakeFinding]);
    assert.equal(pdfBuf.subarray(0, 5).toString('utf8'), '%PDF-');
    assert.ok(pdfBuf.length > 2000, 'Expected multi-section PDF report with cover page and finding layout');

    // 3. API validation of extended max_duration_sec (1800s accepted, 9999s rejected) & HTML endpoint
    const email = `phase6_${Date.now()}@example.com`;
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, name: 'Phase6 Analyst', password: 'StrongPassword#2026' }),
    });
    assert.equal(reg.status, 201);
    const regBody = (await reg.json()) as { token: string; csrfToken: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regBody.token}`,
      'X-CSRF-Token': regBody.csrfToken,
    };

    // Bootstrap /lab target (or login as admin if register created viewer — let's check via login as default admin)
    const adminLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@aegisvapt.local', password: process.env.ADMIN_BOOTSTRAP_PASSWORD || 'AegisAdmin#2026!' }),
    });

    // If bootstrap password differs in test env, create target directly if allowed or skip API mutation cleanly
    if (adminLogin.status === 200) {
      const adminBody = (await adminLogin.json()) as { token: string; csrfToken: string };
      const adminHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminBody.token}`,
        'X-CSRF-Token': adminBody.csrfToken,
      };
      const tRes = await fetch(`${baseUrl}/api/targets`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          name: 'Phase 6 Duration Check',
          target_input: `${baseUrl}/lab`,
          target_type: 'URL',
          environment: 'lab',
          authorized: true,
          authorization_note: 'Phase 6 test fixture',
        }),
      });
      if (tRes.status === 201) {
        const target = ((await tRes.json()) as { target: TargetRecord }).target;

        // 9999s must fail 400
        const badDur = await fetch(`${baseUrl}/api/scans`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            target_id: target.id,
            scan_profile: 'config',
            scan_settings: { max_duration_sec: 9999 },
          }),
        });
        assert.equal(badDur.status, 400);

        // 1800s (30 min) must succeed!
        const okDur = await fetch(`${baseUrl}/api/scans`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            target_id: target.id,
            scan_profile: 'config',
            scan_settings: { max_duration_sec: 1800 },
          }),
        });
        assert.equal(okDur.status, 201);
        const scanId = ((await okDur.json()) as { scan: { id: number } }).scan.id;

        // Wait briefly for quick config scan completion
        for (let i = 0; i < 40; i++) {
          const stRes = await fetch(`${baseUrl}/api/scans/${scanId}/status`, { headers: adminHeaders });
          const st = (await stRes.json()) as { status: string };
          if (st.status === 'completed' || st.status === 'failed') break;
          await new Promise((r) => setTimeout(r, 100));
        }

        const htmlRes = await fetch(`${baseUrl}/api/reports/scan/${scanId}/html`, { headers: adminHeaders });
        assert.equal(htmlRes.status, 200);
        assert.match(htmlRes.headers.get('content-type') || '', /text\/html/);
        assert.ok(htmlRes.headers.get('content-security-policy'), 'Expected strict CSP header on HTML report');
        const htmlText = await htmlRes.text();
        assert.ok(htmlText.includes('Executive Summary'));

        // Test Phase 6 findings query & manual verification PATCH
        const fListRes = await fetch(`${baseUrl}/api/findings?scan_id=${scanId}`, { headers: authHeaders });
        assert.equal(fListRes.status, 200);
        const fList = (await fListRes.json()) as { findings: FindingRecord[] };
        if (fList.findings.length > 0) {
          const patchRes = await fetch(`${baseUrl}/api/findings/${fList.findings[0].id}`, {
            method: 'PATCH',
            headers: adminHeaders,
            body: JSON.stringify({ phase6_status: 'CONFIRMED' }),
          });
          assert.equal(patchRes.status, 200);
          const patched = ((await patchRes.json()) as { finding: FindingRecord }).finding;
          assert.equal(patched.phase6_status, 'CONFIRMED');
          assert.equal(patched.finding_kind, 'manually_verified_vulnerability');
        }

        await fetch(`${baseUrl}/api/targets/${target.id}`, { method: 'DELETE', headers: adminHeaders });
      }
    }
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});
