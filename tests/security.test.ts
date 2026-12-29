import './testDbSetup.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateRisk } from '../server/riskEngine.ts';
import { isBlockedIp, validateAndNormalizeTarget, verifyPassword } from '../server/security.ts';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { hashPasswordSync, closeDatabaseGracefully } = await import('../server/db.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

test('Target validation rejects cloud metadata IPs and unsafe schemes', () => {
  assert.throws(() => validateAndNormalizeTarget('http://169.254.169.254/latest/meta-data/'));
  assert.throws(() => validateAndNormalizeTarget('http://metadata.google.internal/'));
  assert.throws(() => validateAndNormalizeTarget('file:///etc/passwd'));
  assert.throws(() => validateAndNormalizeTarget('https://user:pass@example.com'));
  assert.throws(() => validateAndNormalizeTarget('invalid host name!'));
});

test('SSRF IP checker blocks link-local, multicast, and unspecified addresses', () => {
  assert.equal(isBlockedIp('169.254.169.254'), true);
  assert.equal(isBlockedIp('0.0.0.0'), true);
  assert.equal(isBlockedIp('224.0.0.1'), true);
  assert.equal(isBlockedIp('127.0.0.1'), false);
});

test('Target validation normalizes valid URLs, domains, and IPs', () => {
  const urlRes = validateAndNormalizeTarget('http://127.0.0.1:3000/lab/');
  assert.equal(urlRes.base_url, 'http://127.0.0.1:3000/lab');
  assert.equal(urlRes.normalized_host, '127.0.0.1');
  assert.equal(urlRes.target_type, 'url');

  const domainRes = validateAndNormalizeTarget('localhost:3000');
  assert.equal(domainRes.normalized_host, 'localhost');
  assert.equal(domainRes.target_type, 'domain');
});

test('Password hashing uses unique salts and verifies accurately', () => {
  const { hash, salt } = hashPasswordSync('StrongPass#2026');
  assert.equal(verifyPassword('StrongPass#2026', hash, salt), true);
  assert.equal(verifyPassword('WrongPass', hash, salt), false);
});

test('Risk engine preserves null CVSS scores instead of fabricating arbitrary scores', () => {
  const evaluated = evaluateRisk({
    title: 'Missing Content-Security-Policy Header',
    category: 'Security Misconfiguration',
    scanner_module: 'WEB_SCANNER',
    severity: 'LOW',
    confidence: 'HIGH',
    verification_status: 'OBSERVED',
    cvss_score: null,
    cvss_vector: null,
    affected_component: 'http://127.0.0.1:3000/lab',
    evidence: 'Header absent',
    impact: 'Reduced defense in depth',
    remediation: 'Add CSP header',
    limitations: 'Header check only',
  });
  assert.equal(evaluated.cvss_score, null);
  assert.equal(evaluated.cvss_vector, null);
  assert.equal(evaluated.remediation_priority, 'Priority 4 — Backlog (30d)');
  assert.equal(evaluated.remediation_priority_rank, 4);
});
