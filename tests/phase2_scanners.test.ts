import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';
import { runDirectoryDiscovery } from '../server/scanners/directoryScanner.ts';
import { resolveSafePortList, runPortScan } from '../server/scanners/portScanner.ts';
import { identifyServiceForPort } from '../server/scanners/serviceIdentifier.ts';
import { runTechnologyScan } from '../server/scanners/techScanner.ts';
import { runTlsScan } from '../server/scanners/tlsScanner.ts';
import { runWebScan } from '../server/scanners/webScanner.ts';

test('Service identifier distinguishes banner matches from port heuristics and never guesses versions', () => {
  const sshBanner = identifyServiceForPort(2222, 'OPEN', 'SSH-2.0-OpenSSH_9.6p1', 12);
  assert.equal(sshBanner.identified_service, 'SSH');
  assert.equal(sshBanner.identification_source, 'banner_match');
  assert.equal(sshBanner.confidence, 'HIGH');
  assert.equal(sshBanner.version, 'OpenSSH_9.6p1');

  const heuristicOnly = identifyServiceForPort(5432, 'OPEN', null, 15);
  assert.equal(heuristicOnly.identified_service, 'PostgreSQL');
  assert.equal(heuristicOnly.identification_source, 'port_heuristic');
  assert.equal(heuristicOnly.confidence, 'LOW');
  assert.equal(heuristicOnly.version, null);
});

test('Port list resolver enforces safe max cap of 64 ports', () => {
  const list = resolveSafePortList('http://127.0.0.1:3000', { portStart: 1, portEnd: 500 });
  assert.equal(list.length, 64);
  assert.equal(list[0], 1);
  assert.equal(list[63], 64);
});

test('Port scanner detects real open TCP socket with banner and handles closed ports', async () => {
  const server = net.createServer((socket) => {
    socket.write('220 Test-FTP-Banner\r\n');
    socket.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;

  try {
    const res = await runPortScan('127.0.0.1', `http://127.0.0.1:${addr.port}`, {
      ports: [addr.port, addr.port + 1],
      timeoutMs: 500,
    });
    assert.equal(res.status, 'completed');
    const services = res.metadata?.services as Array<{ port: number; state: string; identified_service: string }>;
    const openSvc = services.find((s) => s.port === addr.port);
    assert.ok(openSvc);
    assert.equal(openSvc.state, 'OPEN');
    assert.equal(openSvc.identified_service, 'FTP');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Port scanner reports DNS resolution failure cleanly without crashing', async () => {
  const res = await runPortScan('nonexistent.invalid.localtest', 'http://nonexistent.invalid.localtest');
  assert.equal(res.status, 'failed');
  assert.match(res.error || '', /DNS resolution failed/i);
});

test('HTTP analyzer, technology detector, directory discovery, and TLS check work against controlled local HTTP server', async () => {
  const srv = http.createServer((req, res) => {
    res.setHeader('Server', 'TestNginx/1.24.0');
    res.setHeader('X-Powered-By', 'Express');
    res.setHeader('Set-Cookie', 'sid=abc123; Path=/');

    if (req.url === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('User-agent: *\nDisallow: /private\n');
      return;
    }
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><meta name="generator" content="WordPress 6.5"></head><body><script src="/assets/jquery-3.7.1.min.js"></script></body></html>');
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  });

  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address() as net.AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const httpRes = await runWebScan(baseUrl, '127.0.0.1');
    assert.equal(httpRes.status, 'completed');
    assert.equal(httpRes.metadata?.http_status, 200);
    assert.ok(typeof httpRes.metadata?.response_time_ms === 'number');
    assert.ok(httpRes.findings.some((f) => f.title.includes('Missing Security Header: Content-Security-Policy')));
    assert.ok(httpRes.findings.some((f) => f.title.includes('Missing Security Attributes')));

    const techRes = await runTechnologyScan(baseUrl, '127.0.0.1');
    assert.equal(techRes.status, 'completed');
    const techs = techRes.metadata?.technologies as Array<{ name: string; version: string | null }>;
    assert.ok(techs.some((t) => t.name === 'TestNginx' && t.version === '1.24.0'));
    assert.ok(techs.some((t) => t.name === 'WordPress' && t.version === '6.5'));
    assert.ok(techs.some((t) => t.name === 'jQuery' && t.version === '3.7.1'));

    const dirRes = await runDirectoryDiscovery(baseUrl, '127.0.0.1', { maxPaths: 3, delayMs: 10 });
    assert.equal(dirRes.status, 'completed');
    assert.equal(dirRes.metadata?.paths_checked, 3);
    const entries = dirRes.metadata?.entries as Array<{ path: string; status_code: number; classification: string }>;
    const robots = entries.find((e) => e.path === '/robots.txt');
    assert.ok(robots);
    assert.equal(robots.status_code, 200);
    assert.equal(robots.classification, 'accessible');

    const tlsRes = await runTlsScan(baseUrl);
    assert.equal(tlsRes.status, 'completed');
    assert.equal(tlsRes.metadata?.https_configured, false);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});
