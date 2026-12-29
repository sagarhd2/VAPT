import { Router } from 'express';

// Isolated, non-destructive Local Practice Lab for ethical hacking & VAPT verification.
// Deliberately omits security headers, sets insecure demo cookies, reflects ?q= unencoded,
// and simulates a benign SQLite syntax error string on ?id=' without touching any real database.
export const labRouter = Router();

labRouter.use((_, res, next) => {
  res.setHeader('X-Powered-By', 'Express-Lab-Demo/4.21');
  res.setHeader('Server', 'AegisLab-HTTPD/1.0');
  res.setHeader('Access-Control-Allow-Origin', '*');
  // Intentionally set a non-HttpOnly / non-Secure demo cookie for scanner verification
  res.setHeader('Set-Cookie', 'lab_session_id=demo_lab_token_001; Path=/lab');
  next();
});

labRouter.get('/', (_req, res) => {
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Local Vulnerable Practice Lab</title></head>
<body>
  <h1>AegisVAPT Local Practice Lab</h1>
  <p>Isolated training application for non-destructive header, cookie, reflection, dependency, and error-indicator scanning.</p>
  <nav>
    <a href="/lab/search?q=welcome">Search Demo</a> |
    <a href="/lab/encoded-search?q=welcome">Encoded Search Demo</a> |
    <a href="/lab/item?id=1">Item Lookup Demo</a> |
    <a href="/lab/profile?id=1">Profile Fixture</a> |
    <a href="/lab/login">Login Form Demo</a> |
    <a href="/lab/legacy-ui">Legacy Dependency Fixture</a> |
    <a href="/lab/patched-ui">Patched Dependency Control</a> |
    <a href="/lab/fetch-preview?url=https://example.invalid">URL Preview Fixture</a>
  </nav>
  <form action="/lab/search" method="GET">
    <input type="text" name="q" value="welcome" />
    <button type="submit">Search</button>
  </form>
  <script src="/lab/app.js"></script>
</body>
</html>`);
});

labRouter.get('/app.js', (_req, res) => {
  res.status(200).type('application/javascript').send(`
// AegisVAPT Practice Lab client script fixture
async function checkLabHealth() {
  const res = await fetch('/lab/api/status');
  return res.json();
}
function buildProfileLink(id) {
  return '/lab/profile?id=' + encodeURIComponent(id);
}
window.__labClient = { checkLabHealth, buildProfileLink };
`);
});

labRouter.get('/api/status', (_req, res) => {
  res.status(200).json({
    service: 'aegis-practice-lab',
    status: 'ready',
    endpoints: ['/lab/search', '/lab/item', '/lab/profile', '/lab/login', '/lab/legacy-ui', '/lab/patched-ui', '/lab/fetch-preview', '/lab/api-docs.json'],
  });
});

// Safe unencoded reflection demo (does not execute JS unless browser interprets raw HTML;
// scanner sends harmless marker to detect lack of HTML encoding)
labRouter.get('/search', (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lab Search</title></head>
<body>
  <h2>Search Results</h2>
  <p>Showing results for: ${q}</p>
  <a href="/lab">Back to Lab</a>
</body>
</html>`);
});

// Properly HTML-encoded reflection demo so XSS engine verifies encoding differentiation
labRouter.get('/encoded-search', (req, res) => {
  const raw = typeof req.query.q === 'string' ? req.query.q : '';
  const encoded = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lab Encoded Search</title></head>
<body>
  <h2>Encoded Search Results</h2>
  <p>Encoded results for: ${encoded}</p>
  <a href="/lab">Back to Lab</a>
</body>
</html>`);
});

// Safe simulated SQL syntax error fixture (NO real SQL query is executed!)
labRouter.get('/item', (req, res) => {
  const id = typeof req.query.id === 'string' ? req.query.id : '1';
  if (id.includes("'") || id.includes('"')) {
    return res.status(500).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Database Error (Lab Fixture)</title></head>
<body>
  <h2>Application Error</h2>
  <pre>SQLITE_ERROR: near "'": syntax error (Simulated practice lab fixture — no real DB executed)</pre>
</body>
</html>`);
  }
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lab Item #${id.replace(/[^0-9a-zA-Z_-]/g, '')}</title></head>
<body>
  <h2>Practice Lab Item</h2>
  <p>Record ID: ${id.replace(/[<>&"']/g, '')} — Status: Active Training Fixture</p>
</body>
</html>`);
});

// Controlled Access-Control & IDOR training fixture (benign static mock objects only)
labRouter.get('/profile', (req, res) => {
  const id = typeof req.query.id === 'string' ? req.query.id : '1';
  const role = typeof req.headers['x-lab-role'] === 'string' ? req.headers['x-lab-role'].toLowerCase() : 'anonymous';
  const fixtures: Record<string, { label: string; owner: string }> = {
    '1': { label: 'Fixture Profile #1', owner: 'lab-user-alpha' },
    '2': { label: 'Fixture Profile #2', owner: 'lab-user-beta' },
  };
  const record = fixtures[id] || { label: 'Fixture Profile Unknown', owner: 'lab-default' };
  res.status(200).json({
    fixture: true,
    requested_id: id,
    caller_role: role,
    profile_label: record.label,
    owner_tag: record.owner,
    note: 'Deliberately lacks server-side role enforcement for A01 access-control demonstration.',
  });
});

labRouter.get('/admin-preview', (req, res) => {
  const role = typeof req.headers['x-lab-role'] === 'string' ? req.headers['x-lab-role'].toLowerCase() : 'anonymous';
  if (role !== 'admin') {
    return res.status(403).json({
      fixture: true,
      error: 'Forbidden: requires X-Lab-Role: admin',
    });
  }
  return res.status(200).json({
    fixture: true,
    panel: 'Lab Admin Diagnostic Summary',
    status: 'ok',
  });
});

labRouter.get('/error-demo', (req, res) => {
  const mode = typeof req.query.mode === 'string' ? req.query.mode : 'ok';
  if (mode !== 'ok') {
    return res.status(500).type('text/plain').send(
      'Unhandled Exception (Lab Fixture): TypeError: Cannot read properties of undefined\n    at Object.labFixtureHandler (/app/lab/errorHandler.ts:42:11)'
    );
  }
  return res.status(200).json({ status: 'ok', fixture: true });
});

labRouter.get('/login', (_req, res) => {
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lab Login Form</title></head>
<body>
  <h2>Lab Authentication Form (Demo)</h2>
  <form action="/lab/login" method="POST">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" />
    <button type="submit">Sign In</button>
  </form>
</body>
</html>`);
});

labRouter.post('/login', (_req, res) => {
  res.status(200).type('html').send('<p>Practice lab form submitted (no authentication performed).</p>');
});

labRouter.get('/robots.txt', (_req, res) => {
  res.status(200).type('text/plain').send('User-agent: *\nDisallow: /lab/backup-config.txt\n');
});

labRouter.get('/backup-config.txt', (_req, res) => {
  res.status(200).type('text/plain').send('# Practice Lab Benign Config Fixture\nAPP_MODE=training_lab\nDEBUG_BANNER=true\n');
});

// Phase 6 Positive Dependency Fixture: intentionally references vulnerable jQuery 3.4.1 (CVE-2020-11022)
labRouter.get('/legacy-ui', (_req, res) => {
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Legacy UI Dependency Fixture</title></head>
<body>
  <h2>Legacy Client Library Fixture</h2>
  <p>References vulnerable jQuery 3.4.1 bundle for deterministic CVE-2020-11022 verification.</p>
  <script src="/lab/static/jquery-3.4.1.min.js"></script>
</body>
</html>`);
});

// Phase 6 Negative Control Dependency Fixture: patched jQuery 3.7.1 MUST NOT trigger CVE-2020-11022
labRouter.get('/patched-ui', (_req, res) => {
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Patched UI Dependency Control</title></head>
<body>
  <h2>Patched Client Library Control</h2>
  <p>References patched jQuery 3.7.1 bundle to validate false-positive suppression.</p>
  <script src="/lab/static/jquery-3.7.1.min.js"></script>
</body>
</html>`);
});

labRouter.get('/static/jquery-3.4.1.min.js', (_req, res) => {
  res.status(200).type('application/javascript').send('/*! jQuery v3.4.1 (AegisLab Safe Fixture) */\nwindow.__labJqueryVersion = "3.4.1";\n');
});

labRouter.get('/static/jquery-3.7.1.min.js', (_req, res) => {
  res.status(200).type('application/javascript').send('/*! jQuery v3.7.1 (AegisLab Patched Control) */\nwindow.__labJqueryVersion = "3.7.1";\n');
});

// Phase 6 Safe Non-Sensitive OpenAPI Exposure Fixture
labRouter.get('/api-docs.json', (_req, res) => {
  res.status(200).json({
    openapi: '3.0.0',
    info: { title: 'AegisLab Safe API Specification Fixture', version: '1.0.0' },
    paths: {
      '/lab/search': { get: { summary: 'Benign search training route' } },
      '/lab/profile': { get: { summary: 'IDOR benchmark fixture' } },
    },
  });
});

// Phase 6 Safe SSRF Parameter Indicator Fixture (strictly echoes without making any outbound request!)
labRouter.get('/fetch-preview', (req, res) => {
  const url = typeof req.query.url === 'string' ? req.query.url : 'https://example.invalid';
  const safeEcho = url.replace(/[<>&"']/g, '');
  res.status(200).json({
    fixture: true,
    preview_status: 'destination_accepted',
    outbound_request_performed: false,
    requested_target: safeEcho,
    note: 'Safe training fixture simulating unvalidated URL acceptance without issuing real network requests.',
  });
});
