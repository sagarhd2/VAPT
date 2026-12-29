import type { OwaspScanOptions, ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import type { TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

export async function runAccessControlAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient,
  options?: OwaspScanOptions
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];
  const testsExecuted: string[] = [];

  // 1. CORS Policy Evaluation (A01:2025)
  const acao = surface.rootResponse.headers['access-control-allow-origin'];
  const acac = surface.rootResponse.headers['access-control-allow-credentials'];
  testsExecuted.push('CORS header check on root URL');

  if (acao === '*' && acac?.toLowerCase() === 'true') {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A01:2025',
        category: 'Broken Access Control',
        title: 'Permissive CORS Policy Allows Wildcard Origin With Credentials',
        scanner_module: 'ACCESS_CONTROL_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: 'Access-Control-Allow-Origin',
        severity: 'HIGH',
        confidence: 'HIGH',
        detection_status: 'CONFIRMED',
        technical_description:
          'Response headers declare Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.',
        evidence: `HTTP ${surface.rootResponse.status} headers: Access-Control-Allow-Origin=${acao}, Access-Control-Allow-Credentials=${acac}.`,
        expected_behavior: 'Trusted origins are explicitly allowlisted when credentials are allowed.',
        actual_behavior: 'Wildcard origin "*" paired with Allow-Credentials=true.',
        impact: 'Untrusted cross-origin pages may read credentialed responses where honored.',
        remediation: 'Replace "*" with an explicit origin allowlist validated server-side.',
        limitations: 'Evaluated static response headers on root GET request.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/942.html'],
      })
    );
  } else if (acao === '*') {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A01:2025',
        category: 'Broken Access Control',
        title: 'Wildcard CORS Header (Access-Control-Allow-Origin: *) Observed',
        scanner_module: 'ACCESS_CONTROL_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: 'Access-Control-Allow-Origin',
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'OBSERVATION',
        technical_description:
          'Endpoint returns Access-Control-Allow-Origin: * without Access-Control-Allow-Credentials: true.',
        evidence: `HTTP ${surface.rootResponse.status} included Access-Control-Allow-Origin: *.`,
        expected_behavior: 'Only intentionally public endpoints advertise wildcard CORS.',
        actual_behavior: 'Access-Control-Allow-Origin: * returned on entry endpoint.',
        impact: 'Any external origin can read unauthenticated responses from this endpoint.',
        remediation: 'Confirm public cross-origin read access is intentional; restrict origins otherwise.',
        limitations: 'Static header check without authenticated Origin reflection probing.',
        references: ['https://owasp.org/Top10/'],
      })
    );
  }

  // 2. Controlled IDOR / Public-vs-Authenticated Fixture Checks
  const baseOrigin = new URL(surface.baseUrl).origin;
  const basePath = new URL(surface.baseUrl).pathname.replace(/\/$/, '');
  const isLocalLab = basePath.startsWith('/lab');

  // Check explicit protectedEndpoints or discovered /lab/admin-preview & /lab/profile fixtures
  const protectedTargets: string[] = [];
  if (options?.protectedEndpoints && options.protectedEndpoints.length > 0) {
    for (const ep of options.protectedEndpoints.slice(0, 5)) {
      try {
        const resolved = new URL(ep, surface.baseUrl);
        if (resolved.origin === baseOrigin) {
          protectedTargets.push(resolved.toString());
        }
      } catch {
        // Ignore invalid endpoint
      }
    }
  } else if (isLocalLab) {
    protectedTargets.push(`${baseOrigin}/lab/admin-preview`);
  }

  // Evaluate public vs approved test contexts on designated endpoints
  for (const endpointUrl of protectedTargets) {
    try {
      const publicRes = await client.request(endpointUrl, { method: 'GET' });
      testsExecuted.push(`Public GET ${endpointUrl} -> HTTP ${publicRes.status}`);

      if (options?.userContext) {
        const userRes = await client.request(endpointUrl, {
          method: 'GET',
          authContext: options.userContext,
        });
        testsExecuted.push(`Role (${options.userContext.roleLabel}) GET ${endpointUrl} -> HTTP ${userRes.status}`);

        if (userRes.status === 200 && publicRes.status === 200) {
          findings.push(
            buildEvidenceFinding({
              owasp_code: 'A01:2025',
              category: 'Broken Access Control',
              title: `Designated Protected Endpoint Accessible Without Authentication (${new URL(endpointUrl).pathname})`,
              scanner_module: 'ACCESS_CONTROL_ENGINE',
              affected_url: endpointUrl,
              http_method: 'GET',
              parameter: null,
              severity: 'HIGH',
              confidence: 'HIGH',
              detection_status: 'CONFIRMED',
              technical_description:
                'An endpoint designated as protected returned HTTP 200 both to unauthenticated requests and authenticated test requests.',
              evidence: `Unauthenticated GET returned HTTP ${publicRes.status} (${publicRes.body.length} bytes); authenticated role "${options.userContext.roleLabel}" returned HTTP ${userRes.status}.`,
              expected_behavior: 'Unauthenticated requests to protected endpoints return HTTP 401 or 403.',
              actual_behavior: `Unauthenticated request received HTTP ${publicRes.status}.`,
              impact: 'Missing server-side authentication enforcement exposes protected functionality.',
              remediation: 'Enforce centralized authentication and role-based authorization checks on every protected route.',
              limitations: 'Tested read-only GET behavior only; no data modification attempted.',
              references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/284.html'],
            })
          );
        } else if (publicRes.status === 401 || publicRes.status === 403) {
          findings.push(
            buildEvidenceFinding({
              owasp_code: 'A01:2025',
              category: 'Broken Access Control',
              title: `Server-Side Access Control Enforced for Unauthenticated Request (${new URL(endpointUrl).pathname})`,
              scanner_module: 'ACCESS_CONTROL_ENGINE',
              affected_url: endpointUrl,
              http_method: 'GET',
              parameter: null,
              severity: 'INFO',
              confidence: 'HIGH',
              detection_status: 'OBSERVATION',
              technical_description:
                'Unauthenticated request to designated restricted endpoint was properly rejected.',
              evidence: `Public GET ${endpointUrl} returned HTTP ${publicRes.status}; role "${options.userContext.roleLabel}" returned HTTP ${userRes.status}.`,
              expected_behavior: 'Unauthenticated requests receive HTTP 401/403.',
              actual_behavior: `Returned HTTP ${publicRes.status}.`,
              impact: 'Baseline unauthenticated restriction is functioning on this endpoint.',
              remediation: 'Continue enforcing least-privilege server-side authorization checks across all HTTP methods.',
              limitations: 'Read-only GET verification on designated endpoint.',
              references: ['https://owasp.org/Top10/'],
            })
          );
        }
      }

      if (options?.userContext && options?.adminContext) {
        const userRes = await client.request(endpointUrl, { method: 'GET', authContext: options.userContext });
        const adminRes = await client.request(endpointUrl, { method: 'GET', authContext: options.adminContext });
        testsExecuted.push(
          `Role consistency ${options.userContext.roleLabel}(${userRes.status}) vs ${options.adminContext.roleLabel}(${adminRes.status}) on ${endpointUrl}`
        );
        if (userRes.status === 200 && adminRes.status === 200) {
          findings.push(
            buildEvidenceFinding({
              owasp_code: 'A01:2025',
              category: 'Broken Access Control',
              title: `Potential Vertical Privilege Consistency Gap (${new URL(endpointUrl).pathname})`,
              scanner_module: 'ACCESS_CONTROL_ENGINE',
              affected_url: endpointUrl,
              http_method: 'GET',
              parameter: null,
              severity: 'MEDIUM',
              confidence: 'MEDIUM',
              detection_status: 'POTENTIAL',
              technical_description:
                `Both lower-privilege role "${options.userContext.roleLabel}" and admin role "${options.adminContext.roleLabel}" received HTTP 200 on the designated endpoint.`,
              evidence: `Role "${options.userContext.roleLabel}" received HTTP ${userRes.status} (${userRes.body.length} bytes); "${options.adminContext.roleLabel}" received HTTP ${adminRes.status} (${adminRes.body.length} bytes).`,
              expected_behavior: 'Admin-only endpoints reject non-admin roles with HTTP 403.',
              actual_behavior: 'Both approved test roles received HTTP 200.',
              impact: 'If endpoint is intended for privileged roles only, lower-privileged users may access restricted functions.',
              remediation: 'Enforce explicit role/permission checks on server-side handlers rather than relying on UI hiding.',
              limitations: 'Requires human confirmation of intended role policy for this endpoint.',
              references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/862.html'],
            })
          );
        }
      } else if (isLocalLab) {
        // Safe verification against /lab/admin-preview with lab role header
        const labAdminRes = await client.request(endpointUrl, {
          method: 'GET',
          extraHeaders: { 'X-Lab-Role': 'admin' },
        });
        testsExecuted.push(`Lab fixture role test: anon=${publicRes.status}, X-Lab-Role:admin=${labAdminRes.status}`);
        if (publicRes.status === 403 && labAdminRes.status === 200) {
          findings.push(
            buildEvidenceFinding({
              owasp_code: 'A01:2025',
              category: 'Broken Access Control',
              title: 'Lab Admin Endpoint Enforces Role Check (403 Anonymous vs 200 Admin Fixture)',
              scanner_module: 'ACCESS_CONTROL_ENGINE',
              affected_url: endpointUrl,
              http_method: 'GET',
              parameter: 'X-Lab-Role',
              severity: 'INFO',
              confidence: 'HIGH',
              detection_status: 'OBSERVATION',
              technical_description:
                'Verified baseline access boundary on the local lab admin fixture endpoint.',
              evidence: `Anonymous GET ${endpointUrl} returned HTTP ${publicRes.status}; authorized lab admin context returned HTTP ${labAdminRes.status}.`,
              expected_behavior: 'Non-admin callers receive HTTP 403.',
              actual_behavior: `Anonymous=${publicRes.status}, Admin=${labAdminRes.status}.`,
              impact: 'Demonstrates role enforcement baseline on /lab/admin-preview.',
              remediation: 'Ensure production applications verify cryptographically signed session/JWT claims rather than spoofable headers.',
              limitations: 'Lab fixture uses demonstration header X-Lab-Role.',
              references: ['https://owasp.org/Top10/'],
            })
          );
        }
      }
    } catch {
      // Skip unreachable endpoint
    }
  }

  // 3. Controlled IDOR Indicator Check ONLY on local lab fixture or explicitly discovered profile fixture
  const profileEndpoint = surface.parameters.find(
    (p) => /\/profile$/i.test(new URL(p.endpoint).pathname) && p.param.toLowerCase() === 'id'
  );
  if (profileEndpoint || isLocalLab) {
    const targetEp = profileEndpoint ? profileEndpoint.endpoint : `${baseOrigin}/lab/profile`;
    try {
      const r1 = await client.request(`${targetEp}?id=1`, {
        method: 'GET',
        authContext: options?.userContext,
      });
      const r2 = await client.request(`${targetEp}?id=2`, {
        method: 'GET',
        authContext: options?.userContext,
      });
      testsExecuted.push(`Controlled IDOR fixture GET ${targetEp}?id=1 (${r1.status}) & id=2 (${r2.status})`);

      if (r1.status === 200 && r2.status === 200 && r1.body !== r2.body && r2.body.includes('owner_tag')) {
        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A01:2025',
            category: 'Broken Access Control',
            title: 'Insecure Direct Object Reference (IDOR) Indicator on Controlled Profile Fixture',
            scanner_module: 'ACCESS_CONTROL_ENGINE',
            affected_url: `${targetEp}?id=`,
            http_method: 'GET',
            parameter: 'id',
            severity: 'MEDIUM',
            confidence: 'HIGH',
            detection_status: 'POTENTIAL',
            technical_description:
              'Changing object identifier (?id=1 -> ?id=2) on the controlled test fixture returned a distinct owner object without server-side ownership or authentication verification.',
            evidence:
              `GET ${targetEp}?id=1 returned HTTP ${r1.status} (${r1.body.length} bytes). ` +
              `GET ${targetEp}?id=2 returned HTTP ${r2.status} (${r2.body.length} bytes) with a distinct fixture owner identifier.`,
            expected_behavior: 'Server enforces object-level ownership/authorization before returning user profile objects.',
            actual_behavior: 'Sequential object identifiers returned distinct owner records without authorization rejection.',
            impact: 'Without object-level authorization checks, callers may enumerate or read other accounts’ records.',
            remediation: 'Verify authenticated principal ownership or RBAC permissions on every direct object lookup.',
            limitations: 'Executed strictly against non-sensitive lab fixture objects; never accesses real user records.',
            references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/639.html'],
          })
        );
      }
    } catch {
      // Skip if fixture absent
    }
  }

  // 4. Explicit NOT_TESTED disclosure if external target had no test credentials supplied
  if (!options?.userContext && !options?.adminContext && !isLocalLab) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A01:2025',
        category: 'Broken Access Control',
        title: 'Multi-Role & Authenticated Access Control Tests Not Executed (No Test Accounts Supplied)',
        scanner_module: 'ACCESS_CONTROL_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'NOT_TESTED',
        technical_description:
          'Role-based authorization consistency and authenticated vs public comparisons require approved test account headers/cookies and designated test endpoints.',
        evidence: 'No userContext or adminContext test credentials were provided in scan options.',
        expected_behavior: 'Provide isolated test account contexts to evaluate server-side RBAC boundaries.',
        actual_behavior: 'Only unauthenticated CORS checks were executed.',
        impact: 'Authenticated authorization flaws (IDOR, vertical privilege escalation) remain unverified by this run.',
        remediation: 'Re-run Access Control assessment with approved low-privilege and admin test account contexts and designated test endpoints.',
        limitations: 'Scanner never attempts authentication bypass or unauthorized access to real user data.',
        references: ['https://owasp.org/Top10/'],
      })
    );
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_ACCESS_CONTROL',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Controlled Access Control Engine',
    metadata: {
      tests_executed: testsExecuted,
      used_test_accounts: Boolean(options?.userContext || options?.adminContext),
    },
    findings,
  };
}
