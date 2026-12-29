import type { OwaspCategorySpec } from '../../types.ts';

export const OWASP_2025_CATEGORIES: OwaspCategorySpec[] = [
  {
    code: 'A01:2025',
    name: 'Broken Access Control',
    description:
      'Failures in enforcing authorization boundaries between public visitors, authenticated roles, and object owners.',
    automatable_scope:
      'CORS policy headers, unauthenticated vs approved test-account endpoint responses, role consistency checks, and controlled IDOR fixture indicators.',
    manual_verification_required:
      'Multi-tenant business logic authorization, horizontal/vertical privilege workflows, and state-changing access enforcement.',
  },
  {
    code: 'A02:2025',
    name: 'Security Misconfiguration',
    description:
      'Insecure server defaults, missing HTTP security headers, unsafe HTTP methods, exposed diagnostic output, or unnecessary stack banners.',
    automatable_scope:
      'HTTP security headers (CSP, HSTS, XFO, XCTO, Referrer, Permissions), OPTIONS method checks, directory listing markers, and server header disclosure.',
    manual_verification_required:
      'Cloud IAM configuration, internal network segmentation, container runtime hardening, and framework production flags.',
  },
  {
    code: 'A03:2025',
    name: 'Software Supply Chain Failures',
    description:
      'Risks introduced by third-party libraries, build pipelines, unverified dependencies, or outdated observable components.',
    automatable_scope:
      'Passive observation of observable component identifiers and script/library versions where reliably exposed in headers or HTML.',
    manual_verification_required:
      'Lockfile/SBOM vulnerability auditing, transitive package integrity verification, and CI/CD pipeline provenance.',
  },
  {
    code: 'A04:2025',
    name: 'Cryptographic Failures',
    description:
      'Weak transport encryption, cleartext credential forms, deprecated TLS protocols, or insecure cookie transmission flags.',
    automatable_scope:
      'HTTPS availability, TLS protocol/certificate verification, cleartext HTTP password form detection, and cookie Secure flag checks.',
    manual_verification_required:
      'At-rest encryption, key rotation policies, password hashing algorithms, and internal secrets management.',
  },
  {
    code: 'A05:2025',
    name: 'Injection',
    description:
      'Untrusted user input interpreted as database commands, HTML/script markup, or server-side expressions.',
    automatable_scope:
      'Controlled baseline-vs-delimiter SQL error-indicator testing and harmless non-executing XSS reflection + context/encoding analysis.',
    manual_verification_required:
      'Second-order injection, blind time-based behavior, DOM-based XSS sinks in client JS, and stored payload workflows.',
  },
  {
    code: 'A06:2025',
    name: 'Insecure Design',
    description:
      'Missing architectural controls such as anti-CSRF defenses, workflow rate controls, or trust-boundary separation.',
    automatable_scope:
      'State-changing form anti-CSRF token presence checks, exposed diagnostic workflow indicators, and URL-accepting SSRF parameter heuristics.',
    manual_verification_required:
      'Threat modeling, abuse-case resilience, race condition reviews, and business-rule fraud controls.',
  },
  {
    code: 'A07:2025',
    name: 'Authentication Failures',
    description:
      'Weaknesses in session management, cookie attributes, login transport protection, or CSRF/session boundary handling.',
    automatable_scope:
      'Session cookie Secure/HttpOnly/SameSite/Max-Age attributes, login page transport & error handling, and rate-limit response header inspection.',
    manual_verification_required:
      'MFA enforcement, password complexity enforcement, account lockout thresholds, and token revocation lifecycle.',
  },
  {
    code: 'A08:2025',
    name: 'Software or Data Integrity Failures',
    description:
      'Loading unverified external scripts/stylesheets without integrity verification or insecure deserialization boundaries.',
    automatable_scope:
      'Subresource Integrity (SRI) attribute checks on external script/stylesheet tags and mixed-content resource checks.',
    manual_verification_required:
      'Signed artifact verification, deserialization routines, and CI/CD deployment integrity.',
  },
  {
    code: 'A09:2025',
    name: 'Security Logging and Alerting Failures',
    description:
      'Insufficient audit logging, monitoring, or alerting to detect and respond to suspicious security activity.',
    automatable_scope:
      'Checking observable security logging indicators or diagnostic headers; server-side SIEM/log pipelines are explicitly marked NOT_TESTED.',
    manual_verification_required:
      'Audit log completeness, tamper resistance, SIEM correlation rules, and incident response alerting.',
  },
  {
    code: 'A10:2025',
    name: 'Mishandling of Exceptional Conditions',
    description:
      'Unhandled application errors, stack trace disclosure, or inconsistent behavior when processing malformed inputs.',
    automatable_scope:
      'Harmless malformed parameter probes inspecting HTTP 5xx error responses, stack trace leakage, and internal filesystem path disclosure.',
    manual_verification_required:
      'Fail-open vs fail-closed authorization paths under backend timeout or upstream dependency outage.',
  },
];

export function getCategorySpec(code: string): OwaspCategorySpec | undefined {
  return OWASP_2025_CATEGORIES.find((c) => c.code === code);
}
