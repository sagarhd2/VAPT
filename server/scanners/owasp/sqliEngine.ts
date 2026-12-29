import type { ScannerFindingInput, ScannerModuleResult } from '../../types.ts';
import type { DiscoveredParameter, TargetAttackSurface } from './discovery.ts';
import { buildEvidenceFinding } from './evidenceEngine.ts';
import type { ControlledHttpClient } from './httpClient.ts';

const DB_ERROR_SIGNATURES: Array<{ engine: string; pattern: RegExp }> = [
  { engine: 'SQLite', pattern: /SQLITE_ERROR|sqlite3\.OperationalError|near ".*": syntax error|unrecognized token/i },
  { engine: 'PostgreSQL', pattern: /pg_query\(\)|ERROR:\s+syntax error at or near|PSQLException|unterminated quoted string/i },
  { engine: 'MySQL', pattern: /SQL syntax.*MySQL|Warning.*mysql_|MySQLSyntaxErrorException|You have an error in your SQL syntax/i },
  { engine: 'MSSQL', pattern: /Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|ODBC SQL Server Driver/i },
  { engine: 'Oracle', pattern: /ORA-00933|ORA-01756|quoted string not properly terminated/i },
];

export interface SqliTestOutcome {
  endpoint: string;
  parameter: string;
  classification: 'no_issue' | 'error_anomaly_not_sqli' | 'potential_sqli_indicator' | 'strong_sqli_indicator';
  baselineStatus: number;
  probeStatus: number;
  dbEngine: string | null;
}

export async function runSqliAssessment(
  surface: TargetAttackSurface,
  client: ControlledHttpClient
): Promise<ScannerModuleResult> {
  const started = Date.now();
  const timestamp = new Date().toISOString();
  const findings: ScannerFindingInput[] = [];
  const testedParameters: SqliTestOutcome[] = [];

  const candidates: DiscoveredParameter[] = surface.parameters.slice(0, 8);

  if (candidates.length === 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A05:2025',
        category: 'Injection / SQL Injection Assessment',
        title: 'No Candidate Query or GET Form Parameters Discovered for SQLi Assessment',
        scanner_module: 'SQLI_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: null,
        severity: 'INFO',
        confidence: 'HIGH',
        detection_status: 'NOT_TESTED',
        technical_description:
          'HTML and link discovery on the target entry point found no query parameters or GET form fields to probe.',
        evidence: `Inspected ${surface.pages.length} pages starting at ${surface.baseUrl}; 0 candidate GET parameters discovered.`,
        expected_behavior: 'Applications with parameterized endpoints expose discoverable input vectors.',
        actual_behavior: 'No GET parameters were exposed in the discovered crawl surface.',
        impact: 'SQL injection risk could not be assessed against unexposed or authenticated-only API parameters.',
        remediation: 'Provide explicit API endpoints or authenticated test fixtures when assessing POST/JSON backend queries.',
        limitations: 'Static GET link/form discovery only; JSON POST bodies and SPAs without links require targeted endpoint configuration.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/89.html'],
      })
    );

    return {
      target: surface.baseUrl,
      scan_type: 'OWASP_SQLI_ASSESSMENT',
      timestamp,
      status: 'completed',
      duration_ms: Date.now() - started,
      tool_used: 'AegisVAPT Controlled SQL Injection Engine',
      metadata: {
        tested_count: 0,
        outcomes: [],
      },
      findings,
    };
  }

  for (const input of candidates) {
    const cleanVal = /^\d+$/.test(input.sampleValue) ? input.sampleValue : '1';
    const altCleanVal = cleanVal === '1' ? '2' : '1';
    const singleQuoteVal = `${cleanVal}'`;
    const doubleQuoteVal = `${cleanVal}"`;

    try {
      const baseUrl1 = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(cleanVal)}`;
      const baseUrl2 = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(altCleanVal)}`;
      const quoteUrl1 = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(singleQuoteVal)}`;
      const quoteUrl2 = `${input.endpoint}?${encodeURIComponent(input.param)}=${encodeURIComponent(doubleQuoteVal)}`;

      const base1 = await client.request(baseUrl1, { method: 'GET' });
      const base2 = await client.request(baseUrl2, { method: 'GET' });
      const probe1 = await client.request(quoteUrl1, { method: 'GET' });
      const probe2 = await client.request(quoteUrl2, { method: 'GET' });

      const matchedSig1 = DB_ERROR_SIGNATURES.find(
        (sig) => sig.pattern.test(probe1.body) && !sig.pattern.test(base1.body) && !sig.pattern.test(base2.body)
      );
      const matchedSig2 = DB_ERROR_SIGNATURES.find(
        (sig) => sig.pattern.test(probe2.body) && !sig.pattern.test(base1.body) && !sig.pattern.test(base2.body)
      );

      const dbMatch = matchedSig1 || matchedSig2;
      const triggeringProbe = matchedSig1 ? { val: singleQuoteVal, res: probe1 } : { val: doubleQuoteVal, res: probe2 };

      if (dbMatch) {
        const snippet = triggeringProbe.res.body.match(dbMatch.pattern)?.[0] || 'Database syntax error';
        const bothFailedWithDbErr = Boolean(matchedSig1 && matchedSig2);
        const statusDiffersFromBaseline = triggeringProbe.res.status !== base1.status;
        const classification = bothFailedWithDbErr && statusDiffersFromBaseline
          ? 'strong_sqli_indicator'
          : 'potential_sqli_indicator';

        testedParameters.push({
          endpoint: input.endpoint,
          parameter: input.param,
          classification,
          baselineStatus: base1.status,
          probeStatus: triggeringProbe.res.status,
          dbEngine: dbMatch.engine,
        });

        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A05:2025',
            category: 'Injection / SQL Injection Assessment',
            title:
              classification === 'strong_sqli_indicator'
                ? `Strong SQL Injection Indicator Observed on "${input.param}" (${dbMatch.engine} Syntax Error)`
                : `Potential SQL Injection Indicator Observed on "${input.param}" (${dbMatch.engine} Error Signature)`,
            scanner_module: 'SQLI_ENGINE',
            affected_url: `${input.endpoint}?${input.param}=`,
            http_method: 'GET',
            parameter: input.param,
            severity: 'HIGH',
            confidence: classification === 'strong_sqli_indicator' ? 'HIGH' : 'MEDIUM',
            // Accuracy rule: an error signature alone is NOT proof of exploitable SQLi without manual/code verification
            detection_status: 'POTENTIAL',
            technical_description:
              'Comparing harmless baseline requests against safe quote-delimiter probes triggered a database syntax error signature absent in normal responses. No data extraction or destructive queries were performed.',
            evidence:
              `Baseline (?${input.param}=${cleanVal}) returned HTTP ${base1.status} (${base1.body.length} bytes); ` +
              `secondary clean baseline (?${input.param}=${altCleanVal}) returned HTTP ${base2.status} (${base2.body.length} bytes). ` +
              `Syntax probe (?${input.param}=${triggeringProbe.val}) returned HTTP ${triggeringProbe.res.status} (${triggeringProbe.res.body.length} bytes) ` +
              `containing ${dbMatch.engine} signature "${snippet}".`,
            expected_behavior:
              'Application treats quote delimiters as literal data via parameterized queries and returns a handled response without database syntax errors.',
            actual_behavior: `Quote delimiter probe triggered HTTP ${triggeringProbe.res.status} with ${dbMatch.engine} syntax error text.`,
            impact:
              'If user input is concatenated directly into SQL queries, attackers may alter query logic or access unauthorized records.',
            remediation:
              'Replace string-concatenated SQL with parameterized queries / prepared statements, enforce strict input type validation, and suppress raw database errors in HTTP responses.',
            limitations:
              'Non-destructive delimiter check only; no UNION extraction, boolean dumping, or database writes were executed. Manual code inspection is required to confirm exploitability.',
            references: [
              'https://owasp.org/Top10/',
              'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
              'https://cwe.mitre.org/data/definitions/89.html',
            ],
          })
        );
      } else if (
        (probe1.status >= 500 && base1.status < 500 && base2.status < 500) ||
        (probe2.status >= 500 && base1.status < 500 && base2.status < 500)
      ) {
        // Accuracy rule: NEVER report an HTTP 500 response alone as SQL injection!
        const errProbe = probe1.status >= 500 ? { val: singleQuoteVal, res: probe1 } : { val: doubleQuoteVal, res: probe2 };
        testedParameters.push({
          endpoint: input.endpoint,
          parameter: input.param,
          classification: 'error_anomaly_not_sqli',
          baselineStatus: base1.status,
          probeStatus: errProbe.res.status,
          dbEngine: null,
        });

        findings.push(
          buildEvidenceFinding({
            owasp_code: 'A10:2025',
            category: 'Mishandling of Exceptional Conditions',
            title: `Unhandled Server Error (HTTP ${errProbe.res.status}) on Malformed Input for "${input.param}" (Not Confirmed SQLi)`,
            scanner_module: 'SQLI_ENGINE',
            affected_url: `${input.endpoint}?${input.param}=`,
            http_method: 'GET',
            parameter: input.param,
            severity: 'LOW',
            confidence: 'LOW',
            detection_status: 'POTENTIAL',
            technical_description:
              'A quote-delimiter probe caused an HTTP 5xx server error relative to baseline responses, without returning any recognizable SQL engine error signature. Per accuracy policy, an HTTP 500 alone does NOT confirm SQL injection.',
            evidence:
              `Clean baselines (?${input.param}=${cleanVal}, ${altCleanVal}) returned HTTP ${base1.status}/${base2.status}. ` +
              `Delimiter probe (?${input.param}=${errProbe.val}) returned HTTP ${errProbe.res.status} without DB error text.`,
            expected_behavior: 'Malformed or unexpected input characters are validated and handled cleanly with HTTP 400 or safe fallback.',
            actual_behavior: `Endpoint returned unhandled HTTP ${errProbe.res.status}.`,
            impact: 'Unhandled exceptions may expose instability or require code review to determine whether database or parser parsing failed.',
            remediation: 'Add strict schema validation, parameterized queries, and centralized exception handling returning generic error responses.',
            limitations: 'HTTP 500 status difference without database signature is insufficient to classify as SQL Injection.',
            references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/755.html'],
          })
        );
      } else {
        testedParameters.push({
          endpoint: input.endpoint,
          parameter: input.param,
          classification: 'no_issue',
          baselineStatus: base1.status,
          probeStatus: probe1.status,
          dbEngine: null,
        });
      }
    } catch {
      // Skip unreachable or budget-capped endpoint safely
    }
  }

  if (findings.length === 0 && testedParameters.length > 0) {
    findings.push(
      buildEvidenceFinding({
        owasp_code: 'A05:2025',
        category: 'Injection / SQL Injection Assessment',
        title: `No SQL Injection Error Indicators Observed (${testedParameters.length} Parameters Tested)`,
        scanner_module: 'SQLI_ENGINE',
        affected_url: surface.baseUrl,
        http_method: 'GET',
        parameter: testedParameters.map((t) => t.parameter).join(', '),
        severity: 'INFO',
        confidence: 'MEDIUM',
        detection_status: 'INFORMATIONAL',
        technical_description:
          'Safe baseline-vs-delimiter comparison found no database error signatures or unhandled 5xx status changes across discovered GET parameters.',
        evidence: testedParameters
          .map((t) => `${t.endpoint}?${t.parameter}: baseline HTTP ${t.baselineStatus}, probe HTTP ${t.probeStatus} (no DB signature)`)
          .join(' | '),
        expected_behavior: 'Database queries safely handle quote delimiters without SQL error leakage.',
        actual_behavior: 'No SQL syntax errors or unhandled error differentials observed.',
        impact: 'No error-based SQLi indicator found on tested GET parameters; blind/time-based vectors still require code review.',
        remediation: 'Maintain parameterized queries across all backend data layers.',
        limitations: 'Safe delimiter comparison only; authenticated POST/JSON endpoints and blind SQLi require manual verification.',
        references: ['https://owasp.org/Top10/', 'https://cwe.mitre.org/data/definitions/89.html'],
      })
    );
  }

  return {
    target: surface.baseUrl,
    scan_type: 'OWASP_SQLI_ASSESSMENT',
    timestamp,
    status: 'completed',
    duration_ms: Date.now() - started,
    tool_used: 'AegisVAPT Controlled SQL Injection Engine',
    metadata: {
      tested_count: testedParameters.length,
      outcomes: testedParameters,
    },
    findings,
  };
}
