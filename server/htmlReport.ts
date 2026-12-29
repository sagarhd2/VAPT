import { retrieveKnowledgeForFindingSync, toKnowledgeAttributions } from './knowledgeRag.ts';
import type {
  FindingCorrelationRecord,
  FindingRecord,
  KnowledgeSourceAttribution,
  LlmAnalysisRecord,
  ScanAssetRecord,
  ScanCoverageRecord,
  ScanRecord,
  ScannerExecutionLogRecord,
  Severity,
  TargetRecord,
} from './types.ts';

export interface HtmlReportContext {
  assets?: ScanAssetRecord[];
  executionLogs?: ScannerExecutionLogRecord[];
  llmAnalyses?: LlmAnalysisRecord[];
  correlations?: FindingCorrelationRecord[];
  coverage?: ScanCoverageRecord | null;
}

export function escapeHtml(raw: unknown): string {
  const str = raw === null || raw === undefined ? '' : String(raw);
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function buildScanHtmlReport(
  scan: ScanRecord,
  target: TargetRecord,
  findings: FindingRecord[],
  extra?: HtmlReportContext
): string {
  const assets = extra?.assets || [];
  const logs = extra?.executionLogs || [];
  const correlations = extra?.correlations || [];
  const coverage = extra?.coverage || null;

  const getStatus = (f: FindingRecord) => {
    if (f.remediation_status === 'FALSE_POSITIVE' || f.phase6_status === 'FALSE_POSITIVE') return 'FALSE_POSITIVE';
    return f.phase6_status || f.validation_status || f.verification_status || 'POTENTIAL';
  };

  const activeFindings = findings.filter((f) => getStatus(f) !== 'FALSE_POSITIVE');
  const counts: Record<Severity, number> = {
    CRITICAL: activeFindings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: activeFindings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: activeFindings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: activeFindings.filter((f) => f.severity === 'LOW').length,
    INFO: activeFindings.filter((f) => f.severity === 'INFO').length,
  };

  const sevColors: Record<Severity, string> = {
    CRITICAL: '#dc2626',
    HIGH: '#ea580c',
    MEDIUM: '#d97706',
    LOW: '#2563eb',
    INFO: '#64748b',
  };

  const maxCount = Math.max(1, ...Object.values(counts));
  const sevOrder: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const svgBars = sevOrder
    .map((sev, idx) => {
      const val = counts[sev];
      const barH = val > 0 ? Math.max(8, Math.round((val / maxCount) * 110)) : 3;
      const x = 40 + idx * 100;
      const y = 135 - barH;
      return `
        <rect x="${x}" y="${y}" width="56" height="${barH}" rx="2" fill="${sevColors[sev]}" />
        <text x="${x + 28}" y="${y - 6}" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">${val}</text>
        <text x="${x + 28}" y="155" text-anchor="middle" font-size="11" font-weight="600" fill="#475569">${sev}</text>
      `;
    })
    .join('');

  const sortedFindings = [...findings].sort((a, b) => {
    const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    return (rank[a.severity] ?? 5) - (rank[b.severity] ?? 5);
  });

  const findingCards = sortedFindings
    .map((f, idx) => {
      const st = getStatus(f);
      const refs = safeJsonParse<string[]>(f.references_json, []);
      const parsedAi = safeJsonParse<Record<string, unknown>>(f.ai_explanation, {});
      const storedKs = safeJsonParse<KnowledgeSourceAttribution[]>(f.knowledge_sources_json, []);
      const aiKs = Array.isArray(parsedAi.knowledge_sources)
        ? (parsedAi.knowledge_sources as KnowledgeSourceAttribution[])
        : [];
      const ksList: KnowledgeSourceAttribution[] =
        aiKs.length > 0
          ? aiKs
          : storedKs.length > 0
            ? storedKs
            : toKnowledgeAttributions(retrieveKnowledgeForFindingSync(f, 2));

      const simpleSummary =
        typeof parsedAi.simple_english_explanation === 'string'
          ? parsedAi.simple_english_explanation
          : typeof parsedAi.plain_explanation === 'string'
            ? parsedAi.plain_explanation
            : '';

      const aiNarrative =
        typeof parsedAi.what_was_detected === 'string' || typeof parsedAi.plain_explanation === 'string'
          ? `${String(parsedAi.what_was_detected || parsedAi.plain_explanation)} Preconditions: ${String(parsedAi.preconditions_required || 'See technical analysis.')}`
          : `Epistemic Status: ${f.finding_kind || 'potential_vulnerability'} | Source: ${f.detection_source || f.scanner_module} | ${f.verification_notes || f.limitations}`;

      const retestText = Array.isArray(parsedAi.retest_recommendations)
        ? (parsedAi.retest_recommendations as unknown[]).map(String).join(' | ')
        : ksList[0]?.retest_recommendation ||
          `Re-run ${f.scanner_module} against ${f.affected_component} and confirm remediation.`;

      const fpText =
        typeof parsedAi.false_positive_considerations === 'string'
          ? parsedAi.false_positive_considerations
          : ksList[0]?.false_positive_indicators || f.limitations;

      const ksHtml =
        ksList.length > 0
          ? `<ul>${ksList
              .map(
                (ks) =>
                  `<li><strong>${escapeHtml(ks.title)}</strong> (${escapeHtml(ks.category_name)}) — ${escapeHtml(ks.repository)} · ${escapeHtml(ks.file_path)} · Author: ${escapeHtml(ks.author)} · License: ${escapeHtml(ks.license)}</li>`
              )
              .join('')}</ul>`
          : '<p>Deterministic AegisVAPT Verification Ruleset</p>';

      return `
        <article class="finding-card">
          <div class="finding-head" style="border-left: 5px solid ${sevColors[f.severity]}">
            <h3>${idx + 1}. ${escapeHtml(f.title)}</h3>
            <div class="meta-line">
              <span><strong>ID:</strong> ${escapeHtml(f.finding_uid || `AV-${f.id}`)}</span>
              <span><strong>Asset:</strong> ${escapeHtml(f.asset_id || f.affected_component)}</span>
              <span><strong>Severity:</strong> ${escapeHtml(f.severity)}</span>
              <span><strong>Confidence:</strong> ${escapeHtml(f.confidence)}</span>
              <span><strong>Verification:</strong> ${escapeHtml(st)}</span>
              <span><strong>CVSS:</strong> ${f.cvss_score !== null ? escapeHtml(f.cvss_score) : 'N/A'}</span>
              <span><strong>CWE:</strong> ${escapeHtml(f.cwe_id || 'N/A')}</span>
              <span><strong>CVE:</strong> ${escapeHtml(f.cve_id || 'None')}</span>
              <span><strong>Priority:</strong> ${escapeHtml(f.remediation_priority)}</span>
            </div>
          </div>
          <div class="finding-body">
            <h4>1. VULNERABILITY DESCRIPTION</h4>
            <p>${escapeHtml(f.affected_component)} — ${escapeHtml(f.technical_description || f.impact)}</p>
            <h4>2. TECHNICAL &amp; SIMPLE-ENGLISH EXPLANATION</h4>
            ${simpleSummary ? `<p><strong>Plain Summary:</strong> ${escapeHtml(simpleSummary)}</p>` : ''}
            <p>${escapeHtml(f.classification_rationale || f.technical_description || f.impact)}${f.cpe_uri ? ` (CPE: ${escapeHtml(f.cpe_uri)})` : ''}</p>
            <h4>3. ACTUAL EVIDENCE</h4>
            <pre class="evidence-box">${escapeHtml(f.evidence)}</pre>
            <h4>4. ROOT CAUSE</h4>
            <p>${escapeHtml(f.expected_behavior ? `Expected: ${f.expected_behavior} Actual: ${f.actual_behavior || ''}` : f.classification_rationale || 'Observed configuration or validation flaw.')}</p>
            <h4>5. POTENTIAL IMPACT</h4>
            <p>${escapeHtml(f.impact)} ${f.business_impact ? escapeHtml(f.business_impact) : ''}</p>
            <h4>6. VERIFICATION STATUS &amp; FALSE-POSITIVE CONSIDERATIONS</h4>
            <p><strong>${escapeHtml(st)}</strong> (Confidence: ${escapeHtml(f.confidence)}) — ${escapeHtml(fpText)}</p>
            <h4>7. REMEDIATION</h4>
            <p>${escapeHtml(f.remediation)}</p>
            <h4>8. RETEST RECOMMENDATION</h4>
            <p>${escapeHtml(retestText)}</p>
            <h4>9. AI ANALYSIS</h4>
            <p>${escapeHtml(aiNarrative)}</p>
            <h4>10. REFERENCES</h4>
            <p>${refs.length > 0 ? refs.map((r) => escapeHtml(r)).join(' | ') : 'https://owasp.org/Top10/'}</p>
            <h4>11. KNOWLEDGE SOURCE ATTRIBUTION</h4>
            ${ksHtml}
          </div>
        </article>
      `;
    })
    .join('\n');

  const assetSummaryRows = [
    ['Subdomains & DNS', assets.filter((a) => a.asset_type === 'subdomain').length],
    ['Open Ports & Services', assets.filter((a) => a.asset_type === 'port_service').length],
    ['Web Endpoints', assets.filter((a) => a.asset_type === 'endpoint').length],
    ['Directories & Files', assets.filter((a) => a.asset_type === 'directory').length],
    ['Technologies', assets.filter((a) => a.asset_type === 'technology').length],
  ]
    .map(([lbl, cnt]) => `<tr><td>${escapeHtml(lbl)}</td><td>${escapeHtml(cnt)}</td></tr>`)
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AegisVAPT Security Assessment Report — ${escapeHtml(target.name)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #f8fafc; line-height: 1.5; }
    .container { max-width: 1020px; margin: 0 auto; background: #ffffff; padding: 40px 48px; box-shadow: 0 1px 4px rgba(15,23,42,0.08); }
    .cover { background: #0f172a; color: #f8fafc; padding: 32px; border-bottom: 5px solid #0284c7; margin-bottom: 28px; border-radius: 4px; }
    .cover .eyebrow { color: #38bdf8; font-size: 12px; font-weight: 700; letter-spacing: 0.08em; }
    .cover h1 { margin: 8px 0; font-size: 24px; }
    .cover .sub { color: #cbd5e1; font-size: 13px; }
    nav.toc { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 14px 18px; border-radius: 4px; margin-bottom: 28px; font-size: 13px; }
    nav.toc a { color: #0369a1; text-decoration: none; margin-right: 16px; font-weight: 600; }
    h2 { border-bottom: 2px solid #1e293b; padding-bottom: 6px; margin-top: 32px; font-size: 17px; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
    th { background: #0f172a; color: #f8fafc; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 14px 0; }
    .kpi { border: 1px solid #cbd5e1; background: #f8fafc; padding: 12px; border-radius: 4px; }
    .kpi .lbl { font-size: 11px; color: #64748b; font-weight: 700; }
    .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .finding-card { border: 1px solid #cbd5e1; border-radius: 4px; margin: 18px 0; page-break-inside: avoid; }
    .finding-head { background: #f8fafc; padding: 12px 16px; border-bottom: 1px solid #cbd5e1; }
    .finding-head h3 { margin: 0 0 6px; font-size: 15px; }
    .meta-line { display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; color: #334155; }
    .finding-body { padding: 14px 16px; font-size: 13px; }
    .finding-body h4 { margin: 10px 0 4px; font-size: 12px; color: #0f172a; letter-spacing: 0.04em; }
    .finding-body p { margin: 0 0 8px; color: #334155; }
    .evidence-box { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 10px; font-family: ui-monospace, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-word; border-radius: 3px; }
    @media print { body { background: #ffffff; } .container { box-shadow: none; padding: 20px; } nav.toc { display: none; } }
  </style>
</head>
<body>
  <div class="container">
    <header class="cover">
      <div class="eyebrow">AEGISVAPT SECURITY ASSESSMENT REPORT</div>
      <h1>${escapeHtml(scan.scan_name || target.name)}</h1>
      <div class="sub">Target: ${escapeHtml(target.base_url)} | Scan #${escapeHtml(scan.id)} | Profile: ${escapeHtml(scan.scan_profile.toUpperCase())} | Generated: ${escapeHtml(new Date().toISOString())}</div>
    </header>

    <nav class="toc">
      <a href="#exec-summary">1. Executive Summary</a>
      <a href="#scope">2. Scope</a>
      <a href="#assets">3. Asset Discovery</a>
      <a href="#vuln-summary">4. Vulnerability Summary</a>
      <a href="#findings">5. Detailed Findings (${sortedFindings.length})</a>
      <a href="#correlations">6. Correlations</a>
      <a href="#execution">7. Execution & Limitations</a>
    </nav>

    <section id="exec-summary">
      <h2>1. Executive Summary</h2>
      <div class="kpi-grid">
        <div class="kpi"><div class="lbl">CRITICAL / HIGH</div><div class="val" style="color:#dc2626">${counts.CRITICAL + counts.HIGH}</div></div>
        <div class="kpi"><div class="lbl">MEDIUM / LOW</div><div class="val" style="color:#d97706">${counts.MEDIUM + counts.LOW}</div></div>
        <div class="kpi"><div class="lbl">ACTIVE FINDINGS</div><div class="val">${activeFindings.length}</div></div>
        <div class="kpi"><div class="lbl">COVERAGE</div><div class="val" style="color:#0284c7">${coverage?.coverage_percentage ?? 100}%</div></div>
      </div>
      ${scan.ai_summary ? `<pre class="evidence-box">${escapeHtml(scan.ai_summary)}</pre>` : ''}
    </section>

    <section id="scope">
      <h2>2. Assessment Scope</h2>
      <table>
        <tr><th>Field</th><th>Value</th></tr>
        <tr><td>Target Name</td><td>${escapeHtml(target.name)}</td></tr>
        <tr><td>Target URL / Host</td><td>${escapeHtml(target.base_url)} (${escapeHtml(target.normalized_host)})</td></tr>
        <tr><td>Environment</td><td>${escapeHtml(target.environment.toUpperCase())}</td></tr>
        <tr><td>Authorization</td><td>${escapeHtml(target.authorization_note)}</td></tr>
        <tr><td>Status & Duration</td><td>${escapeHtml(scan.status.toUpperCase())} (${escapeHtml(scan.duration_ms ?? 0)} ms)</td></tr>
      </table>
    </section>

    <section id="assets">
      <h2>3. Asset Discovery Summary</h2>
      <table>
        <tr><th>Asset Type</th><th>Discovered Count</th></tr>
        ${assetSummaryRows}
      </table>
    </section>

    <section id="vuln-summary">
      <h2>4. Vulnerability Summary</h2>
      <svg width="560" height="170" viewBox="0 0 560 170" role="img" aria-label="Vulnerability severity distribution chart">
        <line x1="25" y1="135" x2="535" y2="135" stroke="#94a3b8" stroke-width="1" />
        ${svgBars}
      </svg>
    </section>

    <section id="findings">
      <h2>5. Detailed Findings (${sortedFindings.length})</h2>
      ${findingCards || '<p>No findings recorded.</p>'}
    </section>

    <section id="correlations">
      <h2>6. Cross-Finding Correlations</h2>
      ${
        correlations.length === 0
          ? '<p>No correlated multi-finding attack paths recorded.</p>'
          : `<ul>${correlations.map((c) => `<li><strong>${escapeHtml(c.correlation_title)}</strong> (${escapeHtml(c.relationship_type)}): ${escapeHtml(c.explanation)}</li>`).join('')}</ul>`
      }
    </section>

    <section id="execution">
      <h2>7. Execution Timeline & Limitations</h2>
      <ul>
        ${logs.map((l) => `<li>${escapeHtml(l.engine_name)} [${escapeHtml(l.stage)}] — ${escapeHtml(l.status.toUpperCase())} (${escapeHtml(l.duration_ms)} ms)</li>`).join('')}
      </ul>
      <p>Checks were strictly non-destructive and restricted to authorized allowlisted targets. Potential and unverified items require manual validation of preconditions.</p>
    </section>
  </div>
</body>
</html>`;
}
