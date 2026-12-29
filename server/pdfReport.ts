import PDFDocument from 'pdfkit';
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

export interface PdfReportContext {
  assets?: ScanAssetRecord[];
  executionLogs?: ScannerExecutionLogRecord[];
  llmAnalyses?: LlmAnalysisRecord[];
  correlations?: FindingCorrelationRecord[];
  coverage?: ScanCoverageRecord | null;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#DC2626',
  HIGH: '#EA580C',
  MEDIUM: '#D97706',
  LOW: '#2563EB',
  INFO: '#64748B',
};

function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function buildScanPdfBuffer(
  scan: ScanRecord,
  target: TargetRecord,
  findings: FindingRecord[],
  extra?: PdfReportContext
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      margin: 50,
      size: 'A4',
      bufferPages: true,
      info: {
        Title: `AegisVAPT Security Assessment Report - ${target.name}`,
        Author: 'AegisVAPT Platform',
        Subject: `Authorized VAPT Report for ${target.base_url}`,
      },
    });

    const chunks: Buffer[] = [];
    let settled = false;
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        doc.end();
      } catch {
        // ignore stream close error on timeout
      }
      reject(new Error('PDF generation timed out after 15000ms'));
    }, 15000);

    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      resolve(Buffer.concat(chunks));
    });
    doc.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      reject(err);
    });

    const assets = extra?.assets || [];
    const logs = extra?.executionLogs || [];
    const llmAnalyses = extra?.llmAnalyses || [];
    const correlations = extra?.correlations || [];
    const coverage = extra?.coverage || null;

    const getPhase6Status = (f: FindingRecord) => {
      if (f.remediation_status === 'FALSE_POSITIVE' || f.phase6_status === 'FALSE_POSITIVE') return 'FALSE_POSITIVE';
      return f.phase6_status || f.validation_status || f.verification_status || 'POTENTIAL';
    };

    const activeFindings = findings.filter((f) => getPhase6Status(f) !== 'FALSE_POSITIVE');
    const confirmedFindings = activeFindings.filter((f) => getPhase6Status(f) === 'CONFIRMED');
    const potentialFindings = activeFindings.filter((f) => getPhase6Status(f) === 'POTENTIAL');
    const unverifiedFindings = activeFindings.filter(
      (f) => getPhase6Status(f) === 'UNVERIFIED' || f.validation_status === 'NEEDS_MANUAL_REVIEW'
    );
    const notTestedFindings = activeFindings.filter((f) => getPhase6Status(f) === 'NOT_TESTED');

    const counts: Record<Severity, number> = {
      CRITICAL: activeFindings.filter((f) => f.severity === 'CRITICAL').length,
      HIGH: activeFindings.filter((f) => f.severity === 'HIGH').length,
      MEDIUM: activeFindings.filter((f) => f.severity === 'MEDIUM').length,
      LOW: activeFindings.filter((f) => f.severity === 'LOW').length,
      INFO: activeFindings.filter((f) => f.severity === 'INFO').length,
    };

    const overallRisk =
      counts.CRITICAL > 0
        ? 'CRITICAL'
        : counts.HIGH > 0
          ? 'HIGH'
          : counts.MEDIUM > 0
            ? 'MEDIUM'
            : counts.LOW > 0
              ? 'LOW'
              : 'INFORMATIONAL';

    const ensureSpace = (needed = 90) => {
      if (doc.y > 765 - needed) {
        doc.addPage();
        doc.y = 62;
      }
    };

    const addSectionHeader = (title: string, addBookmark = true) => {
      ensureSpace(95);
      if (addBookmark && doc.outline) {
        doc.outline.addItem(title);
      }
      doc.moveDown(0.5);
      doc.fontSize(13).fillColor('#0F172A').font('Helvetica-Bold').text(title, 50);
      doc.moveTo(50, doc.y + 3).lineTo(545, doc.y + 3).strokeColor('#1E293B').lineWidth(1).stroke();
      doc.moveDown(0.6);
      doc.font('Helvetica').fontSize(9.5).fillColor('#1E293B');
    };

    const drawKeyValRow = (label: string, value: string, yPos?: number) => {
      const y = yPos ?? doc.y;
      doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#475569').text(label, 50, y, { width: 155 });
      doc.font('Helvetica').fontSize(8.5).fillColor('#0F172A').text(value, 210, y, { width: 335 });
      doc.y = Math.max(doc.y, y + 14);
    };

    // ==================== PAGE 1: DEDICATED COVER PAGE ====================
    doc.rect(0, 0, 595.28, 220).fill('#0F172A');
    doc.rect(0, 220, 595.28, 6).fill('#0284C7');

    doc.fillColor('#38BDF8').font('Helvetica-Bold').fontSize(10).text('AEGISVAPT SECURITY ASSESSMENT REPORT', 50, 52);
    const coverTitle = scan.scan_name
      ? `${scan.project_name ? `${scan.project_name} — ` : ''}${scan.scan_name}`
      : `Vulnerability Assessment: ${target.name}`;
    doc.fillColor('#F8FAFC').font('Helvetica-Bold').fontSize(22).text(coverTitle, 50, 76, { width: 495 });
    doc
      .fillColor('#CBD5E1')
      .font('Helvetica')
      .fontSize(11)
      .text(`Target Endpoint: ${target.base_url}`, 50, 152, { width: 495 });
    doc
      .fillColor('#94A3B8')
      .fontSize(9.5)
      .text(`Environment: ${target.environment.toUpperCase()}   |   Profile: ${scan.scan_profile.toUpperCase()}   |   Scan ID: #${scan.id}`, 50, 174);

    // Cover metadata panel
    doc.roundedRect(50, 270, 495, 220, 4).fillAndStroke('#F8FAFC', '#CBD5E1');
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(11).text('Assessment Identification & Scope Record', 68, 288);
    doc.moveTo(68, 306).lineTo(527, 306).strokeColor('#CBD5E1').lineWidth(0.75).stroke();

    doc.y = 320;
    const coverRows: Array<[string, string]> = [
      ['Organization / Project', scan.project_name || 'Standard Security Workspace'],
      ['Target Name', target.name],
      ['Target Host / URL', `${target.normalized_host} (${target.base_url})`],
      ['Assessment Type', `${scan.scan_profile.toUpperCase()} Automated + Evidence-Driven VAPT`],
      ['Assessment Date', scan.started_at],
      ['Completion Timestamp', scan.completed_at || new Date().toISOString()],
      ['Total Duration', `${scan.duration_ms ?? 0} ms`],
      ['Overall Risk Rating', overallRisk],
      ['Coverage Outcome', coverage ? `${coverage.coverage_percentage}% (${coverage.assessment_outcome})` : 'Recorded'],
    ];
    for (const [lbl, val] of coverRows) {
      const rowY = doc.y;
      doc.font('Helvetica-Bold').fontSize(9).fillColor('#475569').text(lbl, 68, rowY, { width: 165 });
      doc.font('Helvetica').fontSize(9).fillColor('#0F172A').text(val, 240, rowY, { width: 285 });
      doc.y = rowY + 17;
    }

    // Overall risk banner on cover
    const riskColor = SEVERITY_COLORS[overallRisk === 'INFORMATIONAL' ? 'INFO' : (overallRisk as Severity)];
    doc.roundedRect(50, 520, 495, 58, 4).fillAndStroke('#F1F5F9', '#CBD5E1');
    doc.rect(50, 520, 8, 58).fill(riskColor);
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(10).text(`Executive Posture Classification: ${overallRisk}`, 72, 534);
    doc
      .font('Helvetica')
      .fontSize(8.8)
      .fillColor('#334155')
      .text(
        `Active Findings: ${activeFindings.length} (${confirmedFindings.length} Confirmed, ${potentialFindings.length} Potential, ${unverifiedFindings.length} Unverified). Strictly evidence-based scoring; severity and confidence are tracked independently.`,
        72,
        550,
        { width: 455 }
      );

    doc
      .fillColor('#64748B')
      .fontSize(8)
      .text('CONFIDENTIAL — AUTHORIZED SECURITY ASSESSMENT DELIVERABLE', 50, 760, { align: 'center', width: 495 });

    // ==================== PAGE 2: EXECUTIVE SUMMARY ====================
    doc.addPage();
    doc.y = 62;
    addSectionHeader('1. Executive Summary');
    doc.text(
      `This report documents the automated multi-engine Vulnerability Assessment and Penetration Testing (VAPT) execution against "${target.name}" (${target.base_url}). All reported vulnerabilities, component versions, CVE matches, and correlations are derived strictly from recorded telemetry in the assessment database.`
    );
    doc.moveDown(0.6);

    // 4-metric KPI summary strip
    const kpis: Array<{ label: string; value: string; color: string }> = [
      { label: 'CRITICAL / HIGH', value: String(counts.CRITICAL + counts.HIGH), color: '#DC2626' },
      { label: 'MEDIUM / LOW', value: String(counts.MEDIUM + counts.LOW), color: '#D97706' },
      { label: 'CONFIRMED', value: String(confirmedFindings.length), color: '#059669' },
      { label: 'COVERAGE', value: `${coverage?.coverage_percentage ?? 100}%`, color: '#0284C7' },
    ];
    const boxY = doc.y;
    kpis.forEach((k, i) => {
      const x = 50 + i * 126;
      doc.roundedRect(x, boxY, 118, 46, 3).fillAndStroke('#F8FAFC', '#CBD5E1');
      doc.font('Helvetica-Bold').fontSize(7.5).fillColor('#64748B').text(k.label, x + 10, boxY + 8, { width: 98 });
      doc.font('Helvetica-Bold').fontSize(15).fillColor(k.color).text(k.value, x + 10, boxY + 21, { width: 98 });
    });
    doc.y = boxY + 58;

    doc.font('Helvetica').fontSize(9.5).fillColor('#1E293B');
    doc.text(
      `Summary Breakdown: Active Findings=${activeFindings.length} | Confirmed=${confirmedFindings.length} | Potential=${potentialFindings.length} | Unverified=${unverifiedFindings.length} | Informational=${activeFindings.filter((f) => f.severity === 'INFO').length} | Not Tested=${notTestedFindings.length} | False Positives Excluded=${findings.length - activeFindings.length}.`
    );

    if (scan.ai_summary) {
      doc.moveDown(0.6);
      doc.font('Helvetica-Bold').fontSize(10).fillColor('#0F172A').text('AI Security Synthesis');
      doc.moveDown(0.2);
      doc.font('Helvetica').fontSize(9).fillColor('#1E293B').text(scan.ai_summary.replace(/[#*`]/g, '').slice(0, 2200));
    }

    // ==================== 2. ASSESSMENT SCOPE ====================
    addSectionHeader('2. Assessment Scope & Boundaries');
    drawKeyValRow('Target Name', target.name);
    drawKeyValRow('Base URL / Input', `${target.base_url} (${target.target_input})`);
    drawKeyValRow('Normalized Host', `${target.normalized_host} [${target.target_type.toUpperCase()}]`);
    drawKeyValRow('Authorization Note', target.authorization_note);
    drawKeyValRow('Scan Profile', scan.scan_profile.toUpperCase());
    drawKeyValRow('Assessment Status', `${scan.status.toUpperCase()} (${scan.started_at} -> ${scan.completed_at || 'N/A'})`);
    let toolsList: string[] = [];
    try {
      toolsList = JSON.parse(scan.tools_used);
    } catch {
      toolsList = [scan.tools_used];
    }
    drawKeyValRow('Assessment Engines', toolsList.join(', ') || 'AegisVAPT Multi-Engine Pipeline');

    // ==================== 3. ASSET DISCOVERY SUMMARY ====================
    addSectionHeader('3. Asset Discovery Summary');
    const subdomains = assets.filter((a) => a.asset_type === 'subdomain');
    const ports = assets.filter((a) => a.asset_type === 'port_service');
    const endpoints = assets.filter((a) => a.asset_type === 'endpoint');
    const dirs = assets.filter((a) => a.asset_type === 'directory');
    const techs = assets.filter((a) => a.asset_type === 'technology');

    const assetRows: Array<[string, number, string]> = [
      ['Subdomains & DNS Hosts', subdomains.length, subdomains.slice(0, 4).map((s) => s.identifier).join(', ') || 'None beyond primary host'],
      ['Open TCP Ports & Services', ports.length, ports.slice(0, 5).map((p) => p.identifier).join(', ') || 'None observed'],
      ['Web Endpoints & APIs', endpoints.length, endpoints.slice(0, 4).map((e) => e.identifier).join(', ') || 'Primary target route'],
      ['Directories & Files', dirs.length, dirs.slice(0, 4).map((d) => d.identifier).join(', ') || 'None flagged'],
      ['Detected Technologies', techs.length, techs.slice(0, 5).map((t) => t.identifier).join(', ') || 'None fingerprinted'],
    ];

    const tableTop = doc.y;
    doc.rect(50, tableTop, 495, 18).fill('#0F172A');
    doc.fillColor('#F8FAFC').font('Helvetica-Bold').fontSize(8.5);
    doc.text('Asset Category', 58, tableTop + 5, { width: 145 });
    doc.text('Count', 208, tableTop + 5, { width: 45 });
    doc.text('Sample Observed Identifiers', 260, tableTop + 5, { width: 278 });
    doc.y = tableTop + 18;

    assetRows.forEach(([cat, cnt, sample], idx) => {
      ensureSpace(26);
      const ry = doc.y;
      doc.rect(50, ry, 495, 20).fillAndStroke(idx % 2 === 0 ? '#FFFFFF' : '#F8FAFC', '#E2E8F0');
      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(8.2).text(cat, 58, ry + 5, { width: 145 });
      doc.font('Helvetica').text(String(cnt), 208, ry + 5, { width: 45 });
      doc.fillColor('#334155').text(sample.slice(0, 90), 260, ry + 5, { width: 278 });
      doc.y = ry + 20;
    });

    // ==================== 4. VULNERABILITY SUMMARY & BAR CHART ====================
    addSectionHeader('4. Vulnerability Summary & Severity Chart');
    ensureSpace(170);
    const chartX = 60;
    const chartY = doc.y + 8;
    const chartW = 475;
    const chartH = 115;
    doc.roundedRect(50, chartY - 8, 495, chartH + 42, 4).fillAndStroke('#F8FAFC', '#CBD5E1');

    const sevOrder: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
    const maxCount = Math.max(1, ...sevOrder.map((s) => counts[s]));
    const barGap = 24;
    const barW = (chartW - barGap * 6) / 5;

    // Baseline
    doc.moveTo(chartX, chartY + chartH - 18).lineTo(chartX + chartW, chartY + chartH - 18).strokeColor('#94A3B8').lineWidth(0.75).stroke();

    sevOrder.forEach((sev, idx) => {
      const val = counts[sev];
      const maxBarH = chartH - 36;
      const barH = val > 0 ? Math.max(6, Math.round((val / maxCount) * maxBarH)) : 2;
      const bx = chartX + barGap + idx * (barW + barGap);
      const by = chartY + chartH - 18 - barH;

      doc.rect(bx, by, barW, barH).fill(SEVERITY_COLORS[sev]);
      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(9).text(String(val), bx, by - 12, { width: barW, align: 'center' });
      doc.fillColor('#475569').font('Helvetica-Bold').fontSize(8).text(sev, bx, chartY + chartH - 12, { width: barW, align: 'center' });
    });
    doc.y = chartY + chartH + 46;

    doc.font('Helvetica').fontSize(9).fillColor('#1E293B').text(
      `Verification Matrix — Confirmed: ${confirmedFindings.length} | Potential: ${potentialFindings.length} | Unverified: ${unverifiedFindings.length} | Informational: ${activeFindings.filter((f) => getPhase6Status(f) === 'INFORMATIONAL').length} | Not Tested: ${notTestedFindings.length}`
    );

    // ==================== 5. DETAILED FINDINGS (8-SECTION LAYOUT) ====================
    addSectionHeader('5. Detailed Vulnerability Findings');
    const sortedFindings = [...findings].sort((a, b) => {
      const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      return (rank[a.severity] ?? 5) - (rank[b.severity] ?? 5);
    });

    if (sortedFindings.length === 0) {
      doc.text('No vulnerability findings were recorded for this assessment.');
    } else {
      sortedFindings.forEach((f, idx) => {
        ensureSpace(220);
        const p6Status = getPhase6Status(f);
        const sevColor = SEVERITY_COLORS[f.severity] || '#475569';
        const headerY = doc.y + 4;

        if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
          doc.outline?.addItem(`${f.finding_uid || f.id} [${f.severity}] ${f.title.slice(0, 55)}`);
        }

        // Clean Header Card
        doc.roundedRect(50, headerY, 495, 58, 3).fillAndStroke('#F8FAFC', '#CBD5E1');
        doc.rect(50, headerY, 6, 58).fill(sevColor);

        doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(10.5).text(
          `${idx + 1}. ${f.title}`,
          64,
          headerY + 8,
          { width: 470 }
        );
        const metaRow1 = `Finding ID: ${f.finding_uid || `AV-${f.id}`}   |   Asset: ${f.asset_id || f.affected_component.slice(0, 48)}   |   Severity: ${f.severity}   |   Confidence: ${f.confidence}   |   Verification: ${p6Status}`;
        doc.fillColor('#475569').font('Helvetica').fontSize(7.8).text(metaRow1, 64, headerY + 28, { width: 470 });
        const cvssText =
          f.cvss_score !== null
            ? `CVSS 3.1: ${f.cvss_score}${f.cvss_v4_score ? ` / v4.0: ${f.cvss_v4_score}` : ''}`
            : 'CVSS: N/A';
        const metaRow2 = `${cvssText}   |   CWE: ${f.cwe_id || 'N/A'}   |   CVE: ${f.cve_id || 'None'}   |   Priority: ${f.remediation_priority}${f.kev_listed ? '   |   CISA KEV: YES' : ''}`;
        doc.fillColor('#334155').font('Helvetica-Bold').fontSize(7.8).text(metaRow2, 64, headerY + 41, { width: 470 });
        doc.y = headerY + 66;

        const writeSubBlock = (heading: string, content: string, boxed = false) => {
          ensureSpace(48);
          doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#0F172A').text(heading, 54);
          if (boxed) {
            const boxStartY = doc.y + 2;
            const trimmed = (content || 'No telemetry recorded.').slice(0, 650);
            const textHeight = doc.font('Courier').fontSize(7.8).heightOfString(trimmed, { width: 472 });
            doc.roundedRect(54, boxStartY, 487, textHeight + 12, 2).fillAndStroke('#F1F5F9', '#CBD5E1');
            doc.fillColor('#1E293B').text(trimmed, 62, boxStartY + 6, { width: 472 });
            doc.y = boxStartY + textHeight + 16;
          } else {
            doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(content || 'Not specified.', 54, doc.y + 1, { width: 487 });
            doc.moveDown(0.3);
          }
        };

        const parsedAi = safeParseJson<Record<string, unknown>>(f.ai_explanation, {});
        const storedKs = safeParseJson<KnowledgeSourceAttribution[]>(f.knowledge_sources_json, []);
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

        writeSubBlock(
          '1. VULNERABILITY DESCRIPTION',
          `Component: ${f.affected_component}${f.http_method ? ` (${f.http_method})` : ''}${f.parameter ? ` | Parameter: ${f.parameter}` : ''}. ${f.technical_description || f.impact}`
        );
        writeSubBlock(
          '2. TECHNICAL & PLAIN EXPLANATION',
          `${simpleSummary ? `Plain Summary: ${simpleSummary} ` : ''}${f.classification_rationale || f.technical_description || f.impact}${f.cpe_uri ? ` Matched CPE: ${f.cpe_uri}.` : ''}${f.kev_notes ? ` Advisory Note: ${f.kev_notes}` : ''}`
        );
        writeSubBlock('3. ACTUAL EVIDENCE', f.evidence, true);
        writeSubBlock(
          '4. ROOT CAUSE',
          f.expected_behavior && f.actual_behavior
            ? `Expected: ${f.expected_behavior} Actual: ${f.actual_behavior}`
            : f.classification_rationale || 'Observed configuration or input validation gap.'
        );
        writeSubBlock('5. POTENTIAL IMPACT', `${f.impact} ${f.business_impact ? `Business Context: ${f.business_impact}` : ''}`);
        writeSubBlock(
          '6. VERIFICATION STATUS & FALSE-POSITIVE REVIEW',
          `Status: ${p6Status} (Confidence: ${f.confidence}, Epistemic Kind: ${f.finding_kind || 'potential_vulnerability'}). ${
            typeof parsedAi.false_positive_considerations === 'string'
              ? `False-Positive Review: ${parsedAi.false_positive_considerations} `
              : ''
          }${f.verification_notes || f.limitations}`
        );
        writeSubBlock('7. REMEDIATION', f.remediation);

        const aiRetest = Array.isArray(parsedAi.retest_recommendations)
          ? (parsedAi.retest_recommendations as unknown[]).map(String).join(' | ')
          : '';
        const ksRetest = ksList[0]?.retest_recommendation || '';
        writeSubBlock(
          '8. RETEST RECOMMENDATION',
          aiRetest || ksRetest || `Re-run ${f.scanner_module} against ${f.affected_component} and confirm absence of observed telemetry.`
        );

        let aiText = `Epistemic Status: ${f.finding_kind || 'potential_vulnerability'} (Detection Source: ${f.detection_source || f.scanner_module}). Verification Note: ${f.verification_notes || f.limitations}`;
        if (typeof parsedAi.what_was_detected === 'string' || typeof parsedAi.plain_explanation === 'string') {
          aiText = `${String(parsedAi.what_was_detected || parsedAi.plain_explanation)} Preconditions: ${String(parsedAi.preconditions_required || 'See technical details.')} Unverified: ${String(parsedAi.unverified_aspects || parsedAi.verification_note || f.limitations)}`;
        }
        writeSubBlock('9. AI SECURITY ANALYSIS', aiText);

        const refs = safeParseJson<string[]>(f.references_json, []);
        writeSubBlock('10. REFERENCES', refs.length > 0 ? refs.join(' | ') : 'https://owasp.org/Top10/');

        const ksText =
          ksList.length > 0
            ? ksList
                .map(
                  (ks) =>
                    `${ks.title} [${ks.category_name}] — Source: ${ks.repository} (${ks.file_path}) | Author: ${ks.author} | License: ${ks.license}`
                )
                .join(' ; ')
            : 'Internal AegisVAPT deterministic ruleset';
        writeSubBlock('11. KNOWLEDGE SOURCE ATTRIBUTION', ksText);

        doc.moveTo(50, doc.y + 2).lineTo(545, doc.y + 2).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
        doc.moveDown(0.5);
      });
    }

    // ==================== 6. CORRELATIONS & MULTI-AGENT ANALYSIS ====================
    addSectionHeader('6. Cross-Finding Correlations & Attack Paths');
    if (correlations.length === 0 && llmAnalyses.length === 0) {
      doc.text('No cross-finding correlations or LLM agent analyses recorded for this scan.');
    } else {
      correlations.forEach((c) => {
        ensureSpace(50);
        doc.font('Helvetica-Bold').fontSize(9).fillColor('#0F172A').text(
          `• [${c.relationship_type.toUpperCase()} | ${c.confidence}] ${c.correlation_title} (IDs: ${c.finding_ids_json})`
        );
        doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(`  Explanation: ${c.explanation}`);
        doc.text(`  Remediation Strategy: ${c.remediation_strategy}`);
        doc.moveDown(0.25);
      });
      llmAnalyses.forEach((a) => {
        ensureSpace(40);
        doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(
          `• ${a.agent_role.toUpperCase()} (${a.status}): ${(a.raw_summary || a.error_message || 'Completed').slice(0, 260)}`
        );
      });
    }

    // ==================== 7. REMEDIATION ROADMAP (P1 - P5) ====================
    addSectionHeader('7. Prioritized Remediation Roadmap');
    const roadmapOrder = [1, 2, 3, 4, 5];
    roadmapOrder.forEach((rank) => {
      const items = activeFindings.filter((f) => (f.remediation_priority_rank ?? 5) === rank);
      if (items.length === 0) return;
      ensureSpace(45);
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#0F172A').text(`Priority ${rank} (${items.length} item${items.length === 1 ? '' : 's'})`);
      items.slice(0, 10).forEach((item) => {
        ensureSpace(26);
        doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(
          `  • [${item.severity} / ${getPhase6Status(item)}] ${item.title} -> ${item.remediation.slice(0, 180)}`
        );
      });
      doc.moveDown(0.3);
    });

    // ==================== 8. EXECUTION LOGS, UNTESTED CHECKS & LIMITATIONS ====================
    addSectionHeader('8. Module Execution, Untested Checks & Scan Limitations');
    const failedOrTimeoutLogs = logs.filter((l) => l.status === 'failed' || l.status === 'timeout');
    doc.font('Helvetica-Bold').fontSize(9).text(`Execution Summary (${logs.length} module runs, ${failedOrTimeoutLogs.length} failed/timed out):`);
    doc.font('Helvetica').fontSize(8.3).fillColor('#334155');
    logs.forEach((l) => {
      ensureSpace(20);
      doc.text(`• ${l.engine_name} [${l.stage}] — ${l.status.toUpperCase()} (${l.duration_ms} ms, ${l.items_discovered} items)${l.error_message ? ` | ${l.error_message}` : ''}`);
    });
    doc.moveDown(0.4);
    doc.font('Helvetica-Bold').fontSize(9).fillColor('#0F172A').text('Assessment Conclusion & Boundaries:');
    doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(
      'Checks were conducted strictly within authorized target scope using non-destructive probes. Findings marked POTENTIAL or UNVERIFIED require manual verification of application preconditions or vendor backports before production remediation sign-off.'
    );

    // ==================== RUNNING HEADERS & PAGE NUMBERS (PAGES 2+) ====================
    const pageRange = doc.bufferedPageRange();
    for (let i = 1; i < pageRange.count; i++) {
      doc.switchToPage(i);
      doc.font('Helvetica').fontSize(7.5).fillColor('#64748B');
      doc.text(`AegisVAPT Security Assessment — ${target.name} (Scan #${scan.id})`, 50, 24, { width: 320 });
      doc.text(`CONFIDENTIAL`, 375, 24, { width: 170, align: 'right' });
      doc.moveTo(50, 36).lineTo(545, 36).strokeColor('#E2E8F0').lineWidth(0.5).stroke();

      doc.moveTo(50, 788).lineTo(545, 788).strokeColor('#E2E8F0').lineWidth(0.5).stroke();
      doc.text(`Generated ${new Date().toISOString().slice(0, 10)} | Evidence-Driven VAPT`, 50, 794, { width: 320 });
      doc.text(`Page ${i + 1} of ${pageRange.count}`, 375, 794, { width: 170, align: 'right' });
    }

    doc.end();
  });
}
