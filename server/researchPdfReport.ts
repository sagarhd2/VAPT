import PDFDocument from 'pdfkit';

export interface ResearchReportPdfPayload {
  session: Record<string, unknown>;
  hypotheses: Array<Record<string, unknown>>;
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function buildDeepResearchPdfBuffer(payload: ResearchReportPdfPayload): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      margin: 50,
      size: 'A4',
      info: {
        Title: `AegisVAPT Phase 4 Deep Vulnerability Research Report - Session #${payload.session.id}`,
        Author: 'AegisVAPT Deep Vulnerability Research Engine',
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (c: Buffer) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const s = payload.session;
    const hyps = payload.hypotheses;
    const software = safeParseJson<Array<Record<string, unknown>>>(s.software_inventory_json, []);
    const deps = safeParseJson<Array<Record<string, unknown>>>(s.dependency_analysis_json, []);
    const codeReview = safeParseJson<Record<string, unknown>>(s.code_review_summary_json, {});
    const sensitiveComps = safeParseJson<Array<Record<string, unknown>>>(s.sensitive_components_json, []);
    const advisories = safeParseJson<Array<Record<string, unknown>>>(s.advisory_correlations_json, []);
    const rejectedAdvisories = safeParseJson<Array<Record<string, unknown>>>(s.rejected_advisories_json, []);
    const crossCorrelations = safeParseJson<Array<Record<string, unknown>>>(s.cross_correlations_json, []);
    const safeValSummary = safeParseJson<Record<string, unknown>>(s.safe_validation_summary_json, {});
    const rejectedFps = safeParseJson<Array<Record<string, unknown>>>(s.rejected_false_positives_json, []);
    const uncertainties = safeParseJson<string[]>(s.remaining_uncertainties_json, []);
    const qcSummary = safeParseJson<Record<string, unknown>>(s.quality_control_summary_json, {});

    const ensureSpace = (needed = 95) => {
      if (doc.y > 790 - needed) doc.addPage();
    };

    const addHeader = (title: string) => {
      ensureSpace(85);
      doc.moveDown(0.65);
      doc.fontSize(12).fillColor('#0F172A').font('Helvetica-Bold').text(title);
      doc.moveTo(50, doc.y + 2).lineTo(545, doc.y + 2).strokeColor('#CBD5E1').lineWidth(0.75).stroke();
      doc.moveDown(0.4);
      doc.font('Helvetica').fontSize(9.2).fillColor('#1E293B');
    };

    // Cover Banner
    doc.rect(0, 0, 595.28, 92).fill('#0B1120');
    doc.fillColor('#38BDF8').fontSize(9.5).font('Helvetica-Bold').text('AEGISVAPT PHASE 4 — DEEP VULNERABILITY RESEARCH & ROOT-CAUSE REPORT', 50, 24);
    doc.fillColor('#F8FAFC').fontSize(17).text(`Research Session #${s.id} (${String(s.codebase_scope || '')})`, 50, 40, { width: 495 });
    doc
      .fillColor('#94A3B8')
      .fontSize(8.5)
      .font('Helvetica')
      .text(`Status: ${String(s.status).toUpperCase()}  |  AI Reasoning: ${String(s.llm_status).toUpperCase()}  |  Generated: ${new Date().toISOString()}`, 50, 68);
    doc.y = 108;

    // 1. Executive Summary
    addHeader('1. Executive Summary');
    doc.text(String(s.executive_summary || 'Deep vulnerability research completed.'));

    // 2. Software Inventory
    addHeader('2. Software Inventory');
    if (software.length === 0) {
      doc.text('No software runtime/framework components recorded.');
    } else {
      software.slice(0, 25).forEach((sw) => {
        ensureSpace(24);
        doc.text(`• ${sw.name} (${sw.category} · ${sw.language_or_runtime}) — Version: ${sw.version || 'Unspecified'} [${sw.detection_source}]`);
      });
    }

    // 3. Technology & Dependency Analysis
    addHeader('3. Technology & Dependency Analysis');
    if (deps.length === 0) {
      doc.text('No dependency manifest files detected in analyzed scope.');
    } else {
      deps.slice(0, 30).forEach((d) => {
        ensureSpace(22);
        doc.text(`• ${d.name} (${d.ecosystem}): ${d.declared_spec} [Manifest: ${d.manifest_file}]${d.backport_or_build_note ? ` — ${d.backport_or_build_note}` : ''}`);
      });
    }

    // 4. Source-Code Review Results
    addHeader('4. Source-Code Review Results');
    doc.text(
      `Scope: ${codeReview.scope_analyzed || s.codebase_scope} | Files Analyzed: ${codeReview.files_analyzed ?? 0} | Languages: ${(Array.isArray(codeReview.languages_detected) ? codeReview.languages_detected.join(', ') : 'N/A')} | Hypotheses: ${hyps.length} | Suppressed Safe Patterns: ${rejectedFps.length}`
    );
    if (rejectedFps.length > 0) {
      doc.moveDown(0.25);
      doc.font('Helvetica-Bold').text('Verified Protected Patterns (False Positives Suppressed):');
      doc.font('Helvetica');
      rejectedFps.slice(0, 12).forEach((fp) => {
        ensureSpace(22);
        doc.text(`• ${fp.file_path}:${fp.line} (${fp.pattern}) — ${fp.reason}`);
      });
    }

    // 5. Security-Sensitive Components
    addHeader('5. Security-Sensitive Components');
    if (sensitiveComps.length === 0) {
      doc.text('No explicit security-sensitive components mapped.');
    } else {
      sensitiveComps.slice(0, 20).forEach((c) => {
        ensureSpace(26);
        doc.text(`• ${c.component_name} (${c.component_type}) @ ${c.file_path}:${c.line_start}-${c.line_end} — ${c.purpose}`);
      });
    }

    // 6. Vulnerability Hypotheses
    addHeader('6. Vulnerability Hypotheses');
    if (hyps.length === 0) {
      doc.text('No vulnerability hypotheses generated.');
    } else {
      hyps.slice(0, 25).forEach((h) => {
        ensureSpace(45);
        doc.font('Helvetica-Bold').text(`${h.finding_uid} — ${h.title}`);
        doc.font('Helvetica').text(
          `Component: ${h.affected_component} | Status: ${h.validation_status} | Severity: ${h.severity} | Confidence: ${h.confidence}`
        );
        doc.text(`Suspicious Behavior: ${h.suspicious_behavior}`);
        doc.moveDown(0.2);
      });
    }

    // 7. Root-Cause Analysis
    addHeader('7. Root-Cause Analysis');
    hyps.slice(0, 18).forEach((h) => {
      ensureSpace(85);
      const rc = safeParseJson<Record<string, string>>(h.root_cause_json, {});
      doc.font('Helvetica-Bold').text(`${h.finding_uid}: ${h.title}`);
      doc.font('Helvetica');
      doc.text(`Involved Component: ${rc.involved_component || h.affected_component}`);
      doc.text(`Security Assumption: ${rc.security_assumption || 'N/A'}`);
      doc.text(`Influencing Input/State: ${rc.influencing_input_or_state || 'N/A'}`);
      doc.text(`Missing Validation/Protection: ${rc.missing_validation_or_protection || 'N/A'}`);
      doc.text(`Expected vs Divergent Behavior: ${rc.expected_behavior || ''} || ${rc.divergent_evidence || ''}`);
      doc.text(`Required Conditions & Impact: ${rc.required_conditions || ''} | Impact: ${rc.potential_impact || ''}`);
      doc.moveDown(0.25);
    });

    // 8. Evidence & Code References
    addHeader('8. Evidence & Code References');
    const codeHyps = hyps.filter((h) => h.file_path);
    if (codeHyps.length === 0) {
      doc.text('No source-code line references recorded.');
    } else {
      codeHyps.slice(0, 18).forEach((h) => {
        ensureSpace(65);
        doc.font('Helvetica-Bold').text(`${h.finding_uid} — ${h.file_path}:${h.line_start}-${h.line_end}`);
        doc.font('Courier').fontSize(8).text(String(h.code_evidence || '').slice(0, 360));
        doc.font('Helvetica').fontSize(9.2);
        doc.moveDown(0.2);
      });
    }

    // 9. Known CVE Correlations
    addHeader('9. Known CVE Correlations & Version Verification');
    if (advisories.length === 0) {
      doc.text('No vulnerable version range matches identified.');
    } else {
      advisories.forEach((a) => {
        ensureSpace(35);
        doc.text(
          `• ${a.cve_id} (${a.affected_product} ${a.installed_version}) | Range: ${a.affected_version_range} | Fixed: ${a.fixed_version || 'N/A'} | Status: ${a.match_status} | Source: ${a.advisory_source}`
        );
        if (a.backport_note) doc.text(`  Note: ${a.backport_note}`);
      });
    }
    if (rejectedAdvisories.length > 0) {
      doc.moveDown(0.25);
      doc.font('Helvetica-Bold').text('Rejected / Patched Advisories (Verified Not Affected or Unconfirmed Version):');
      doc.font('Helvetica');
      rejectedAdvisories.forEach((a) => {
        ensureSpace(25);
        doc.text(`• ${a.cve_id} (${a.affected_product} ${a.installed_version || 'unknown'}) — ${a.match_status}: ${a.rejected_reason || ''}`);
      });
    }
    if (crossCorrelations.length > 0) {
      doc.moveDown(0.3);
      doc.font('Helvetica-Bold').text('Cross-Source Correlations:');
      doc.font('Helvetica');
      crossCorrelations.forEach((c) => {
        ensureSpace(35);
        doc.text(`• ${c.title}: ${c.explanation} (Shared Root Cause: ${c.shared_root_cause})`);
      });
    }

    // 10. Confidence & Severity (+ Quality Control)
    addHeader('10. Confidence, Severity & Quality Control Audit');
    doc.text(
      `Quality Control Summary: Checked ${qcSummary.total_checked ?? hyps.length} hypotheses | Status Downgrades: ${qcSummary.downgraded_count ?? 0} | Hallucination Flags: ${qcSummary.hallucination_flags_count ?? 0}.`
    );
    const statusMap: Record<string, number> = {};
    hyps.forEach((h) => {
      const k = String(h.validation_status);
      statusMap[k] = (statusMap[k] || 0) + 1;
    });
    doc.text(`Quality Status Breakdown: ${Object.entries(statusMap).map(([k, v]) => `${k}: ${v}`).join(' | ') || 'None'}`);

    // 11. Safe Validation Results
    addHeader('11. Safe Non-Destructive Validation Results');
    doc.text(
      `Evaluated: ${safeValSummary.total_hypotheses_evaluated ?? hyps.length} | Verified Vulnerable Patterns: ${safeValSummary.verified_vulnerable_pattern ?? 0} | Verified Protected Suppressed: ${safeValSummary.verified_protected_suppressed ?? 0} | Inconclusive/Manual Review: ${safeValSummary.inconclusive_or_manual_review ?? 0}`
    );

    // 12. Remediation Recommendations
    addHeader('12. Remediation Recommendations');
    hyps.slice(0, 20).forEach((h) => {
      ensureSpace(28);
      doc.text(`• [${h.severity} / ${h.validation_status}] ${h.finding_uid}: ${h.remediation}`);
    });

    // 13. Remaining Uncertainties
    addHeader('13. Remaining Uncertainties & Research Boundaries');
    uncertainties.forEach((u) => {
      ensureSpace(22);
      doc.text(`• ${u}`);
    });

    doc.end();
  });
}
