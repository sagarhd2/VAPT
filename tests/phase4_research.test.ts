import './testDbSetup.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import { cleanupTestDbDir } from './testDbSetup.ts';

const { db, initDatabase, closeDatabaseGracefully } = await import('../server/db.ts');
const {
  resolveAuthorizedScopePath,
  revisitResearchHypothesis,
  runDeepResearchSession,
} = await import('../server/deepResearchEngine.ts');
const { buildDeepResearchPdfBuffer } = await import('../server/researchPdfReport.ts');

test.after(() => {
  closeDatabaseGracefully();
  cleanupTestDbDir();
});

test('Phase 4 resolveAuthorizedScopePath enforces workspace confinement', () => {
  assert.equal(resolveAuthorizedScopePath('tests/fixtures/vuln_training_app'), 'tests/fixtures/vuln_training_app');
  assert.throws(() => resolveAuthorizedScopePath('../etc/passwd'), /relative path inside the authorized workspace/);
  assert.throws(() => resolveAuthorizedScopePath('/etc/passwd'), /relative path inside the authorized workspace/);
  assert.throws(() => resolveAuthorizedScopePath('nonexistent_dir_12345'), /not found/);
});

test('Phase 4 Deep Research persists memory, filters AI overclaims via QC gate, supports revisit, and exports 13-section PDF', async () => {
  initDatabase();
  const analyst = db.prepare('SELECT id FROM users ORDER BY id ASC LIMIT 1').get() as { id: number };
  assert.ok(analyst?.id, 'Expected seeded analyst user');

  // Mock AI invoker that intentionally tries to overclaim CONFIRMED on DR-HYP-001 to verify QC gate
  const mockedAiInvoker = async () => ({
    executive_summary: 'AI synthesized executive summary verifying multi-layer trust boundary gaps.',
    hypothesis_enrichments: [
      {
        finding_id: 'DR-HYP-001',
        root_cause_refinement: 'User-controlled search query enters sqlite3 cursor directly.',
        trust_boundary_note: 'HTTP query parameter crosses into SQLite driver boundary unparameterized.',
        contradicting_or_mitigating_note: 'Adjacent safe_lookup function demonstrates project uses placeholders elsewhere.',
        recommended_validation_step: 'Verify call graph reachability from public HTTP controller.',
        suggested_status: 'CONFIRMED',
      },
    ],
    cross_source_correlations: [
      {
        title: 'AI Correlation: Unsafe SQL & Resource Patterns',
        sources: ['Python AST', 'AI Reasoning'],
        linked_hypothesis_ids: ['DR-HYP-001', 'DR-HYP-003'],
        explanation: 'Both patterns reflect inconsistent defensive coding across data-access helpers.',
        shared_root_cause: 'Missing centralized data-access wrapper.',
      },
    ],
    additional_uncertainties: ['Runtime request routing into app.py helpers requires live WSGI verification.'],
  });

  const runOut = await runDeepResearchSession(
    {
      codebaseScope: 'tests/fixtures/vuln_training_app',
      enableOsvLookup: false,
      enableBenignLocalHttp: false,
      enableAiReasoning: true,
      createdBy: analyst.id,
    },
    mockedAiInvoker
  );

  assert.equal(runOut.llmStatus, 'completed');
  const session = db.prepare('SELECT * FROM research_sessions WHERE id = ?').get(runOut.sessionId) as Record<string, unknown>;
  assert.equal(session.status, 'completed');
  assert.match(String(session.executive_summary || ''), /AI synthesized executive summary/);

  const hypotheses = db
    .prepare('SELECT * FROM research_hypotheses WHERE session_id = ? ORDER BY id ASC')
    .all(runOut.sessionId) as Array<Record<string, unknown>>;
  assert.ok(hypotheses.length >= 10, `Expected >=10 hypotheses, got ${hypotheses.length}`);

  // Verify DR-HYP-001 was audited by QC gate after AI suggestion
  const hyp1 = hypotheses.find((h) => h.finding_uid === 'DR-HYP-001');
  assert.ok(hyp1, 'Expected DR-HYP-001');
  const qc = JSON.parse(String(hyp1.quality_control_json || '{}')) as { original_status?: string; enforced_status?: string };
  assert.equal(qc.original_status, 'CONFIRMED');
  // Since safe_validation was source_code_review AND AI injected contradicting_or_mitigating_note, QC downgrades CONFIRMED -> NEEDS_MANUAL_REVIEW!
  assert.equal(hyp1.validation_status, 'NEEDS_MANUAL_REVIEW');

  // Revisit hypothesis with mitigating note
  const revisitOut = await revisitResearchHypothesis(
    runOut.sessionId,
    Number(hyp1.id),
    'Verified sanitized upstream middleware filters non-alphanumeric queries.',
    analyst.id
  );
  assert.equal(revisitOut.hypothesis.revisit_count, 1);
  assert.equal(revisitOut.hypothesis.validation_status, 'NEEDS_MANUAL_REVIEW');

  const steps = JSON.parse(String(revisitOut.hypothesis.analysis_steps_json)) as string[];
  assert.ok(steps.some((s) => s.includes('ResearchMemoryRevisit (#1)')));

  // Build 13-section PDF report
  const pdfBuf = await buildDeepResearchPdfBuffer({ session, hypotheses });
  assert.ok(pdfBuf.subarray(0, 5).toString('utf8') === '%PDF-', 'Expected valid %PDF- header');
  assert.ok(pdfBuf.length > 2500, 'Expected non-trivial Phase 4 PDF report size');
});
