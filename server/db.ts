import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { KNOWLEDGE_CATEGORIES_28 } from './knowledgeCatalog.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const ENV_DB_PATH = process.env.AEGIS_DB_PATH?.trim();
export const DB_PATH = ENV_DB_PATH
  ? ENV_DB_PATH === ':memory:'
    ? ':memory:'
    : path.resolve(process.cwd(), ENV_DB_PATH)
  : path.join(DATA_DIR, 'aegis_vapt.db');

if (DB_PATH !== ':memory:') {
  const dir = path.dirname(DB_PATH);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

export interface DbStartupRecoveryInfo {
  recoveredFromCorruption: boolean;
  quarantineDir: string | null;
  corruptionReason: string | null;
  occurredAt: string | null;
}

let dbRecoveryInfo: DbStartupRecoveryInfo = {
  recoveredFromCorruption: false,
  quarantineDir: null,
  corruptionReason: null,
  occurredAt: null,
};

function configurePragmas(conn: Database.Database) {
  conn.pragma('busy_timeout = 5000');
  if (DB_PATH !== ':memory:') {
    conn.pragma('journal_mode = WAL');
    conn.pragma('synchronous = NORMAL');
    conn.pragma('wal_autocheckpoint = 200');
  }
  conn.pragma('foreign_keys = ON');
}

function quarantineCorruptDbFiles(dbPath: string): string | null {
  if (dbPath === ':memory:') return null;
  const quarantineDir = path.join(path.dirname(dbPath), `quarantine_${Date.now()}`);
  fs.mkdirSync(quarantineDir, { recursive: true });
  for (const suffix of ['', '-wal', '-shm']) {
    const src = `${dbPath}${suffix}`;
    if (fs.existsSync(src)) {
      const dest = path.join(quarantineDir, path.basename(src));
      try {
        fs.renameSync(src, dest);
      } catch {
        fs.copyFileSync(src, dest);
        fs.unlinkSync(src);
      }
    }
  }
  return quarantineDir;
}

function openHealthyDatabase(dbPath: string): Database.Database {
  let conn: Database.Database | null = null;
  try {
    conn = new Database(dbPath);
    configurePragmas(conn);
    const integrityRows = conn.pragma('integrity_check(1)') as Array<Record<string, string>>;
    const firstVal = integrityRows?.[0] ? Object.values(integrityRows[0])[0] : undefined;
    if (firstVal !== 'ok') {
      throw new Error(`SQLite integrity_check failed: ${JSON.stringify(integrityRows)}`);
    }
    // Verify schema catalog is readable (catches malformed schema errors before queries run)
    conn.prepare("SELECT count(*) FROM sqlite_master").get();
    return conn;
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    if (conn) {
      try {
        conn.close();
      } catch {
        // ignore close errors on damaged handle
      }
    }
    const qDir = quarantineCorruptDbFiles(dbPath);
    dbRecoveryInfo = {
      recoveredFromCorruption: true,
      quarantineDir: qDir,
      corruptionReason: reason,
      occurredAt: new Date().toISOString(),
    };
    console.warn(`[AegisDB] Detected malformed/corrupt SQLite database (${reason}). Quarantined to ${qDir ?? 'memory'} and rebuilt fresh DB.`);
    const freshConn = new Database(dbPath);
    configurePragmas(freshConn);
    return freshConn;
  }
}

export let db = openHealthyDatabase(DB_PATH);

export function resetCorruptDatabaseForRecovery(reason: string) {
  try {
    if (db.open) db.close();
  } catch {
    // ignore close errors
  }
  const qDir = quarantineCorruptDbFiles(DB_PATH);
  dbRecoveryInfo = {
    recoveredFromCorruption: true,
    quarantineDir: qDir,
    corruptionReason: reason,
    occurredAt: new Date().toISOString(),
  };
  console.warn(`[AegisDB] Rebuilding SQLite database after schema error (${reason}). Quarantined to ${qDir ?? 'memory'}.`);
  const freshConn = new Database(DB_PATH);
  configurePragmas(freshConn);
  db = freshConn;
  return db;
}

export function getDbRecoveryInfo(): DbStartupRecoveryInfo {
  return dbRecoveryInfo;
}

export function closeDatabaseGracefully() {
  try {
    if (db.open) {
      if (DB_PATH !== ':memory:') {
        db.pragma('wal_checkpoint(TRUNCATE)');
      }
      db.close();
    }
  } catch (err) {
    console.warn('[AegisDB] Graceful close warning:', err instanceof Error ? err.message : err);
  }
}

if (!process.env.NODE_TEST_CONTEXT) {
  let shuttingDown = false;
  const onSignal = (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    closeDatabaseGracefully();
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
}

export function hashPasswordSync(password: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { hash: derived, salt: actualSalt };
}

const ALL_SCAN_PROFILE_SQL =
  "'full', 'network', 'web', 'recon', 'owasp', 'config', 'custom', 'ports', 'tls', 'technology', 'directory', 'owasp-full', 'owasp-sqli', 'owasp-xss', 'owasp-access-control', 'owasp-auth', 'owasp-misconfig'";

function migrateScansTableIfNeeded() {
  const tableDef = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scans'")
    .get() as { sql?: string } | undefined;

  if (!tableDef?.sql) return;

  // Backward-compatible migration if existing scans table lacks new profiles or 'cancelled' status
  if (
    !tableDef.sql.includes("'technology'") ||
    !tableDef.sql.includes("'owasp-full'") ||
    !tableDef.sql.includes("'custom'") ||
    !tableDef.sql.includes("'cancelled'")
  ) {
    const existingCols = (db.prepare("PRAGMA table_info('scans')").all() as Array<{ name: string }>).map(
      (c) => c.name
    );
    db.pragma('foreign_keys = OFF');
    const migrateTx = db.transaction(() => {
      db.exec(`
        CREATE TABLE scans_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          project_id INTEGER,
          project_name TEXT,
          scan_name TEXT,
          description TEXT,
          target_id INTEGER NOT NULL,
          target_input_raw TEXT,
          target_type TEXT,
          scan_profile TEXT NOT NULL CHECK(scan_profile IN (${ALL_SCAN_PROFILE_SQL})),
          status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
          started_at TEXT NOT NULL,
          completed_at TEXT,
          duration_ms INTEGER,
          tools_used TEXT NOT NULL DEFAULT '[]',
          selected_modules_json TEXT,
          scan_settings_json TEXT,
          summary_json TEXT,
          ai_summary TEXT,
          llm_status TEXT DEFAULT 'pending',
          configuration_json TEXT,
          report_reference TEXT,
          error_message TEXT,
          created_by INTEGER NOT NULL,
          FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL,
          FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
          FOREIGN KEY (created_by) REFERENCES users(id)
        );
      `);
      const targetCols = [
        'id', 'project_id', 'project_name', 'scan_name', 'description', 'target_id',
        'target_input_raw', 'target_type', 'scan_profile', 'status', 'started_at',
        'completed_at', 'duration_ms', 'tools_used', 'selected_modules_json',
        'scan_settings_json', 'summary_json', 'ai_summary', 'llm_status',
        'configuration_json', 'report_reference', 'error_message', 'created_by',
      ];
      const commonCols = targetCols.filter((c) => existingCols.includes(c));
      const colList = commonCols.join(', ');
      db.exec(`INSERT INTO scans_new (${colList}) SELECT ${colList} FROM scans;`);
      db.exec(`
        DROP TABLE scans;
        ALTER TABLE scans_new RENAME TO scans;
        CREATE INDEX IF NOT EXISTS idx_scans_target_id ON scans(target_id);
        CREATE INDEX IF NOT EXISTS idx_scans_project_id ON scans(project_id);
      `);
    });
    migrateTx();
    db.pragma('foreign_keys = ON');
  }

  const scanColumns = db.prepare("PRAGMA table_info('scans')").all() as Array<{ name: string }>;
  const existingScanCols = new Set(scanColumns.map((c) => c.name));
  const extraScanCols: Array<[string, string]> = [
    ['llm_status', "TEXT DEFAULT 'pending'"],
    ['configuration_json', 'TEXT'],
    ['project_id', 'INTEGER'],
    ['project_name', 'TEXT'],
    ['scan_name', 'TEXT'],
    ['description', 'TEXT'],
    ['target_input_raw', 'TEXT'],
    ['target_type', 'TEXT'],
    ['selected_modules_json', 'TEXT'],
    ['scan_settings_json', 'TEXT'],
    ['report_reference', 'TEXT'],
    ['recovery_status', "TEXT DEFAULT 'none'"],
    ['stages_json', 'TEXT'],
    ['cancelled_at', 'TEXT'],
  ];
  for (const [colName, colType] of extraScanCols) {
    if (!existingScanCols.has(colName)) {
      db.exec(`ALTER TABLE scans ADD COLUMN ${colName} ${colType};`);
    }
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_scans_project_id ON scans(project_id);');

  const moduleCols = db.prepare("PRAGMA table_info('scan_module_results')").all() as Array<{ name: string }>;
  const existingModCols = new Set(moduleCols.map((c) => c.name));
  for (const [colName, colType] of [
    ['started_at', 'TEXT'],
    ['completed_at', 'TEXT'],
    ['retry_count', 'INTEGER NOT NULL DEFAULT 0'],
  ] as const) {
    if (!existingModCols.has(colName)) {
      db.exec(`ALTER TABLE scan_module_results ADD COLUMN ${colName} ${colType};`);
    }
  }

  const logsDef = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scanner_execution_logs'")
    .get() as { sql?: string } | undefined;
  if (logsDef?.sql && (!logsDef.sql.includes("'cancelled'") || !logsDef.sql.includes("'timeout'") || !logsDef.sql.includes("'interrupted'"))) {
    db.pragma('foreign_keys = OFF');
    const migrateLogsTx = db.transaction(() => {
      db.exec(`
        CREATE TABLE scanner_execution_logs_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          scan_id INTEGER NOT NULL,
          engine_name TEXT NOT NULL,
          stage TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status IN ('pending', 'running', 'completed', 'failed', 'skipped', 'retrying', 'cancelled', 'timeout', 'interrupted')),
          attempt INTEGER NOT NULL DEFAULT 1,
          duration_ms INTEGER NOT NULL DEFAULT 0,
          items_discovered INTEGER NOT NULL DEFAULT 0,
          error_message TEXT,
          started_at TEXT NOT NULL,
          completed_at TEXT,
          FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );
        INSERT INTO scanner_execution_logs_new (id, scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, error_message, started_at, completed_at)
        SELECT id, scan_id, engine_name, stage, status, attempt, duration_ms, items_discovered, error_message, started_at, completed_at FROM scanner_execution_logs;
        DROP TABLE scanner_execution_logs;
        ALTER TABLE scanner_execution_logs_new RENAME TO scanner_execution_logs;
        CREATE INDEX IF NOT EXISTS idx_scanner_logs_scan_id ON scanner_execution_logs(scan_id);
      `);
    });
    migrateLogsTx();
    db.pragma('foreign_keys = ON');
  }
}

function migrateFindingsTableIfNeeded() {
  const tableDef = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'findings'")
    .get() as { sql?: string } | undefined;

  if (tableDef?.sql && !tableDef.sql.includes("'VERY_HIGH'")) {
    db.pragma('foreign_keys = OFF');
    const migrateFindingsTx = db.transaction(() => {
      db.exec(`
        CREATE TABLE findings_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          scan_id INTEGER NOT NULL,
          target_id INTEGER NOT NULL,
          finding_uid TEXT,
          title TEXT NOT NULL,
          category TEXT NOT NULL,
          owasp_code TEXT,
          scanner_module TEXT NOT NULL,
          severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
          confidence TEXT NOT NULL CHECK(confidence IN ('VERY_HIGH', 'HIGH', 'MEDIUM', 'LOW')),
          verification_status TEXT NOT NULL CHECK(verification_status IN ('CONFIRMED', 'SUSPECTED', 'OBSERVED', 'INFORMATIONAL')),
          detection_status TEXT,
          validation_status TEXT CHECK(validation_status IN ('CONFIRMED', 'POTENTIAL', 'NEEDS_MANUAL_REVIEW', 'NOT_TESTED', 'ERROR')),
          remediation_status TEXT NOT NULL DEFAULT 'OPEN' CHECK(remediation_status IN ('OPEN', 'IN_PROGRESS', 'RESOLVED', 'FALSE_POSITIVE')),
          remediation_priority TEXT NOT NULL DEFAULT 'P4',
          cvss_score REAL,
          cvss_vector TEXT,
          affected_component TEXT NOT NULL,
          http_method TEXT,
          parameter TEXT,
          technical_description TEXT,
          evidence TEXT NOT NULL,
          expected_behavior TEXT,
          actual_behavior TEXT,
          impact TEXT NOT NULL,
          business_impact TEXT NOT NULL,
          remediation TEXT NOT NULL,
          limitations TEXT NOT NULL,
          references_json TEXT,
          classification_rationale TEXT,
          verification_notes TEXT,
          raw_evidence_ref TEXT,
          corroborating_engines_json TEXT,
          evidence_completeness_score INTEGER,
          ai_explanation TEXT,
          ai_remediation_code TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
          FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
        );
      `);
      const existingCols = (db.prepare("PRAGMA table_info('findings')").all() as Array<{ name: string }>).map(
        (c) => c.name
      );
      const targetCols = [
        'id', 'scan_id', 'target_id', 'finding_uid', 'title', 'category', 'owasp_code', 'scanner_module',
        'severity', 'confidence', 'verification_status', 'detection_status', 'validation_status',
        'remediation_status', 'remediation_priority', 'cvss_score', 'cvss_vector', 'affected_component',
        'http_method', 'parameter', 'technical_description', 'evidence', 'expected_behavior',
        'actual_behavior', 'impact', 'business_impact', 'remediation', 'limitations', 'references_json',
        'classification_rationale', 'verification_notes', 'raw_evidence_ref', 'corroborating_engines_json',
        'evidence_completeness_score', 'ai_explanation', 'ai_remediation_code', 'created_at', 'updated_at',
      ];
      const commonCols = targetCols.filter((c) => existingCols.includes(c));
      const colList = commonCols.join(', ');
      db.exec(`INSERT INTO findings_new (${colList}) SELECT ${colList} FROM findings;`);
      db.exec(`
        DROP TABLE findings;
        ALTER TABLE findings_new RENAME TO findings;
        CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
      `);
    });
    migrateFindingsTx();
    db.pragma('foreign_keys = ON');
  }

  const columns = db.prepare("PRAGMA table_info('findings')").all() as Array<{ name: string }>;
  const existingCols = new Set(columns.map((c) => c.name));

  const newCols: Array<[string, string]> = [
    ['finding_uid', 'TEXT'],
    ['http_method', 'TEXT'],
    ['parameter', 'TEXT'],
    ['detection_status', 'TEXT'],
    ['validation_status', 'TEXT'],
    ['technical_description', 'TEXT'],
    ['expected_behavior', 'TEXT'],
    ['actual_behavior', 'TEXT'],
    ['references_json', 'TEXT'],
    ['classification_rationale', 'TEXT'],
    ['verification_notes', 'TEXT'],
    ['raw_evidence_ref', 'TEXT'],
    ['corroborating_engines_json', 'TEXT'],
    ['evidence_completeness_score', 'INTEGER'],
    ['asset_id', 'TEXT'],
    ['cve_id', 'TEXT'],
    ['cwe_id', 'TEXT'],
    ['cpe_uri', 'TEXT'],
    ['cvss_v4_score', 'REAL'],
    ['cvss_v4_vector', 'TEXT'],
    ['kev_listed', 'INTEGER NOT NULL DEFAULT 0'],
    ['kev_notes', 'TEXT'],
    ['detection_source', 'TEXT'],
    ['remediation_priority_rank', 'INTEGER NOT NULL DEFAULT 5'],
    ['finding_kind', 'TEXT'],
    ['phase6_status', 'TEXT'],
    ['knowledge_sources_json', 'TEXT'],
    ['first_detected_at', 'TEXT'],
    ['last_verified_at', 'TEXT'],
  ];

  for (const [colName, colType] of newCols) {
    if (!existingCols.has(colName)) {
      db.exec(`ALTER TABLE findings ADD COLUMN ${colName} ${colType};`);
    }
  }

  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_findings_finding_uid ON findings(finding_uid);
    CREATE INDEX IF NOT EXISTS idx_findings_owasp_code ON findings(owasp_code);
    CREATE INDEX IF NOT EXISTS idx_findings_validation_status ON findings(validation_status);
    CREATE INDEX IF NOT EXISTS idx_findings_cve_id ON findings(cve_id);
    CREATE INDEX IF NOT EXISTS idx_findings_cwe_id ON findings(cwe_id);
    CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
    CREATE INDEX IF NOT EXISTS idx_findings_phase6_status ON findings(phase6_status);
    CREATE INDEX IF NOT EXISTS idx_findings_priority_rank ON findings(remediation_priority_rank);
  `);
}

export function initDatabase() {
  try {
    runInitDatabaseSchema();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/malformed|corrupt|not a database|disk image/i.test(msg) && DB_PATH !== ':memory:') {
      resetCorruptDatabaseForRecovery(msg);
      runInitDatabaseSchema();
      return;
    }
    throw err;
  }
}

function runInitDatabaseSchema() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst' CHECK(role IN ('admin', 'analyst', 'viewer')),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      csrf_token TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      description TEXT,
      created_by INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      target_input TEXT NOT NULL,
      normalized_host TEXT NOT NULL,
      target_type TEXT NOT NULL CHECK(target_type IN ('url', 'domain', 'ip')),
      base_url TEXT NOT NULL,
      authorized INTEGER NOT NULL DEFAULT 0,
      authorization_note TEXT NOT NULL,
      environment TEXT NOT NULL DEFAULT 'lab' CHECK(environment IN ('lab', 'staging', 'internal')),
      created_by INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      last_scanned_at TEXT,
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER,
      project_name TEXT,
      scan_name TEXT,
      description TEXT,
      target_id INTEGER NOT NULL,
      target_input_raw TEXT,
      target_type TEXT,
      scan_profile TEXT NOT NULL CHECK(scan_profile IN (${ALL_SCAN_PROFILE_SQL})),
      status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
      started_at TEXT NOT NULL,
      completed_at TEXT,
      duration_ms INTEGER,
      tools_used TEXT NOT NULL DEFAULT '[]',
      selected_modules_json TEXT,
      scan_settings_json TEXT,
      summary_json TEXT,
      ai_summary TEXT,
      llm_status TEXT DEFAULT 'pending',
      configuration_json TEXT,
      report_reference TEXT,
      error_message TEXT,
      recovery_status TEXT DEFAULT 'none',
      stages_json TEXT,
      cancelled_at TEXT,
      created_by INTEGER NOT NULL,
      FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL,
      FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS scan_module_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      module_name TEXT NOT NULL,
      status TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      tool_used TEXT NOT NULL,
      metadata_json TEXT,
      error_message TEXT,
      started_at TEXT,
      completed_at TEXT,
      retry_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      target_id INTEGER NOT NULL,
      finding_uid TEXT,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      owasp_code TEXT,
      scanner_module TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
      confidence TEXT NOT NULL CHECK(confidence IN ('VERY_HIGH', 'HIGH', 'MEDIUM', 'LOW')),
      verification_status TEXT NOT NULL CHECK(verification_status IN ('CONFIRMED', 'SUSPECTED', 'OBSERVED', 'INFORMATIONAL')),
      detection_status TEXT,
      validation_status TEXT CHECK(validation_status IN ('CONFIRMED', 'POTENTIAL', 'NEEDS_MANUAL_REVIEW', 'NOT_TESTED', 'ERROR')),
      remediation_status TEXT NOT NULL DEFAULT 'OPEN' CHECK(remediation_status IN ('OPEN', 'IN_PROGRESS', 'RESOLVED', 'FALSE_POSITIVE')),
      remediation_priority TEXT NOT NULL DEFAULT 'P4',
      cvss_score REAL,
      cvss_vector TEXT,
      affected_component TEXT NOT NULL,
      http_method TEXT,
      parameter TEXT,
      technical_description TEXT,
      evidence TEXT NOT NULL,
      expected_behavior TEXT,
      actual_behavior TEXT,
      impact TEXT NOT NULL,
      business_impact TEXT NOT NULL,
      remediation TEXT NOT NULL,
      limitations TEXT NOT NULL,
      references_json TEXT,
      classification_rationale TEXT,
      verification_notes TEXT,
      raw_evidence_ref TEXT,
      corroborating_engines_json TEXT,
      evidence_completeness_score INTEGER,
      asset_id TEXT,
      cve_id TEXT,
      cwe_id TEXT,
      cpe_uri TEXT,
      cvss_v4_score REAL,
      cvss_v4_vector TEXT,
      kev_listed INTEGER NOT NULL DEFAULT 0,
      kev_notes TEXT,
      detection_source TEXT,
      remediation_priority_rank INTEGER NOT NULL DEFAULT 5,
      finding_kind TEXT,
      phase6_status TEXT,
      knowledge_sources_json TEXT,
      first_detected_at TEXT,
      last_verified_at TEXT,
      ai_explanation TEXT,
      ai_remediation_code TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
      FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scan_coverage (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL UNIQUE,
      total_in_scope_hosts INTEGER NOT NULL DEFAULT 1,
      hosts_assessed INTEGER NOT NULL DEFAULT 0,
      hosts_unavailable INTEGER NOT NULL DEFAULT 0,
      endpoints_discovered INTEGER NOT NULL DEFAULT 0,
      endpoints_tested INTEGER NOT NULL DEFAULT 0,
      endpoints_not_tested INTEGER NOT NULL DEFAULT 0,
      parameters_discovered INTEGER NOT NULL DEFAULT 0,
      parameters_assessed INTEGER NOT NULL DEFAULT 0,
      checks_completed INTEGER NOT NULL DEFAULT 0,
      checks_failed INTEGER NOT NULL DEFAULT 0,
      checks_skipped INTEGER NOT NULL DEFAULT 0,
      coverage_percentage INTEGER NOT NULL DEFAULT 0,
      assessment_outcome TEXT NOT NULL CHECK(assessment_outcome IN ('VULNERABILITIES_OBSERVED', 'NO_VULNERABILITY_DETECTED', 'NOT_TESTED', 'SCAN_FAILED', 'TARGET_UNAVAILABLE')),
      untested_assets_json TEXT NOT NULL DEFAULT '[]',
      scanner_errors_json TEXT NOT NULL DEFAULT '[]',
      notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scan_assets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      target_id INTEGER NOT NULL,
      asset_type TEXT NOT NULL CHECK(asset_type IN ('domain', 'subdomain', 'host', 'port_service', 'webapp', 'endpoint', 'parameter', 'form', 'directory', 'technology')),
      identifier TEXT NOT NULL,
      parent_asset_id INTEGER,
      metadata_json TEXT,
      reachable INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
      FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
      FOREIGN KEY (parent_asset_id) REFERENCES scan_assets(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS scanner_execution_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      engine_name TEXT NOT NULL,
      stage TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending', 'running', 'completed', 'failed', 'skipped', 'retrying', 'cancelled', 'timeout', 'interrupted')),
      attempt INTEGER NOT NULL DEFAULT 1,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      items_discovered INTEGER NOT NULL DEFAULT 0,
      error_message TEXT,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS llm_analyses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      agent_role TEXT NOT NULL,
      model_name TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('completed', 'skipped', 'failed')),
      structured_json TEXT,
      raw_summary TEXT,
      error_message TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS finding_correlations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      correlation_title TEXT NOT NULL,
      relationship_type TEXT NOT NULL CHECK(relationship_type IN ('related_misconfig', 'duplicate_indicator', 'attack_chain', 'shared_root_cause')),
      finding_ids_json TEXT NOT NULL,
      explanation TEXT NOT NULL,
      remediation_strategy TEXT NOT NULL,
      confidence TEXT NOT NULL CHECK(confidence IN ('HIGH', 'MEDIUM', 'LOW')),
      created_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS research_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER,
      target_id INTEGER,
      codebase_scope TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('running', 'completed', 'failed')),
      llm_status TEXT NOT NULL DEFAULT 'pending' CHECK(llm_status IN ('pending', 'completed', 'skipped', 'failed')),
      executive_summary TEXT,
      software_inventory_json TEXT NOT NULL DEFAULT '[]',
      dependency_analysis_json TEXT NOT NULL DEFAULT '[]',
      code_review_summary_json TEXT NOT NULL DEFAULT '{}',
      sensitive_components_json TEXT NOT NULL DEFAULT '[]',
      advisory_correlations_json TEXT NOT NULL DEFAULT '[]',
      rejected_advisories_json TEXT NOT NULL DEFAULT '[]',
      cross_correlations_json TEXT NOT NULL DEFAULT '[]',
      safe_validation_summary_json TEXT NOT NULL DEFAULT '{}',
      rejected_false_positives_json TEXT NOT NULL DEFAULT '[]',
      remaining_uncertainties_json TEXT NOT NULL DEFAULT '[]',
      quality_control_summary_json TEXT NOT NULL DEFAULT '{}',
      error_message TEXT,
      created_by INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
      FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL,
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS research_hypotheses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id INTEGER NOT NULL,
      scan_id INTEGER,
      finding_uid TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      affected_component TEXT NOT NULL,
      file_path TEXT,
      line_start INTEGER,
      line_end INTEGER,
      code_evidence TEXT,
      suspicious_behavior TEXT NOT NULL,
      security_impact TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
      confidence TEXT NOT NULL CHECK(confidence IN ('HIGH', 'MEDIUM', 'LOW')),
      validation_status TEXT NOT NULL CHECK(validation_status IN ('CONFIRMED', 'POTENTIAL', 'NEEDS_MANUAL_REVIEW', 'OBSERVATION', 'INFORMATIONAL', 'NOT_TESTED')),
      recommended_safe_validation TEXT NOT NULL,
      remediation TEXT NOT NULL,
      root_cause_json TEXT NOT NULL,
      supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
      contradicting_evidence_json TEXT NOT NULL DEFAULT '[]',
      analysis_steps_json TEXT NOT NULL DEFAULT '[]',
      related_cve_ids_json TEXT NOT NULL DEFAULT '[]',
      safe_validation_json TEXT,
      quality_control_json TEXT,
      final_conclusion TEXT NOT NULL,
      revisit_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES research_sessions(id) ON DELETE CASCADE,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      details TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS error_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      scan_id INTEGER,
      module_name TEXT NOT NULL,
      function_name TEXT NOT NULL,
      error_category TEXT NOT NULL,
      error_message TEXT NOT NULL,
      stack_trace TEXT,
      retry_count INTEGER NOT NULL DEFAULT 0,
      recovery_status TEXT NOT NULL DEFAULT 'none',
      resolved INTEGER NOT NULL DEFAULT 0,
      resolved_at TEXT,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS skill_sources (
      source_id INTEGER PRIMARY KEY AUTOINCREMENT,
      repository TEXT NOT NULL,
      file_path TEXT NOT NULL,
      author TEXT NOT NULL,
      license TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      review_status TEXT NOT NULL DEFAULT 'accepted' CHECK(review_status IN ('accepted', 'rejected', 'sanitized')),
      rejection_reason TEXT,
      last_synced TEXT NOT NULL,
      UNIQUE(repository, file_path)
    );

    CREATE TABLE IF NOT EXISTS vulnerability_categories (
      category_id INTEGER PRIMARY KEY AUTOINCREMENT,
      category_name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vulnerability_knowledge (
      knowledge_id INTEGER PRIMARY KEY AUTOINCREMENT,
      category_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      root_cause TEXT NOT NULL,
      affected_components TEXT NOT NULL DEFAULT '',
      conditions_required TEXT NOT NULL DEFAULT '',
      detection_indicators TEXT NOT NULL,
      evidence_requirements TEXT NOT NULL DEFAULT '',
      false_positive_conditions TEXT NOT NULL,
      severity_considerations TEXT NOT NULL DEFAULT '',
      confidence_requirements TEXT NOT NULL DEFAULT '',
      remediation TEXT NOT NULL,
      verification_recommendations TEXT NOT NULL DEFAULT '',
      references_json TEXT NOT NULL DEFAULT '[]',
      source_id INTEGER NOT NULL,
      content_hash TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (category_id) REFERENCES vulnerability_categories(category_id) ON DELETE CASCADE,
      FOREIGN KEY (source_id) REFERENCES skill_sources(source_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS knowledge_versions (
      version_id INTEGER PRIMARY KEY AUTOINCREMENT,
      knowledge_id INTEGER NOT NULL,
      version INTEGER NOT NULL,
      content_hash TEXT NOT NULL,
      title TEXT NOT NULL,
      summary_change TEXT NOT NULL,
      recorded_at TEXT NOT NULL,
      FOREIGN KEY (knowledge_id) REFERENCES vulnerability_knowledge(knowledge_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS knowledge_embeddings (
      embedding_id INTEGER PRIMARY KEY AUTOINCREMENT,
      knowledge_id INTEGER NOT NULL,
      vector TEXT NOT NULL,
      embedding_model TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (knowledge_id) REFERENCES vulnerability_knowledge(knowledge_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS skill_sync_history (
      sync_id INTEGER PRIMARY KEY AUTOINCREMENT,
      repository TEXT NOT NULL,
      sync_started TEXT NOT NULL,
      sync_completed TEXT,
      files_processed INTEGER NOT NULL DEFAULT 0,
      files_accepted INTEGER NOT NULL DEFAULT 0,
      files_rejected INTEGER NOT NULL DEFAULT 0,
      duplicates_skipped INTEGER NOT NULL DEFAULT 0,
      rejected_details_json TEXT NOT NULL DEFAULT '[]',
      errors TEXT,
      status TEXT NOT NULL DEFAULT 'completed' CHECK(status IN ('running', 'completed', 'partial', 'failed'))
    );

    CREATE TABLE IF NOT EXISTS finding_knowledge_links (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      finding_id INTEGER NOT NULL,
      knowledge_id INTEGER NOT NULL,
      relevance_score REAL NOT NULL,
      usage_context TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
      FOREIGN KEY (knowledge_id) REFERENCES vulnerability_knowledge(knowledge_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_scans_target_id ON scans(target_id);
    CREATE INDEX IF NOT EXISTS idx_scan_module_results_scan_id ON scan_module_results(scan_id);
    CREATE INDEX IF NOT EXISTS idx_scan_assets_scan_id ON scan_assets(scan_id);
    CREATE INDEX IF NOT EXISTS idx_scan_assets_type ON scan_assets(asset_type);
    CREATE INDEX IF NOT EXISTS idx_scanner_logs_scan_id ON scanner_execution_logs(scan_id);
    CREATE INDEX IF NOT EXISTS idx_llm_analyses_scan_id ON llm_analyses(scan_id);
    CREATE INDEX IF NOT EXISTS idx_finding_correlations_scan_id ON finding_correlations(scan_id);
    CREATE INDEX IF NOT EXISTS idx_research_sessions_scan_id ON research_sessions(scan_id);
    CREATE INDEX IF NOT EXISTS idx_research_hypotheses_session_id ON research_hypotheses(session_id);
    CREATE INDEX IF NOT EXISTS idx_error_logs_timestamp ON error_logs(timestamp);
    CREATE INDEX IF NOT EXISTS idx_error_logs_category ON error_logs(error_category);
    CREATE INDEX IF NOT EXISTS idx_error_logs_scan_id ON error_logs(scan_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_knowledge_category ON vulnerability_knowledge(category_id);
    CREATE INDEX IF NOT EXISTS idx_vuln_knowledge_hash ON vulnerability_knowledge(content_hash);
    CREATE INDEX IF NOT EXISTS idx_knowledge_embeddings_kid ON knowledge_embeddings(knowledge_id);
    CREATE INDEX IF NOT EXISTS idx_finding_knowledge_links_fid ON finding_knowledge_links(finding_id);
  `);

  migrateScansTableIfNeeded();
  migrateFindingsTableIfNeeded();

  // Seed all 28 authoritative defensive vulnerability categories idempotently
  const insertCat = db.prepare(`
    INSERT OR IGNORE INTO vulnerability_categories (category_name, description)
    VALUES (?, ?)
  `);
  for (const cat of KNOWLEDGE_CATEGORIES_28) {
    insertCat.run(cat.category_name, cat.description);
  }

  if (dbRecoveryInfo.recoveredFromCorruption) {
    db.prepare(`
      INSERT INTO error_logs (
        timestamp, scan_id, module_name, function_name, error_category,
        error_message, stack_trace, retry_count, recovery_status, resolved
      )
      VALUES (?, NULL, 'sqlite_db', 'openHealthyDatabase', 'database_corruption', ?, NULL, 0, 'quarantined_and_rebuilt', 0)
    `).run(
      dbRecoveryInfo.occurredAt || new Date().toISOString(),
      `Corrupt SQLite database (${dbRecoveryInfo.corruptionReason || 'malformed schema'}) was quarantined to ${dbRecoveryInfo.quarantineDir || 'backup'} and rebuilt cleanly.`
    );
  }

  // Clean up any stale running scans from prior server restarts and mark them recoverable
  const restartTs = new Date().toISOString();
  const interruptedScans = db
    .prepare("SELECT id FROM scans WHERE status IN ('queued', 'running')")
    .all() as Array<{ id: number }>;

  if (interruptedScans.length > 0) {
    db.prepare(`
      UPDATE scans
      SET status = 'failed',
          recovery_status = 'interrupted',
          error_message = COALESCE(error_message, 'Scan interrupted by server restart — eligible for recovery'),
          completed_at = COALESCE(completed_at, ?)
      WHERE status IN ('queued', 'running')
    `).run(restartTs);

    db.prepare(`
      UPDATE scanner_execution_logs
      SET status = 'interrupted',
          error_message = COALESCE(error_message, 'Interrupted by server restart'),
          completed_at = COALESCE(completed_at, ?)
      WHERE status IN ('pending', 'running', 'retrying')
    `).run(restartTs);

    const insertErr = db.prepare(`
      INSERT INTO error_logs (
        timestamp, scan_id, module_name, function_name, error_category,
        error_message, stack_trace, retry_count, recovery_status, resolved
      )
      VALUES (?, ?, 'orchestrator', 'initDatabase', 'server_restart_interruption', ?, NULL, 0, 'recoverable', 0)
    `);
    for (const s of interruptedScans) {
      insertErr.run(restartTs, s.id, `Scan #${s.id} was interrupted by server restart and marked recoverable.`);
    }
  }

  // Seed default accounts for lab evaluation if users table is empty
  const userCount = (db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number }).count;
  if (userCount === 0) {
    const now = new Date().toISOString();
    const adminCreds = hashPasswordSync('Analyst@2026!');
    const viewerCreds = hashPasswordSync('Viewer@2026!');

    const insertUser = db.prepare(`
      INSERT INTO users (email, name, password_hash, salt, role, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    const adminRes = insertUser.run('analyst@vapt-lab.local', 'Lead Security Analyst', adminCreds.hash, adminCreds.salt, 'admin', now);
    insertUser.run('viewer@vapt-lab.local', 'Security Auditor (Read-Only)', viewerCreds.hash, viewerCreds.salt, 'viewer', now);

    // Seed an authorized local practice lab target so users can immediately run a real scan
    const port = process.env.DEFAULT_APP_PORT || '3000';
    db.prepare(`
      INSERT INTO targets (name, target_input, normalized_host, target_type, base_url, authorized, authorization_note, environment, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      'Local Practice Lab (Vulnerable Demo App)',
      `http://127.0.0.1:${port}/lab`,
      '127.0.0.1',
      'url',
      `http://127.0.0.1:${port}/lab`,
      1,
      'Built-in isolated ethical hacking training target authorized for local VAPT demonstration.',
      'lab',
      Number(adminRes.lastInsertRowid),
      now
    );
  }
}
