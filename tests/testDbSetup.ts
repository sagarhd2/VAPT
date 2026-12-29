import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const TEST_DB_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-vapt-test-'));
export const TEST_DB_PATH = path.join(TEST_DB_DIR, 'aegis_test.db');

if (!process.env.AEGIS_DB_PATH) {
  process.env.AEGIS_DB_PATH = TEST_DB_PATH;
}
process.env.AEGIS_TEST_IMPORT = '1';

export function cleanupTestDbDir() {
  try {
    fs.rmSync(TEST_DB_DIR, { recursive: true, force: true });
  } catch {
    // ignore cleanup failures
  }
}
