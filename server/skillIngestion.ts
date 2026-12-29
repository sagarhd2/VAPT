import { db } from './db.ts';
import { KNOWLEDGE_CATEGORIES_28 } from './knowledgeCatalog.ts';
import { computeContentHash, reviewAndSanitizeSkillMarkdown } from './knowledgePolicy.ts';
import { upsertKnowledgeEmbedding } from './knowledgeRag.ts';
import type { SkillSyncHistoryRecord } from './types.ts';

export const TARGET_GITHUB_REPO = 'https://github.com/S1N6H/Bug-Bounty-Skills';
const GITHUB_OWNER = 'S1N6H';
const GITHUB_REPO = 'Bug-Bounty-Skills';
const BASELINE_REPO = 'AegisVAPT-Defensive-Baseline';
const MAX_REPO_FILES = 60;

export interface RawSkillDocument {
  filePath: string;
  content: string;
  author?: string;
  license?: string;
}

export interface RejectedSkillDetail {
  file_path: string;
  reason: string;
}

export interface SyncIngestionSummary {
  sync_id: number;
  repository: string;
  status: 'completed' | 'partial' | 'failed';
  files_processed: number;
  files_accepted: number;
  files_rejected: number;
  duplicates_skipped: number;
  updated_count: number;
  rejected_details: RejectedSkillDetail[];
  errors: string | null;
}

export function assertAllowlistedGitHubUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error(`Blocked non-HTTPS URL during skill ingestion: ${rawUrl}`);
  }
  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname;
  const isApiRepo =
    host === 'api.github.com' &&
    path.toLowerCase().startsWith(`/repos/${GITHUB_OWNER.toLowerCase()}/${GITHUB_REPO.toLowerCase()}`);
  const isRawRepo =
    host === 'raw.githubusercontent.com' &&
    path.toLowerCase().startsWith(`/${GITHUB_OWNER.toLowerCase()}/${GITHUB_REPO.toLowerCase()}/`);
  const isWebRepo =
    host === 'github.com' &&
    path.toLowerCase().startsWith(`/${GITHUB_OWNER.toLowerCase()}/${GITHUB_REPO.toLowerCase()}`);

  if (!isApiRepo && !isRawRepo && !isWebRepo) {
    throw new Error(`SSRF Guard: blocked unauthorized external URL host/path: ${rawUrl}`);
  }
  return parsed;
}

async function fetchAllowlistedJson(url: string, signal?: AbortSignal): Promise<unknown> {
  assertAllowlistedGitHubUrl(url);
  const res = await fetch(url, {
    method: 'GET',
    redirect: 'error',
    signal,
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'AegisVAPT-SkillSync/1.0',
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub API HTTP ${res.status} on ${url}`);
  }
  return res.json();
}

async function fetchAllowlistedText(url: string, signal?: AbortSignal): Promise<string> {
  assertAllowlistedGitHubUrl(url);
  const res = await fetch(url, {
    method: 'GET',
    redirect: 'error',
    signal,
    headers: {
      Accept: 'text/plain, text/markdown',
      'User-Agent': 'AegisVAPT-SkillSync/1.0',
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub raw fetch HTTP ${res.status} on ${url}`);
  }
  return res.text();
}

function getCategoryIdMap(): Map<string, number> {
  const rows = db
    .prepare('SELECT category_id, category_name FROM vulnerability_categories')
    .all() as Array<{ category_id: number; category_name: string }>;
  const map = new Map<string, number>();
  for (const r of rows) {
    map.set(r.category_name.toLowerCase(), r.category_id);
  }
  return map;
}

export async function ensureBaselineKnowledgeSeeded(preferGeminiEmbeddings = false): Promise<number> {
  const existingCount = (db.prepare('SELECT COUNT(*) as c FROM vulnerability_knowledge').get() as { c: number }).c;
  if (existingCount >= KNOWLEDGE_CATEGORIES_28.length) {
    return existingCount;
  }

  const catMap = getCategoryIdMap();
  const now = new Date().toISOString();

  const insertSource = db.prepare(`
    INSERT INTO skill_sources (repository, file_path, author, license, content_hash, review_status, rejection_reason, last_synced)
    VALUES (?, ?, ?, ?, ?, 'accepted', NULL, ?)
    ON CONFLICT(repository, file_path) DO UPDATE SET
      content_hash = excluded.content_hash,
      last_synced = excluded.last_synced
  `);

  const insertKnowledge = db.prepare(`
    INSERT INTO vulnerability_knowledge (
      category_id, title, description, root_cause, affected_components, conditions_required,
      detection_indicators, evidence_requirements, false_positive_conditions, severity_considerations,
      confidence_requirements, remediation, verification_recommendations, references_json,
      source_id, content_hash, version, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  const insertVersion = db.prepare(`
    INSERT INTO knowledge_versions (knowledge_id, version, content_hash, title, summary_change, recorded_at)
    VALUES (?, 1, ?, ?, 'Initial curated defensive baseline', ?)
  `);

  let seeded = 0;
  for (const cat of KNOWLEDGE_CATEGORIES_28) {
    const catId = catMap.get(cat.category_name.toLowerCase());
    if (!catId) continue;

    const already = db
      .prepare('SELECT knowledge_id FROM vulnerability_knowledge WHERE category_id = ? LIMIT 1')
      .get(catId) as { knowledge_id: number } | undefined;
    if (already) continue;

    const slug = cat.category_name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const filePath = `baseline/${slug}.md`;
    const hash = computeContentHash(`${cat.category_name}\n${cat.title}\n${cat.description}\n${cat.remediation}`);

    insertSource.run(
      BASELINE_REPO,
      filePath,
      'AegisVAPT Security Architecture Team',
      'MIT (Educational / Defensive Baseline)',
      hash,
      now
    );
    const srcRow = db
      .prepare('SELECT source_id FROM skill_sources WHERE repository = ? AND file_path = ?')
      .get(BASELINE_REPO, filePath) as { source_id: number };

    const res = insertKnowledge.run(
      catId,
      cat.title,
      cat.description,
      cat.root_cause,
      cat.affected_components,
      cat.conditions_required,
      cat.detection_indicators,
      cat.evidence_requirements,
      cat.false_positive_conditions,
      cat.severity_considerations,
      cat.confidence_requirements,
      cat.remediation,
      cat.verification_recommendations,
      JSON.stringify(cat.references),
      srcRow.source_id,
      hash,
      now
    );
    const knowledgeId = Number(res.lastInsertRowid);
    insertVersion.run(knowledgeId, hash, cat.title, now);

    const embeddingText = [
      cat.category_name,
      cat.title,
      cat.description,
      cat.root_cause,
      cat.detection_indicators,
      cat.false_positive_conditions,
      cat.remediation,
      cat.keywords.join(' '),
    ].join('\n');
    await upsertKnowledgeEmbedding(knowledgeId, embeddingText, preferGeminiEmbeddings);
    seeded += 1;
  }

  return seeded;
}

export async function ingestMarkdownSkillDocuments(params: {
  repository: string;
  documents: RawSkillDocument[];
  defaultAuthor?: string;
  defaultLicense?: string;
  preferGeminiEmbeddings?: boolean;
  recordSyncHistory?: boolean;
  networkErrors?: string | null;
}): Promise<SyncIngestionSummary> {
  const now = new Date().toISOString();
  const catMap = getCategoryIdMap();
  const recordHistory = params.recordSyncHistory !== false;

  let syncId = 0;
  if (recordHistory) {
    const startRow = db
      .prepare(`
        INSERT INTO skill_sync_history (repository, sync_started, status)
        VALUES (?, ?, 'running')
      `)
      .run(params.repository, now);
    syncId = Number(startRow.lastInsertRowid);
  }

  let filesProcessed = 0;
  let filesAccepted = 0;
  let filesRejected = 0;
  let duplicatesSkipped = 0;
  let updatedCount = 0;
  const rejectedDetails: RejectedSkillDetail[] = [];

  for (const doc of params.documents) {
    filesProcessed += 1;
    const reviewed = reviewAndSanitizeSkillMarkdown({
      rawMarkdown: doc.content,
      filePath: doc.filePath,
      repository: params.repository,
      defaultAuthor: doc.author || params.defaultAuthor || 'S1N6H',
      defaultLicense: doc.license || params.defaultLicense || 'Repository License',
    });

    if (!reviewed.accepted) {
      filesRejected += 1;
      const reason = reviewed.rejection_reason || 'Rejected by defensive content policy';
      rejectedDetails.push({ file_path: doc.filePath, reason });

      db.prepare(`
        INSERT INTO skill_sources (repository, file_path, author, license, content_hash, review_status, rejection_reason, last_synced)
        VALUES (?, ?, ?, ?, ?, 'rejected', ?, ?)
        ON CONFLICT(repository, file_path) DO UPDATE SET
          content_hash = excluded.content_hash,
          review_status = 'rejected',
          rejection_reason = excluded.rejection_reason,
          last_synced = excluded.last_synced
      `).run(
        params.repository,
        doc.filePath,
        reviewed.author,
        reviewed.license,
        reviewed.content_hash,
        reason,
        now
      );
      continue;
    }

    const categoryId = catMap.get(reviewed.category_name.toLowerCase()) || catMap.values().next().value;
    const reviewStatus = reviewed.sanitized_warnings.length > 0 ? 'sanitized' : 'accepted';

    // Check if source (repository + file_path) already exists
    const existingSource = db
      .prepare('SELECT source_id, content_hash FROM skill_sources WHERE repository = ? AND file_path = ?')
      .get(params.repository, doc.filePath) as { source_id: number; content_hash: string } | undefined;

    if (existingSource) {
      const existingKnowledge = db
        .prepare('SELECT knowledge_id, version, content_hash FROM vulnerability_knowledge WHERE source_id = ? LIMIT 1')
        .get(existingSource.source_id) as { knowledge_id: number; version: number; content_hash: string } | undefined;

      if (existingKnowledge && existingKnowledge.content_hash === reviewed.content_hash) {
        // Exact same content on existing file path -> duplicate / unchanged
        duplicatesSkipped += 1;
        db.prepare('UPDATE skill_sources SET last_synced = ? WHERE source_id = ?').run(now, existingSource.source_id);
        continue;
      }

      if (existingKnowledge) {
        // Updated file content -> bump version and record history
        const nextVersion = existingKnowledge.version + 1;
        db.prepare(`
          UPDATE skill_sources
          SET author = ?, license = ?, content_hash = ?, review_status = ?, rejection_reason = NULL, last_synced = ?
          WHERE source_id = ?
        `).run(reviewed.author, reviewed.license, reviewed.content_hash, reviewStatus, now, existingSource.source_id);

        db.prepare(`
          UPDATE vulnerability_knowledge
          SET category_id = ?, title = ?, description = ?, root_cause = ?, affected_components = ?,
              conditions_required = ?, detection_indicators = ?, evidence_requirements = ?,
              false_positive_conditions = ?, severity_considerations = ?, confidence_requirements = ?,
              remediation = ?, verification_recommendations = ?, references_json = ?,
              content_hash = ?, version = ?, updated_at = ?
          WHERE knowledge_id = ?
        `).run(
          categoryId,
          reviewed.title,
          reviewed.description,
          reviewed.root_cause,
          reviewed.affected_components,
          reviewed.conditions_required,
          reviewed.detection_indicators,
          reviewed.evidence_requirements,
          reviewed.false_positive_conditions,
          reviewed.severity_considerations,
          reviewed.confidence_requirements,
          reviewed.remediation,
          reviewed.verification_recommendations,
          JSON.stringify(reviewed.references),
          reviewed.content_hash,
          nextVersion,
          now,
          existingKnowledge.knowledge_id
        );

        db.prepare(`
          INSERT INTO knowledge_versions (knowledge_id, version, content_hash, title, summary_change, recorded_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(
          existingKnowledge.knowledge_id,
          nextVersion,
          reviewed.content_hash,
          reviewed.title,
          `Updated from ${params.repository} (${doc.filePath})`,
          now
        );

        await upsertKnowledgeEmbedding(
          existingKnowledge.knowledge_id,
          [
            reviewed.category_name,
            reviewed.title,
            reviewed.description,
            reviewed.root_cause,
            reviewed.detection_indicators,
            reviewed.false_positive_conditions,
            reviewed.remediation,
          ].join('\n'),
          Boolean(params.preferGeminiEmbeddings)
        );
        filesAccepted += 1;
        updatedCount += 1;
        continue;
      }
    }

    // Check cross-file duplicate content_hash in same repository
    const crossFileDuplicate = db
      .prepare(
        `SELECT vk.knowledge_id
         FROM vulnerability_knowledge vk
         JOIN skill_sources ss ON ss.source_id = vk.source_id
         WHERE vk.content_hash = ? AND ss.repository = ?
         LIMIT 1`
      )
      .get(reviewed.content_hash, params.repository) as { knowledge_id: number } | undefined;

    if (crossFileDuplicate) {
      duplicatesSkipped += 1;
      continue;
    }

    // Insert new skill source + knowledge record
    const srcRes = db
      .prepare(`
        INSERT INTO skill_sources (repository, file_path, author, license, content_hash, review_status, rejection_reason, last_synced)
        VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
        ON CONFLICT(repository, file_path) DO UPDATE SET
          author = excluded.author,
          license = excluded.license,
          content_hash = excluded.content_hash,
          review_status = excluded.review_status,
          rejection_reason = NULL,
          last_synced = excluded.last_synced
      `)
      .run(params.repository, doc.filePath, reviewed.author, reviewed.license, reviewed.content_hash, reviewStatus, now);

    const sourceId = existingSource
      ? existingSource.source_id
      : Number(srcRes.lastInsertRowid) ||
        (db
          .prepare('SELECT source_id FROM skill_sources WHERE repository = ? AND file_path = ?')
          .get(params.repository, doc.filePath) as { source_id: number }).source_id;

    const kRes = db
      .prepare(`
        INSERT INTO vulnerability_knowledge (
          category_id, title, description, root_cause, affected_components, conditions_required,
          detection_indicators, evidence_requirements, false_positive_conditions, severity_considerations,
          confidence_requirements, remediation, verification_recommendations, references_json,
          source_id, content_hash, version, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
      `)
      .run(
        categoryId,
        reviewed.title,
        reviewed.description,
        reviewed.root_cause,
        reviewed.affected_components,
        reviewed.conditions_required,
        reviewed.detection_indicators,
        reviewed.evidence_requirements,
        reviewed.false_positive_conditions,
        reviewed.severity_considerations,
        reviewed.confidence_requirements,
        reviewed.remediation,
        reviewed.verification_recommendations,
        JSON.stringify(reviewed.references),
        sourceId,
        reviewed.content_hash,
        now
      );

    const knowledgeId = Number(kRes.lastInsertRowid);
    db.prepare(`
      INSERT INTO knowledge_versions (knowledge_id, version, content_hash, title, summary_change, recorded_at)
      VALUES (?, 1, ?, ?, ?, ?)
    `).run(knowledgeId, reviewed.content_hash, reviewed.title, `Ingested from ${doc.filePath}`, now);

    await upsertKnowledgeEmbedding(
      knowledgeId,
      [
        reviewed.category_name,
        reviewed.title,
        reviewed.description,
        reviewed.root_cause,
        reviewed.detection_indicators,
        reviewed.false_positive_conditions,
        reviewed.remediation,
      ].join('\n'),
      Boolean(params.preferGeminiEmbeddings)
    );
    filesAccepted += 1;
  }

  const completedAt = new Date().toISOString();
  const status: 'completed' | 'partial' | 'failed' = params.networkErrors
    ? filesAccepted > 0
      ? 'partial'
      : 'failed'
    : 'completed';

  if (recordHistory && syncId > 0) {
    db.prepare(`
      UPDATE skill_sync_history
      SET sync_completed = ?,
          files_processed = ?,
          files_accepted = ?,
          files_rejected = ?,
          duplicates_skipped = ?,
          rejected_details_json = ?,
          errors = ?,
          status = ?
      WHERE sync_id = ?
    `).run(
      completedAt,
      filesProcessed,
      filesAccepted,
      filesRejected,
      duplicatesSkipped,
      JSON.stringify(rejectedDetails),
      params.networkErrors || null,
      status,
      syncId
    );
  }

  return {
    sync_id: syncId,
    repository: params.repository,
    status,
    files_processed: filesProcessed,
    files_accepted: filesAccepted,
    files_rejected: filesRejected,
    duplicates_skipped: duplicatesSkipped,
    updated_count: updatedCount,
    rejected_details: rejectedDetails,
    errors: params.networkErrors || null,
  };
}

export interface GitHubTreeEntry {
  path: string;
  type: 'blob' | 'tree';
  size?: number;
}

export async function syncGitHubBugBountySkillsRepository(options?: {
  preferGeminiEmbeddings?: boolean;
  timeoutMs?: number;
  fetcher?: {
    fetchJson: (url: string) => Promise<unknown>;
    fetchText: (url: string) => Promise<string>;
  };
}): Promise<SyncIngestionSummary> {
  await ensureBaselineKnowledgeSeeded(Boolean(options?.preferGeminiEmbeddings));

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options?.timeoutMs ?? 12000);

  const fetchJson = options?.fetcher
    ? async (u: string) => {
        assertAllowlistedGitHubUrl(u);
        return options.fetcher!.fetchJson(u);
      }
    : (u: string) => fetchAllowlistedJson(u, controller.signal);

  const fetchText = options?.fetcher
    ? async (u: string) => {
        assertAllowlistedGitHubUrl(u);
        return options.fetcher!.fetchText(u);
      }
    : (u: string) => fetchAllowlistedText(u, controller.signal);

  const documents: RawSkillDocument[] = [];
  const errors: string[] = [];
  let repoLicense = 'Repository License (Attribution Required)';
  let defaultBranch = 'main';

  try {
    // 1. Inspect repository metadata (license + default branch)
    try {
      const repoMeta = (await fetchJson(
        `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}`
      )) as Record<string, unknown>;
      if (typeof repoMeta.default_branch === 'string' && repoMeta.default_branch.trim()) {
        defaultBranch = repoMeta.default_branch.trim();
      }
      const licObj = repoMeta.license as Record<string, unknown> | undefined;
      if (licObj && typeof licObj.spdx_id === 'string' && licObj.spdx_id !== 'NOASSERTION') {
        repoLicense = licObj.spdx_id;
      } else if (licObj && typeof licObj.name === 'string') {
        repoLicense = licObj.name;
      }
    } catch (err) {
      errors.push(`Repo metadata lookup warning: ${err instanceof Error ? err.message : String(err)}`);
    }

    // 2. Read repository README.md
    try {
      const readmeText = await fetchText(
        `https://raw.githubusercontent.com/${GITHUB_OWNER}/${GITHUB_REPO}/${encodeURIComponent(defaultBranch)}/README.md`
      );
      if (/license/i.test(readmeText) && repoLicense.includes('Attribution Required')) {
        const licMatch = readmeText.match(/(MIT|Apache[- ]2\.0|GPL[- ]3\.0|BSD[- ]3[- ]Clause|CC[- ]BY[- ]4\.0)/i);
        if (licMatch) repoLicense = licMatch[1];
      }
    } catch (err) {
      errors.push(`README fetch warning: ${err instanceof Error ? err.message : String(err)}`);
    }

    // 3. Discover Markdown files in skills/ (or repo root markdown skill files) via Trees API
    let markdownPaths: string[] = [];
    try {
      const treeResp = (await fetchJson(
        `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`
      )) as { tree?: GitHubTreeEntry[] };

      if (Array.isArray(treeResp.tree)) {
        const skillFiles = treeResp.tree.filter(
          (entry) =>
            entry.type === 'blob' &&
            entry.path.toLowerCase().endsWith('.md') &&
            (entry.path.toLowerCase().startsWith('skills/') ||
              !/^(readme|license|contributing|code_of_conduct)\.md$/i.test(entry.path))
        );
        markdownPaths = skillFiles.slice(0, MAX_REPO_FILES).map((e) => e.path);
      }
    } catch (err) {
      // Fallback: inspect skills/ directory via GitHub Contents API
      try {
        const dirResp = (await fetchJson(
          `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/contents/skills?ref=${encodeURIComponent(defaultBranch)}`
        )) as Array<{ path?: string; type?: string }>;
        if (Array.isArray(dirResp)) {
          markdownPaths = dirResp
            .filter((item) => item.type === 'file' && item.path?.toLowerCase().endsWith('.md'))
            .slice(0, MAX_REPO_FILES)
            .map((item) => item.path!);
        }
      } catch (dirErr) {
        errors.push(
          `GitHub skill tree discovery failed: ${err instanceof Error ? err.message : String(err)} | ${dirErr instanceof Error ? dirErr.message : String(dirErr)}`
        );
      }
    }

    // 4. Download eligible Markdown files safely
    for (const filePath of markdownPaths) {
      try {
        const encodedPath = filePath
          .split('/')
          .map((seg) => encodeURIComponent(seg))
          .join('/');
        const rawUrl = `https://raw.githubusercontent.com/${GITHUB_OWNER}/${GITHUB_REPO}/${encodeURIComponent(defaultBranch)}/${encodedPath}`;
        const content = await fetchText(rawUrl);
        documents.push({
          filePath,
          content,
          author: GITHUB_OWNER,
          license: repoLicense,
        });
      } catch (fileErr) {
        errors.push(`Failed fetching ${filePath}: ${fileErr instanceof Error ? fileErr.message : String(fileErr)}`);
      }
    }

    return await ingestMarkdownSkillDocuments({
      repository: TARGET_GITHUB_REPO,
      documents,
      defaultAuthor: GITHUB_OWNER,
      defaultLicense: repoLicense,
      preferGeminiEmbeddings: Boolean(options?.preferGeminiEmbeddings),
      recordSyncHistory: true,
      networkErrors: errors.length > 0 ? errors.join(' | ').slice(0, 1000) : null,
    });
  } finally {
    clearTimeout(timeout);
  }
}

export function getKnowledgeOverviewMetrics() {
  const totalSources = (
    db.prepare("SELECT COUNT(*) as c FROM skill_sources WHERE review_status IN ('accepted', 'sanitized')").get() as { c: number }
  ).c;
  const filesIndexed = (
    db.prepare("SELECT COUNT(*) as c FROM skill_sources WHERE review_status IN ('accepted', 'sanitized')").get() as { c: number }
  ).c;
  const filesRejected = (
    db.prepare("SELECT COUNT(*) as c FROM skill_sources WHERE review_status = 'rejected'").get() as { c: number }
  ).c;
  const vulnerabilityCategories = (
    db.prepare('SELECT COUNT(*) as c FROM vulnerability_categories').get() as { c: number }
  ).c;
  const knowledgeRecords = (
    db.prepare('SELECT COUNT(*) as c FROM vulnerability_knowledge').get() as { c: number }
  ).c;
  const lastSync = db
    .prepare('SELECT sync_completed, sync_started, status FROM skill_sync_history ORDER BY sync_id DESC LIMIT 1')
    .get() as { sync_completed: string | null; sync_started: string; status: string } | undefined;
  const failedSyncJobs = (
    db.prepare("SELECT COUNT(*) as c FROM skill_sync_history WHERE status = 'failed'").get() as { c: number }
  ).c;
  const embModels = (
    db.prepare('SELECT DISTINCT embedding_model FROM knowledge_embeddings').all() as Array<{ embedding_model: string }>
  ).map((r) => r.embedding_model);

  return {
    total_sources: totalSources,
    files_indexed: filesIndexed,
    files_rejected: filesRejected,
    vulnerability_categories: vulnerabilityCategories,
    knowledge_records: knowledgeRecords,
    last_sync_time: lastSync?.sync_completed || lastSync?.sync_started || null,
    last_sync_status: lastSync?.status || null,
    failed_sync_jobs: failedSyncJobs,
    embedding_models: embModels,
  };
}

export function getSyncHistory(limit = 25): SkillSyncHistoryRecord[] {
  return db
    .prepare('SELECT * FROM skill_sync_history ORDER BY sync_id DESC LIMIT ?')
    .all(limit) as SkillSyncHistoryRecord[];
}
