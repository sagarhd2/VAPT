import { db } from './db.ts';
import { createGeminiClient } from './geminiClient.ts';
import { KNOWLEDGE_CATEGORIES_28 } from './knowledgeCatalog.ts';
import type { FindingRecord, KnowledgeSearchHit, KnowledgeSourceAttribution, ScannerFindingInput } from './types.ts';

export const LOCAL_EMBEDDING_MODEL = 'local-hybrid-v1';
export const GEMINI_EMBEDDING_MODEL = 'gemini-embedding-2';
const LOCAL_VECTOR_DIM = 128;

function fnv1aHash(str: string, seed = 2166136261): number {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h;
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'when', 'where',
  'which', 'have', 'has', 'are', 'was', 'were', 'been', 'being', 'will', 'shall',
  'can', 'may', 'not', 'but', 'use', 'using', 'used', 'only', 'such', 'any', 'all',
]);

export function tokenizeSecurityText(text: string): string[] {
  if (!text) return [];
  return text
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/g, ' ')
    .split(/\s+/)
    .map((t) => t.replace(/^[-./_]+|[-./_]+$/g, ''))
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));
}

export function buildLocalHybridEmbedding(text: string): number[] {
  const vec = new Array<number>(LOCAL_VECTOR_DIM).fill(0);
  const tokens = tokenizeSecurityText(text);

  for (const tok of tokens) {
    const idx = fnv1aHash(`tok:${tok}`) % LOCAL_VECTOR_DIM;
    const sign = (fnv1aHash(`sgn:${tok}`) & 1) === 0 ? 1 : -1;
    vec[idx] += sign * (tok.length >= 5 ? 2.0 : 1.3);

    // Subword character 3-grams improve fuzzy security term matching (e.g. sqli/sql, csrf/xsrf)
    if (tok.length >= 4) {
      for (let i = 0; i <= tok.length - 3; i++) {
        const gram = tok.slice(i, i + 3);
        const gIdx = fnv1aHash(`g3:${gram}`) % LOCAL_VECTOR_DIM;
        vec[gIdx] += 0.35;
      }
    }
  }

  let normSq = 0;
  for (let i = 0; i < vec.length; i++) normSq += vec[i] * vec[i];
  const norm = Math.sqrt(normSq) || 1;
  return vec.map((v) => Number((v / norm).toFixed(6)));
}

export function cosineSimilarity(a: number[], b: number[]): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (!denom) return 0;
  return Math.max(0, Math.min(1, dot / denom));
}

export async function generateEmbeddingVector(
  text: string,
  preferGemini = false
): Promise<{ vector: number[]; model: string }> {
  if (preferGemini && process.env.GEMINI_API_KEY?.trim()) {
    try {
      const ai = createGeminiClient();
      const resp = await ai.models.embedContent({
        model: GEMINI_EMBEDDING_MODEL,
        contents: text.slice(0, 6000),
      });
      const values = resp?.embeddings?.[0]?.values;
      if (Array.isArray(values) && values.length > 0) {
        return { vector: values, model: GEMINI_EMBEDDING_MODEL };
      }
    } catch {
      // Deterministic offline-safe fallback if Gemini embedding quota/network unavailable
    }
  }
  return { vector: buildLocalHybridEmbedding(text), model: LOCAL_EMBEDDING_MODEL };
}

export async function upsertKnowledgeEmbedding(
  knowledgeId: number,
  textForEmbedding: string,
  preferGemini = false
): Promise<string> {
  const { vector, model } = await generateEmbeddingVector(textForEmbedding, preferGemini);
  const now = new Date().toISOString();

  // Always retain a fast local-hybrid-v1 vector so searches work seamlessly even if GEMINI_API_KEY changes
  const localVec = model === LOCAL_EMBEDDING_MODEL ? vector : buildLocalHybridEmbedding(textForEmbedding);

  db.prepare('DELETE FROM knowledge_embeddings WHERE knowledge_id = ?').run(knowledgeId);
  const insertEmb = db.prepare(`
    INSERT INTO knowledge_embeddings (knowledge_id, vector, embedding_model, created_at)
    VALUES (?, ?, ?, ?)
  `);
  insertEmb.run(knowledgeId, JSON.stringify(localVec), LOCAL_EMBEDDING_MODEL, now);
  if (model !== LOCAL_EMBEDDING_MODEL) {
    insertEmb.run(knowledgeId, JSON.stringify(vector), model, now);
  }
  return model;
}

export function inferKnowledgeCategoryForFinding(input: {
  title?: string | null;
  category?: string | null;
  owasp_code?: string | null;
  scanner_module?: string | null;
  cwe_id?: string | null;
  cve_id?: string | null;
}): string {
  const combined = `${input.title || ''} ${input.category || ''} ${input.scanner_module || ''} ${input.cwe_id || ''} ${input.owasp_code || ''}`.toLowerCase();

  if (combined.includes('sql') || combined.includes('cwe-89')) return 'SQL Injection';
  if (combined.includes('xss') || combined.includes('cross-site scripting') || combined.includes('reflection') || combined.includes('cwe-79')) {
    return 'Cross-Site Scripting';
  }
  if (combined.includes('graphql')) return 'GraphQL Security';
  if (combined.includes('ssrf') || combined.includes('server-side request') || combined.includes('cwe-918')) {
    return 'Server-Side Request Forgery';
  }
  if (combined.includes('csrf') || combined.includes('anti-csrf') || combined.includes('cwe-352')) {
    return 'Cross-Site Request Forgery';
  }
  if (combined.includes('cors') || combined.includes('access-control-allow-origin') || combined.includes('cwe-942')) {
    return 'CORS Configuration';
  }
  if (combined.includes('cookie') || combined.includes('session') || combined.includes('httponly') || combined.includes('samesite') || combined.includes('cwe-614')) {
    return 'Session Management';
  }
  if (combined.includes('idor') || combined.includes('broken access') || combined.includes('access control') || combined.includes('cwe-284') || combined.includes('cwe-639')) {
    return 'Broken Access Control';
  }
  if (combined.includes('authorization') || combined.includes('rbac') || combined.includes('cwe-862') || combined.includes('cwe-863')) {
    return 'Authorization Security';
  }
  if (combined.includes('auth') || combined.includes('login') || combined.includes('password') || combined.includes('cwe-287')) {
    return 'Authentication Security';
  }
  if (combined.includes('upload') || combined.includes('multipart') || combined.includes('cwe-434')) {
    return 'File Upload Security';
  }
  if (combined.includes('traversal') || combined.includes('lfi') || combined.includes('file handling') || combined.includes('cwe-22')) {
    return 'File Handling Security';
  }
  if (combined.includes('directory') || combined.includes('directory_discovery') || combined.includes('cwe-548')) {
    return 'Directory and Path Security';
  }
  if (combined.includes('csp') || combined.includes('hsts') || combined.includes('x-frame') || combined.includes('nosniff') || combined.includes('http_security')) {
    return 'HTTP Security Headers';
  }
  if (combined.includes('tls') || combined.includes('ssl') || combined.includes('certificate') || combined.includes('cleartext')) {
    return 'TLS and Certificate Security';
  }
  if (combined.includes('subdomain')) return 'Subdomain Security';
  if (combined.includes('s3') || combined.includes('bucket') || combined.includes('cloud')) return 'Cloud Configuration Security';
  if (input.cve_id || combined.includes('cve-') || combined.includes('dependency') || combined.includes('supply_chain') || combined.includes('outdated')) {
    return 'Dependency Vulnerabilities';
  }
  if (combined.includes('swagger') || combined.includes('openapi') || combined.includes('api')) return 'API Security';
  if (combined.includes('.env') || combined.includes('.git') || combined.includes('secret') || combined.includes('sensitive') || combined.includes('pii')) {
    return 'Sensitive Information Exposure';
  }
  if (combined.includes('stack trace') || combined.includes('x-powered-by') || combined.includes('banner') || combined.includes('disclosure')) {
    return 'Information Disclosure';
  }
  if (combined.includes('tech') || combined.includes('fingerprint')) return 'Web Technology Fingerprinting';
  if (combined.includes('logic') || combined.includes('workflow') || combined.includes('design')) return 'Business Logic Security';

  // Fallback check against catalog keywords
  for (const cat of KNOWLEDGE_CATEGORIES_28) {
    if (cat.keywords.some((k) => combined.includes(k))) return cat.category_name;
  }
  return 'Security Misconfiguration';
}

interface JoinedKnowledgeRow {
  knowledge_id: number;
  category_id: number;
  category_name: string;
  title: string;
  description: string;
  root_cause: string;
  affected_components: string;
  conditions_required: string;
  detection_indicators: string;
  evidence_requirements: string;
  false_positive_conditions: string;
  severity_considerations: string;
  confidence_requirements: string;
  remediation: string;
  verification_recommendations: string;
  references_json: string;
  source_id: number;
  repository: string;
  file_path: string;
  author: string;
  license: string;
  content_hash: string;
  version: number;
  updated_at: string;
  vector: string | null;
  embedding_model: string | null;
}

export async function searchKnowledgeBase(
  query: string,
  options?: { categoryName?: string | null; topK?: number; useGeminiEmbedding?: boolean }
): Promise<KnowledgeSearchHit[]> {
  const topK = Math.min(25, Math.max(1, options?.topK ?? 5));
  const cleanedQuery = (query || '').trim();
  const filterCategory = options?.categoryName && options.categoryName !== 'ALL' ? options.categoryName.trim() : null;

  let queryVector: number[] | null = null;
  let queryModel = LOCAL_EMBEDDING_MODEL;
  if (cleanedQuery) {
    const gen = await generateEmbeddingVector(cleanedQuery, Boolean(options?.useGeminiEmbedding));
    queryVector = gen.vector;
    queryModel = gen.model;
  }

  const rows = db
    .prepare(
      `SELECT vk.*, vc.category_name, ss.repository, ss.file_path, ss.author, ss.license,
              ke.vector, ke.embedding_model
       FROM vulnerability_knowledge vk
       JOIN vulnerability_categories vc ON vc.category_id = vk.category_id
       JOIN skill_sources ss ON ss.source_id = vk.source_id
       LEFT JOIN knowledge_embeddings ke
         ON ke.knowledge_id = vk.knowledge_id
        AND ke.embedding_model = ?
       WHERE ss.review_status IN ('accepted', 'sanitized')`
    )
    .all(queryModel) as JoinedKnowledgeRow[];

  // Fallback to local-hybrid-v1 if any row lacked Gemini embedding
  const fallbackLocalRows =
    queryModel !== LOCAL_EMBEDDING_MODEL
      ? (db
          .prepare(
            `SELECT knowledge_id, vector, embedding_model
             FROM knowledge_embeddings
             WHERE embedding_model = ?`
          )
          .all(LOCAL_EMBEDDING_MODEL) as Array<{ knowledge_id: number; vector: string; embedding_model: string }>)
      : [];
  const localVecMap = new Map(fallbackLocalRows.map((r) => [r.knowledge_id, r.vector]));

  const queryTokens = new Set(tokenizeSecurityText(cleanedQuery));
  const localQueryVec = cleanedQuery ? buildLocalHybridEmbedding(cleanedQuery) : null;

  const scored: KnowledgeSearchHit[] = [];
  for (const row of rows) {
    if (filterCategory && row.category_name.toLowerCase() !== filterCategory.toLowerCase()) {
      continue;
    }

    let score = 0.5;
    if (cleanedQuery && queryVector) {
      let vecScore = 0;
      if (row.vector) {
        try {
          const parsedVec = JSON.parse(row.vector) as number[];
          vecScore = cosineSimilarity(queryVector, parsedVec);
        } catch {
          vecScore = 0;
        }
      } else if (localQueryVec && localVecMap.has(row.knowledge_id)) {
        try {
          const parsedVec = JSON.parse(localVecMap.get(row.knowledge_id)!) as number[];
          vecScore = cosineSimilarity(localQueryVec, parsedVec);
        } catch {
          vecScore = 0;
        }
      }

      const docText = `${row.category_name} ${row.title} ${row.description} ${row.detection_indicators} ${row.false_positive_conditions} ${row.remediation}`.toLowerCase();
      let lexicalHits = 0;
      for (const t of queryTokens) {
        if (docText.includes(t)) lexicalHits += 1;
      }
      const lexicalScore = queryTokens.size > 0 ? Math.min(1, lexicalHits / Math.max(2, queryTokens.size)) : 0;

      const exactTitleBonus = row.title.toLowerCase().includes(cleanedQuery.toLowerCase()) ? 0.18 : 0;
      const exactCatBonus =
        cleanedQuery.toLowerCase().includes(row.category_name.toLowerCase()) ? 0.2 : 0;

      // Slight preference bonus when external GitHub skill matches well, while preserving strong semantic ranking
      const externalSourceBonus = row.repository.includes('Bug-Bounty-Skills') ? 0.03 : 0;

      score = Math.min(1, vecScore * 0.55 + lexicalScore * 0.45 + exactTitleBonus + exactCatBonus + externalSourceBonus);
    }

    const { vector: _dropVec, embedding_model: embModel, ...rest } = row;
    scored.push({
      ...rest,
      relevance_score: Number(score.toFixed(4)),
      embedding_model: embModel || LOCAL_EMBEDDING_MODEL,
    });
  }

  scored.sort((a, b) => {
    if (b.relevance_score !== a.relevance_score) return b.relevance_score - a.relevance_score;
    return b.knowledge_id - a.knowledge_id;
  });

  return scored.slice(0, topK);
}

export function retrieveKnowledgeForFindingSync(
  finding: Pick<
    ScannerFindingInput | FindingRecord,
    'title' | 'category' | 'owasp_code' | 'scanner_module' | 'cwe_id' | 'cve_id' | 'affected_component' | 'evidence'
  >,
  topK = 2
): KnowledgeSearchHit[] {
  const inferredCat = inferKnowledgeCategoryForFinding(finding);
  const query = [
    inferredCat,
    finding.title || '',
    finding.category || '',
    finding.cwe_id || '',
    finding.scanner_module || '',
    (finding.evidence || '').slice(0, 160),
  ]
    .filter(Boolean)
    .join(' ');

  let rows: JoinedKnowledgeRow[] = [];
  try {
    rows = db
      .prepare(
        `SELECT vk.*, vc.category_name, ss.repository, ss.file_path, ss.author, ss.license,
                ke.vector, ke.embedding_model
         FROM vulnerability_knowledge vk
         JOIN vulnerability_categories vc ON vc.category_id = vk.category_id
         JOIN skill_sources ss ON ss.source_id = vk.source_id
         LEFT JOIN knowledge_embeddings ke
           ON ke.knowledge_id = vk.knowledge_id
          AND ke.embedding_model = ?
         WHERE ss.review_status IN ('accepted', 'sanitized')`
      )
      .all(LOCAL_EMBEDDING_MODEL) as JoinedKnowledgeRow[];
  } catch {
    return [];
  }

  if (rows.length === 0) return [];

  const queryVec = buildLocalHybridEmbedding(query);
  const queryTokens = new Set(tokenizeSecurityText(query));
  const scored: KnowledgeSearchHit[] = [];

  for (const row of rows) {
    let vecScore = 0;
    if (row.vector) {
      try {
        vecScore = cosineSimilarity(queryVec, JSON.parse(row.vector) as number[]);
      } catch {
        vecScore = 0;
      }
    }
    const docText = `${row.category_name} ${row.title} ${row.description} ${row.detection_indicators}`.toLowerCase();
    let hits = 0;
    for (const t of queryTokens) {
      if (docText.includes(t)) hits += 1;
    }
    const lexicalScore = queryTokens.size > 0 ? Math.min(1, hits / Math.max(2, queryTokens.size)) : 0;
    const catBonus = row.category_name.toLowerCase() === inferredCat.toLowerCase() ? 0.25 : 0;
    const externalBonus = row.repository.includes('Bug-Bounty-Skills') ? 0.03 : 0;
    const score = Math.min(1, vecScore * 0.5 + lexicalScore * 0.35 + catBonus + externalBonus);

    const { vector: _dropVec, embedding_model: embModel, ...rest } = row;
    scored.push({
      ...rest,
      relevance_score: Number(score.toFixed(4)),
      embedding_model: embModel || LOCAL_EMBEDDING_MODEL,
    });
  }

  scored.sort((a, b) => b.relevance_score - a.relevance_score || b.knowledge_id - a.knowledge_id);
  return scored.slice(0, topK);
}

export async function retrieveKnowledgeForFinding(
  finding: Pick<
    ScannerFindingInput | FindingRecord,
    'title' | 'category' | 'owasp_code' | 'scanner_module' | 'cwe_id' | 'cve_id' | 'affected_component' | 'evidence'
  >,
  topK = 3
): Promise<KnowledgeSearchHit[]> {
  const inferredCat = inferKnowledgeCategoryForFinding(finding);
  const query = [
    inferredCat,
    finding.title || '',
    finding.category || '',
    finding.cwe_id || '',
    finding.scanner_module || '',
    (finding.evidence || '').slice(0, 180),
  ]
    .filter(Boolean)
    .join(' ');

  // Query globally first with category affinity, then ensure inferred category entries appear if query was sparse
  const hits = await searchKnowledgeBase(query, { topK: topK + 2 });
  const prioritized = hits.sort((a, b) => {
    const aSame = a.category_name === inferredCat ? 0.15 : 0;
    const bSame = b.category_name === inferredCat ? 0.15 : 0;
    return b.relevance_score + bSame - (a.relevance_score + aSame);
  });

  if (prioritized.length > 0) {
    return prioritized.slice(0, topK);
  }
  return searchKnowledgeBase(inferredCat, { categoryName: inferredCat, topK });
}

export function toKnowledgeAttributions(hits: KnowledgeSearchHit[]): KnowledgeSourceAttribution[] {
  return hits.map((h) => ({
    knowledge_id: h.knowledge_id,
    title: h.title,
    category_name: h.category_name || 'Security Misconfiguration',
    repository: h.repository || 'AegisVAPT-Defensive-Baseline',
    file_path: h.file_path || '',
    author: h.author || 'AegisVAPT Security Team',
    license: h.license || 'MIT',
    relevance_score: h.relevance_score,
    retest_recommendation: h.verification_recommendations,
    false_positive_indicators: h.false_positive_conditions,
    evidence_requirements: h.evidence_requirements,
  }));
}

export function linkKnowledgeToFinding(
  findingId: number,
  hits: KnowledgeSearchHit[],
  usageContext: string
): KnowledgeSourceAttribution[] {
  const attributions = toKnowledgeAttributions(hits);
  if (hits.length === 0) return attributions;

  const now = new Date().toISOString();
  const insertLink = db.prepare(`
    INSERT INTO finding_knowledge_links (finding_id, knowledge_id, relevance_score, usage_context, created_at)
    VALUES (?, ?, ?, ?, ?)
  `);
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM finding_knowledge_links WHERE finding_id = ? AND usage_context = ?').run(findingId, usageContext);
    for (const h of hits) {
      insertLink.run(findingId, h.knowledge_id, h.relevance_score, usageContext, now);
    }
    db.prepare('UPDATE findings SET knowledge_sources_json = ? WHERE id = ?').run(
      JSON.stringify(attributions),
      findingId
    );
  });
  tx();
  return attributions;
}
