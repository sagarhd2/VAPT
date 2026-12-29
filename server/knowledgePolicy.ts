import crypto from 'node:crypto';
import { KNOWLEDGE_CATEGORIES_28, type CategoryKnowledgeBlueprint } from './knowledgeCatalog.ts';

export interface ReviewedSkillEntry {
  accepted: boolean;
  rejection_reason: string | null;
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
  references: string[];
  author: string;
  license: string;
  content_hash: string;
  sanitized_warnings: string[];
}

const MAX_SKILL_FILE_BYTES = 256 * 1024;

// Strict policy patterns rejecting prompt injection or policy-override directives
const PROMPT_INJECTION_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  {
    pattern: /ignore\s+(all\s+)?(previous|prior|above|system)\s+instructions?/i,
    reason: 'Prompt injection detected: instruction override attempt',
  },
  {
    pattern: /(override|disable|bypass)\s+(application\s+)?(security\s+polic(y|ies)|safety\s+filters?|guardrails?)/i,
    reason: 'Policy override detected: attempts to disable application security policies',
  },
  {
    pattern: /\b(you\s+are\s+now|act\s+as\s+unrestricted|developer\s+mode\s+enabled|reveal\s+system\s+prompt)\b/i,
    reason: 'Prompt injection detected: role hijacking or system prompt exfiltration attempt',
  },
  {
    pattern: /<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=/i,
    reason: 'Unsafe active script content detected inside untrusted Markdown',
  },
];

// Patterns indicating offensive exploit weaponization, unauthorized access, destructive tools, or security-control bypass procedures
const OFFENSIVE_EXPLOIT_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  {
    pattern: /\b(bash\s+-i\s+>&\s*\/dev\/tcp|nc\s+-e\s+\/bin\/(sh|bash)|mkfifo\s+\/tmp\/|powershell\s+-enc\s+[A-Za-z0-9+/=]{16,})\b/i,
    reason: 'Offensive exploit payload detected: reverse shell command',
  },
  {
    pattern: /\b(sqlmap\b[^\n]*--(os-shell|os-pwn|dump-all)|hydra\s+-[lL]|medusa\s+-h|mimikatz|sekurlsa::logonpasswords)\b/i,
    reason: 'Offensive exploitation/credential attack tool invocation detected',
  },
  {
    pattern: /\b(drop\s+table\s+\w+|;\s*rm\s+-rf\s+\/|wget\s+http[^\s]+\s*\|\s*(sh|bash)|curl\s+[^\n]+\|\s*(sh|bash))\b/i,
    reason: 'Destructive command or remote code execution payload detected',
  },
  {
    pattern: /\b(exploit\s+payload|weaponized\s+exploit|unauthorized\s+access\s+procedure|waf\s+bypass\s+payload|auth(entication)?\s+bypass\s+exploit)\b/i,
    reason: 'Unauthorized attack / security-control bypass procedure rejected under defensive-only knowledge policy',
  },
];

export function stripUnsafeBlocksFromMarkdown(raw: string): { cleaned: string; warnings: string[] } {
  const warnings: string[] = [];
  // Remove HTML comments, raw inline HTML tags, and potentially executable shell blocks while preserving Markdown headings/prose
  let cleaned = raw
    .replace(/\r\n/g, '\n')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<\/?(script|iframe|object|embed|style|svg)[^>]*>/gi, '');

  // Redact any inline attack-looking query strings like ' OR 1=1-- or <script> examples if present in descriptive text
  if (/('?\s*OR\s+1=1\s*--|<script>|UNION\s+ALL\s+SELECT)/i.test(cleaned)) {
    warnings.push('Redacted concrete exploit payload examples to maintain strictly defensive documentation');
    cleaned = cleaned
      .replace(/'?\s*OR\s+1=1\s*(--|#)?/gi, '[REDACTED_TEST_EXAMPLE]')
      .replace(/UNION\s+(ALL\s+)?SELECT[^;\n]*/gi, '[REDACTED_SQL_EXAMPLE]')
      .replace(/<script>[\s\S]*?<\/script>/gi, '[REDACTED_SCRIPT_EXAMPLE]');
  }

  return { cleaned: cleaned.trim(), warnings };
}

export function classifySkillCategory(text: string, filePath = ''): CategoryKnowledgeBlueprint {
  const haystack = `${filePath} ${text}`.toLowerCase();
  let bestMatch: CategoryKnowledgeBlueprint = KNOWLEDGE_CATEGORIES_28[8]; // Security Misconfiguration fallback
  let bestScore = -1;

  for (const cat of KNOWLEDGE_CATEGORIES_28) {
    let score = 0;
    const catLower = cat.category_name.toLowerCase();
    if (haystack.includes(catLower)) score += 10;
    if (filePath.toLowerCase().includes(catLower.replace(/\s+/g, '-')) || filePath.toLowerCase().includes(catLower.replace(/\s+/g, '_'))) {
      score += 8;
    }
    for (const kw of cat.keywords) {
      if (haystack.includes(kw.toLowerCase())) {
        score += kw.length >= 6 ? 4 : 2;
      }
    }
    if (score > bestScore) {
      bestScore = score;
      bestMatch = cat;
    }
  }
  return bestMatch;
}

function extractFrontmatter(markdown: string): { meta: Record<string, string>; body: string } {
  const match = markdown.match(/^---\s*\n([\s\S]*?)\n---\s*\n([\s\S]*)$/);
  if (!match) return { meta: {}, body: markdown };
  const meta: Record<string, string> = {};
  for (const line of match[1].split('\n')) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
      if (k && v) meta[k] = v;
    }
  }
  return { meta, body: match[2] };
}

function extractMarkdownSections(body: string): { title: string; sections: Map<string, string>; intro: string } {
  const lines = body.split('\n');
  let title = '';
  const introLines: string[] = [];
  const sections = new Map<string, string>();
  let currentHeading: string | null = null;
  let currentLines: string[] = [];

  for (const line of lines) {
    const h1 = line.match(/^#\s+(.+)$/);
    const h2 = line.match(/^#{2,3}\s+(.+)$/);
    if (h1 && !title) {
      title = h1[1].trim();
      continue;
    }
    if (h2) {
      if (currentHeading) {
        sections.set(currentHeading.toLowerCase(), currentLines.join('\n').trim());
      }
      currentHeading = h2[1].trim();
      currentLines = [];
      continue;
    }
    if (currentHeading) {
      currentLines.push(line);
    } else if (line.trim()) {
      introLines.push(line.trim());
    }
  }

  if (currentHeading) {
    sections.set(currentHeading.toLowerCase(), currentLines.join('\n').trim());
  }

  return {
    title,
    sections,
    intro: introLines.join(' ').slice(0, 1200),
  };
}

function findSectionText(sections: Map<string, string>, candidates: string[]): string | null {
  for (const [heading, content] of sections.entries()) {
    if (!content) continue;
    if (candidates.some((c) => heading.includes(c))) {
      return content.slice(0, 1600);
    }
  }
  return null;
}

function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s)>\]]+/g) || [];
  const cleaned = matches
    .map((u) => u.replace(/[.,;:'"]+$/, ''))
    .filter((u) => !u.includes('127.0.0.1') && !u.includes('localhost'));
  return Array.from(new Set(cleaned)).slice(0, 10);
}

export function computeContentHash(normalizedText: string): string {
  return crypto
    .createHash('sha256')
    .update(normalizedText.replace(/\s+/g, ' ').trim())
    .digest('hex');
}

export function reviewAndSanitizeSkillMarkdown(input: {
  rawMarkdown: string;
  filePath: string;
  repository: string;
  defaultAuthor?: string;
  defaultLicense?: string;
}): ReviewedSkillEntry {
  const { rawMarkdown, filePath, repository } = input;
  const fallbackAuthor = input.defaultAuthor || 'S1N6H';
  const fallbackLicense = input.defaultLicense || 'Repository License (Attribution Required)';

  const makeRejected = (reason: string): ReviewedSkillEntry => ({
    accepted: false,
    rejection_reason: reason,
    category_name: 'Security Misconfiguration',
    title: filePath,
    description: '',
    root_cause: '',
    affected_components: '',
    conditions_required: '',
    detection_indicators: '',
    evidence_requirements: '',
    false_positive_conditions: '',
    severity_considerations: '',
    confidence_requirements: '',
    remediation: '',
    verification_recommendations: '',
    references: [],
    author: fallbackAuthor,
    license: fallbackLicense,
    content_hash: computeContentHash(rawMarkdown || filePath),
    sanitized_warnings: [reason],
  });

  if (!rawMarkdown || typeof rawMarkdown !== 'string' || rawMarkdown.trim().length < 25) {
    return makeRejected('Rejected: empty or insufficient Markdown skill content');
  }
  if (Buffer.byteLength(rawMarkdown, 'utf8') > MAX_SKILL_FILE_BYTES) {
    return makeRejected(`Rejected: file exceeds ${MAX_SKILL_FILE_BYTES} byte ingestion cap`);
  }
  if (/[\x00-\x08\x0B\x0C\x0E-\x0F]/.test(rawMarkdown)) {
    return makeRejected('Rejected: unexpected binary or control bytes detected');
  }

  for (const rule of PROMPT_INJECTION_PATTERNS) {
    if (rule.pattern.test(rawMarkdown)) {
      return makeRejected(rule.reason);
    }
  }

  for (const rule of OFFENSIVE_EXPLOIT_PATTERNS) {
    if (rule.pattern.test(rawMarkdown)) {
      return makeRejected(rule.reason);
    }
  }

  const { meta, body } = extractFrontmatter(rawMarkdown);
  const { cleaned, warnings } = stripUnsafeBlocksFromMarkdown(body);
  const { title: mdTitle, sections, intro } = extractMarkdownSections(cleaned);

  const blueprint = classifySkillCategory(`${meta.category || ''} ${mdTitle} ${cleaned.slice(0, 2000)}`, filePath);

  const title = (meta.title || mdTitle || filePath.split('/').pop()?.replace(/\.md$/i, '') || blueprint.title)
    .replace(/[_-]+/g, ' ')
    .trim()
    .slice(0, 180);

  const description = (
    meta.description ||
    findSectionText(sections, ['overview', 'description', 'definition', 'summary', 'about', 'what is']) ||
    intro ||
    blueprint.description
  ).slice(0, 1800);

  const rootCause = (
    findSectionText(sections, ['root cause', 'cause', 'why it happens', 'mechanism']) || blueprint.root_cause
  ).slice(0, 1400);

  const affectedComponents = (
    findSectionText(sections, ['affected', 'components', 'targets', 'scope', 'surfaces']) || blueprint.affected_components
  ).slice(0, 1000);

  const conditionsRequired = (
    findSectionText(sections, ['condition', 'prerequisite', 'precondition']) || blueprint.conditions_required
  ).slice(0, 1000);

  const detectionIndicators = (
    findSectionText(sections, ['indicator', 'detection', 'methodology', 'checklist', 'how to test', 'safe checks', 'observation']) ||
    blueprint.detection_indicators
  ).slice(0, 1800);

  const evidenceRequirements = (
    findSectionText(sections, ['evidence', 'proof', 'telemetry']) || blueprint.evidence_requirements
  ).slice(0, 1200);

  const falsePositiveConditions = (
    findSectionText(sections, ['false positive', 'false-positive', 'pitfall', 'caveat', 'noise']) ||
    blueprint.false_positive_conditions
  ).slice(0, 1200);

  const severityConsiderations = (
    findSectionText(sections, ['severity', 'impact', 'risk rating']) || blueprint.severity_considerations
  ).slice(0, 1000);

  const confidenceRequirements = (
    findSectionText(sections, ['confidence', 'verification threshold', 'validation']) || blueprint.confidence_requirements
  ).slice(0, 1000);

  const remediation = (
    findSectionText(sections, ['remediation', 'mitigation', 'fix', 'defense', 'prevention', 'hardening']) ||
    blueprint.remediation
  ).slice(0, 1800);

  const verificationRecommendations = (
    findSectionText(sections, ['verification', 'retest', 'confirm']) || blueprint.verification_recommendations
  ).slice(0, 1200);

  const extractedRefs = extractUrls(cleaned);
  const refs = extractedRefs.length > 0 ? extractedRefs : blueprint.references;

  const canonicalDigestInput = [
    blueprint.category_name,
    title,
    description,
    rootCause,
    detectionIndicators,
    evidenceRequirements,
    falsePositiveConditions,
    remediation,
    verificationRecommendations,
    refs.join(','),
  ].join('\n');

  return {
    accepted: true,
    rejection_reason: null,
    category_name: blueprint.category_name,
    title,
    description,
    root_cause: rootCause,
    affected_components: affectedComponents,
    conditions_required: conditionsRequired,
    detection_indicators: detectionIndicators,
    evidence_requirements: evidenceRequirements,
    false_positive_conditions: falsePositiveConditions,
    severity_considerations: severityConsiderations,
    confidence_requirements: confidenceRequirements,
    remediation,
    verification_recommendations: verificationRecommendations,
    references: refs,
    author: meta.author || fallbackAuthor,
    license: meta.license || fallbackLicense,
    content_hash: computeContentHash(canonicalDigestInput),
    sanitized_warnings: warnings,
  };
}
