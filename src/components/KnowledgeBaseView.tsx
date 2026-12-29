import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  Search,
  RefreshCw,
  ShieldAlert,
  CheckCircle2,
  ExternalLink,
  Plus,
  Loader2,
  FileWarning,
} from 'lucide-react';
import { apiRequest } from '../api';
import type {
  KnowledgeOverviewMetrics,
  KnowledgeVersionRecord,
  SkillSyncHistoryRecord,
  VulnerabilityCategoryRecord,
  VulnerabilityKnowledgeItem,
} from '../types';

interface KnowledgeBaseViewProps {
  isAdmin: boolean;
}

interface RejectedSourceRow {
  source_id: number;
  repository: string;
  file_path: string;
  author: string;
  license: string;
  rejection_reason: string | null;
  last_synced: string;
}

export function KnowledgeBaseView({ isAdmin }: KnowledgeBaseViewProps) {
  const [overview, setOverview] = useState<KnowledgeOverviewMetrics | null>(null);
  const [repositoryUrl, setRepositoryUrl] = useState('https://github.com/S1N6H/Bug-Bounty-Skills');
  const [categories, setCategories] = useState<VulnerabilityCategoryRecord[]>([]);
  const [items, setItems] = useState<VulnerabilityKnowledgeItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [selectedVersions, setSelectedVersions] = useState<KnowledgeVersionRecord[]>([]);
  const [syncHistory, setSyncHistory] = useState<SkillSyncHistoryRecord[]>([]);
  const [rejectedSources, setRejectedSources] = useState<RejectedSourceRow[]>([]);

  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [useGeminiSemantic, setUseGeminiSemantic] = useState(false);

  const [loading, setLoading] = useState(true);
  const [searching, setSearching] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [syncBanner, setSyncBanner] = useState<string | null>(null);

  // Admin custom markdown ingestion drawer
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestPath, setIngestPath] = useState('skills/custom-check.md');
  const [ingestContent, setIngestContent] = useState('');
  const [ingestBusy, setIngestBusy] = useState(false);

  const loadOverviewAndHistory = useCallback(async () => {
    const [ovRes, catRes, histRes] = await Promise.all([
      apiRequest<{ overview: KnowledgeOverviewMetrics; repository_url: string }>('/api/knowledge/overview'),
      apiRequest<{ categories: VulnerabilityCategoryRecord[] }>('/api/knowledge/categories'),
      apiRequest<{ history: SkillSyncHistoryRecord[]; rejected_sources: RejectedSourceRow[] }>('/api/knowledge/sync-history'),
    ]);
    setOverview(ovRes.overview);
    setRepositoryUrl(ovRes.repository_url);
    setCategories(catRes.categories);
    setSyncHistory(histRes.history);
    setRejectedSources(histRes.rejected_sources);
  }, []);

  const runSearch = useCallback(
    async (qText: string, catName: string, geminiMode: boolean) => {
      setSearching(true);
      setError(null);
      try {
        const params = new URLSearchParams();
        if (qText.trim()) params.set('q', qText.trim());
        if (catName !== 'ALL') params.set('category', catName);
        params.set('limit', '35');
        if (geminiMode) params.set('semantic', 'gemini');

        const res = await apiRequest<{ items: VulnerabilityKnowledgeItem[] }>(`/api/knowledge/search?${params.toString()}`);
        const list = Array.isArray(res.items) ? res.items : [];
        setItems(list);
        if (list.length > 0 && (!selectedId || !list.some((it) => it.knowledge_id === selectedId))) {
          setSelectedId(list[0].knowledge_id);
        } else if (list.length === 0) {
          setSelectedId(null);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to search vulnerability knowledge base.');
      } finally {
        setSearching(false);
      }
    },
    [selectedId]
  );

  useEffect(() => {
    let active = true;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        await loadOverviewAndHistory();
        if (active) {
          await runSearch('', 'ALL', false);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load knowledge dashboard.');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setSelectedVersions([]);
      return;
    }
    let active = true;
    apiRequest<{ versions: KnowledgeVersionRecord[] }>(`/api/knowledge/items/${selectedId}`)
      .then((res) => {
        if (active) setSelectedVersions(res.versions || []);
      })
      .catch(() => {
        if (active) setSelectedVersions([]);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  const selectedItem = useMemo(
    () => items.find((i) => i.knowledge_id === selectedId) || null,
    [items, selectedId]
  );

  const selectedReferences = useMemo(() => {
    if (!selectedItem?.references_json) return [];
    try {
      const parsed = JSON.parse(selectedItem.references_json);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }, [selectedItem]);

  const handleSyncRepository = async () => {
    setSyncing(true);
    setError(null);
    setSyncBanner(null);
    try {
      const res = await apiRequest<{
        sync: {
          status: string;
          files_processed: number;
          files_accepted: number;
          files_rejected: number;
          duplicates_skipped: number;
          errors: string | null;
        };
        overview: KnowledgeOverviewMetrics;
      }>('/api/knowledge/sync', {
        method: 'POST',
        body: JSON.stringify({ use_gemini_embeddings: useGeminiSemantic }),
      });
      setOverview(res.overview);
      setSyncBanner(
        `Sync ${res.sync.status.toUpperCase()}: processed ${res.sync.files_processed} file(s), accepted ${res.sync.files_accepted}, rejected ${res.sync.files_rejected}, skipped ${res.sync.duplicates_skipped} duplicate(s).${
          res.sync.errors ? ` Notes: ${res.sync.errors}` : ''
        }`
      );
      await Promise.all([loadOverviewAndHistory(), runSearch(searchQuery, categoryFilter, useGeminiSemantic)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'GitHub repository sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handleManualIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ingestPath.trim() || !ingestContent.trim()) return;
    setIngestBusy(true);
    setError(null);
    setSyncBanner(null);
    try {
      const res = await apiRequest<{
        sync: {
          status: string;
          files_accepted: number;
          files_rejected: number;
          duplicates_skipped: number;
          rejected_details: Array<{ file_path: string; reason: string }>;
        };
        overview: KnowledgeOverviewMetrics;
      }>('/api/knowledge/ingest', {
        method: 'POST',
        body: JSON.stringify({
          file_path: ingestPath.trim(),
          content: ingestContent,
          repository: repositoryUrl,
        }),
      });
      setOverview(res.overview);
      setSyncBanner(
        `Skill review completed: accepted ${res.sync.files_accepted}, rejected ${res.sync.files_rejected}, duplicates ${res.sync.duplicates_skipped}.`
      );
      setIngestContent('');
      setIngestOpen(false);
      await Promise.all([loadOverviewAndHistory(), runSearch(searchQuery, categoryFilter, useGeminiSemantic)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Skill ingestion rejected or failed.');
      await loadOverviewAndHistory().catch(() => undefined);
    } finally {
      setIngestBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header & Admin Sync Bar */}
      <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400" />
            <h1 className="font-display text-base font-semibold tracking-wide text-slate-100">
              WEB VULNERABILITY KNOWLEDGE
            </h1>
          </div>
          <p className="text-xs text-slate-400">
            Persistent RAG security library integrating reviewed defensive knowledge from{' '}
            <span className="font-mono text-cyan-300">{repositoryUrl}</span>. Untrusted content is sanitized and policy-checked; exploit payloads and override directives are rejected.
          </p>
        </div>

        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setIngestOpen((v) => !v)}
              className="px-3 py-2 bg-[#070B14] hover:bg-slate-800 border border-slate-700 text-xs text-slate-200 rounded inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Ingest Skill Markdown</span>
            </button>
            <button
              type="button"
              disabled={syncing}
              onClick={() => void handleSyncRepository()}
              className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              {syncing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
              <span>{syncing ? 'Syncing GitHub Repo...' : 'Sync GitHub Repository'}</span>
            </button>
          </div>
        )}
      </div>

      {/* KPI Metrics Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
        {[
          { label: 'Skill Sources', value: overview?.total_sources ?? '—' },
          { label: 'Files Indexed', value: overview?.files_indexed ?? '—' },
          { label: 'Files Rejected', value: overview?.files_rejected ?? '—', tone: (overview?.files_rejected || 0) > 0 ? 'text-amber-300' : 'text-slate-100' },
          { label: 'Categories', value: overview?.vulnerability_categories ?? '—' },
          { label: 'Knowledge Records', value: overview?.knowledge_records ?? '—', tone: 'text-cyan-300' },
          { label: 'Failed Sync Jobs', value: overview?.failed_sync_jobs ?? '—', tone: (overview?.failed_sync_jobs || 0) > 0 ? 'text-red-300' : 'text-slate-100' },
          {
            label: 'Last Sync',
            value: overview?.last_sync_time ? overview.last_sync_time.slice(0, 16).replace('T', ' ') : 'Never synced',
            small: true,
          },
        ].map((kpi) => (
          <div key={kpi.label} className="p-3.5 bg-[#0D1424] border border-slate-800 rounded-md">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">{kpi.label}</div>
            <div
              className={`mt-1 font-mono font-semibold tabular-nums ${
                kpi.small ? 'text-xs' : 'text-lg'
              } ${kpi.tone || 'text-slate-100'}`}
            >
              {kpi.value}
            </div>
          </div>
        ))}
      </div>

      {error && (
        <div className="px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200 flex items-center justify-between gap-3">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void runSearch(searchQuery, categoryFilter, useGeminiSemantic)}
            className="px-2.5 py-1 bg-red-900/60 hover:bg-red-800/60 rounded text-xs text-red-100 cursor-pointer whitespace-nowrap"
          >
            Retry
          </button>
        </div>
      )}

      {syncBanner && (
        <div className="px-4 py-3 bg-cyan-950/40 border border-cyan-800/60 rounded text-xs text-cyan-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{syncBanner}</span>
        </div>
      )}

      {isAdmin && ingestOpen && (
        <form onSubmit={handleManualIngest} className="p-4 bg-[#0D1424] border border-slate-700 rounded-md space-y-3">
          <div className="text-xs font-semibold text-slate-100">
            Admin Reviewed Skill Markdown Ingestion (Policy &amp; Sanitizer Enforced)
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] font-mono text-slate-400 mb-1">Source File Path</label>
              <input
                type="text"
                value={ingestPath}
                onChange={(e) => setIngestPath(e.target.value)}
                placeholder="skills/sql-injection-review.md"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-100 font-mono"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-[11px] font-mono text-slate-400 mb-1">
                Markdown Content (Defensive Methodology Only)
              </label>
              <textarea
                rows={4}
                value={ingestContent}
                onChange={(e) => setIngestContent(e.target.value)}
                placeholder="# Vulnerability Title&#10;## Overview&#10;...&#10;## False Positive Conditions&#10;...&#10;## Remediation&#10;..."
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-100 font-mono"
              />
            </div>
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setIngestOpen(false)}
              className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-300 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={ingestBusy || !ingestContent.trim()}
              className="px-3.5 py-1.5 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs rounded cursor-pointer"
            >
              {ingestBusy ? 'Reviewing & Indexing...' : 'Validate & Index Markdown'}
            </button>
          </div>
        </form>
      )}

      {/* Search & Category Controls */}
      <div className="p-4 bg-[#0D1424] border border-slate-800 rounded-md flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void runSearch(searchQuery, categoryFilter, useGeminiSemantic);
            }}
            placeholder="Semantic search across root causes, indicators, false positives, or remediation..."
            className="w-full pl-9 pr-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
          />
        </div>

        <select
          value={categoryFilter}
          onChange={(e) => {
            const val = e.target.value;
            setCategoryFilter(val);
            void runSearch(searchQuery, val, useGeminiSemantic);
          }}
          className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 max-w-[260px]"
        >
          <option value="ALL">All 28 Vulnerability Categories</option>
          {categories.map((c) => (
            <option key={c.category_id} value={c.category_name}>
              {c.category_name} ({c.knowledge_count})
            </option>
          ))}
        </select>

        <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={useGeminiSemantic}
            onChange={(e) => setUseGeminiSemantic(e.target.checked)}
            className="accent-cyan-500"
          />
          <span>Gemini Embedding Query</span>
        </label>

        <button
          type="button"
          disabled={searching}
          onClick={() => void runSearch(searchQuery, categoryFilter, useGeminiSemantic)}
          className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap"
        >
          {searching ? 'Searching...' : 'Search Knowledge'}
        </button>
      </div>

      {/* Master-Detail Knowledge Library & Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-5 bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">Indexed Defensive Knowledge</span>
            <span className="text-xs font-mono tabular-nums text-slate-400">{items.length} records</span>
          </div>

          {loading ? (
            <div className="p-8 text-center text-xs text-slate-400">Loading vulnerability knowledge base...</div>
          ) : items.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No knowledge records matched the current query and category filter.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[720px] overflow-y-auto">
              {items.map((item) => {
                const active = item.knowledge_id === selectedId;
                return (
                  <button
                    key={item.knowledge_id}
                    type="button"
                    onClick={() => setSelectedId(item.knowledge_id)}
                    className={`w-full text-left p-4 transition-colors cursor-pointer ${
                      active ? 'bg-[#131F38]' : 'hover:bg-[#111A2E]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-cyan-300 mb-1">
                      <span className="truncate">{item.category_name}</span>
                      <span className="text-slate-400 tabular-nums shrink-0">
                        v{item.version}
                        {searchQuery.trim() && typeof item.relevance_score === 'number'
                          ? ` · ${(item.relevance_score * 100).toFixed(0)}%`
                          : ''}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 leading-snug mb-1">{item.title}</div>
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {item.repository} · {item.file_path} · {item.author}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Detail Inspector */}
        <div className="lg:col-span-7 bg-[#0D1424] border border-slate-800 rounded-md p-6">
          {!selectedItem ? (
            <div className="py-24 text-center text-xs text-slate-500">
              Select a vulnerability knowledge article to inspect root causes, safe detection indicators, false-positive guardrails, remediation, and source attribution.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="pb-4 border-b border-slate-800 space-y-2">
                <div className="text-[11px] font-mono text-cyan-300 flex flex-wrap items-center gap-2">
                  <span>{selectedItem.category_name}</span>
                  <span>·</span>
                  <span className="text-slate-400">Version {selectedItem.version}</span>
                  <span>·</span>
                  <span className="text-slate-400">Model: {selectedItem.embedding_model || 'local-hybrid-v1'}</span>
                </div>
                <h2 className="font-display text-lg font-semibold text-slate-100">{selectedItem.title}</h2>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedItem.description}</p>
                <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded text-[11px] font-mono text-slate-400">
                  Attribution: {selectedItem.repository} · {selectedItem.file_path} · Author: {selectedItem.author} · License: {selectedItem.license}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Common Root Causes</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.root_cause}</p>
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Affected Components &amp; Conditions</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.affected_components}</p>
                  <p className="text-slate-400 text-[11px] pt-1">{selectedItem.conditions_required}</p>
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-cyan-400">Safe Detection Indicators</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.detection_indicators}</p>
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-cyan-400">Evidence Requirements</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.evidence_requirements}</p>
                </div>
                <div className="p-3.5 bg-[#070B14] border border-amber-900/50 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-amber-300">False-Positive Conditions</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.false_positive_conditions}</p>
                </div>
                <div className="p-3.5 bg-[#070B14] border border-slate-800 rounded space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-400">Severity &amp; Confidence Policy</div>
                  <p className="text-slate-200 leading-relaxed">{selectedItem.severity_considerations}</p>
                  <p className="text-slate-400 text-[11px] pt-1">{selectedItem.confidence_requirements}</p>
                </div>
              </div>

              <div className="p-3.5 bg-[#070B14] border border-emerald-900/40 rounded space-y-1.5 text-xs">
                <div className="text-[10px] font-mono uppercase text-emerald-300">Defensive Remediation</div>
                <p className="text-slate-200 leading-relaxed">{selectedItem.remediation}</p>
                <div className="text-[10px] font-mono uppercase text-slate-400 pt-2">Verification &amp; Retest Guidance</div>
                <p className="text-slate-300 leading-relaxed">{selectedItem.verification_recommendations}</p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Reliable References</div>
                  {selectedReferences.length > 0 ? (
                    <ul className="space-y-1 font-mono text-[11px] text-cyan-300">
                      {selectedReferences.map((r, i) => (
                        <li key={i} className="flex items-center gap-1.5 break-all">
                          <ExternalLink className="w-3 h-3 shrink-0 text-slate-500" />
                          <span>{r}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-slate-500">No external URLs recorded.</p>
                  )}
                </div>

                <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Version History</div>
                  {selectedVersions.length > 0 ? (
                    <ul className="space-y-1 text-[11px] font-mono text-slate-300">
                      {selectedVersions.map((v) => (
                        <li key={v.version_id} className="truncate">
                          v{v.version} · {v.recorded_at.slice(0, 10)} · {v.summary_change}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-slate-500">Initial v{selectedItem.version} recorded.</p>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Sync History & Rejected Files Audit Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">Repository Sync History</span>
            <span className="text-xs font-mono text-slate-400 tabular-nums">{syncHistory.length} runs</span>
          </div>
          {syncHistory.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              No external GitHub repository sync runs recorded yet. Baseline 28-category knowledge is active.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#070B14] text-[10px] font-mono uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-3 py-2.5">Started</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="px-3 py-2.5">Processed</th>
                    <th className="px-3 py-2.5">Accepted</th>
                    <th className="px-3 py-2.5">Rejected</th>
                    <th className="px-3 py-2.5">Duplicates</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono text-[11px] tabular-nums">
                  {syncHistory.map((h) => (
                    <tr key={h.sync_id}>
                      <td className="px-3 py-2 text-slate-300">{h.sync_started.slice(0, 19).replace('T', ' ')}</td>
                      <td
                        className={`px-3 py-2 font-semibold ${
                          h.status === 'completed'
                            ? 'text-emerald-400'
                            : h.status === 'partial'
                              ? 'text-amber-300'
                              : 'text-red-400'
                        }`}
                      >
                        {h.status.toUpperCase()}
                      </td>
                      <td className="px-3 py-2 text-slate-300">{h.files_processed}</td>
                      <td className="px-3 py-2 text-cyan-300">{h.files_accepted}</td>
                      <td className="px-3 py-2 text-amber-300">{h.files_rejected}</td>
                      <td className="px-3 py-2 text-slate-400">{h.duplicates_skipped}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
              <span>Rejected / Quarantined Skill Files</span>
            </span>
            <span className="text-xs font-mono text-slate-400 tabular-nums">{rejectedSources.length} rejected</span>
          </div>
          {rejectedSources.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              No files rejected under prompt-injection or offensive-payload policies.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70 max-h-[260px] overflow-y-auto">
              {rejectedSources.map((rs) => (
                <div key={rs.source_id} className="p-3.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-amber-300 flex items-center gap-1.5 truncate">
                      <FileWarning className="w-3.5 h-3.5 shrink-0" />
                      <span>{rs.file_path}</span>
                    </span>
                    <span className="text-slate-500 shrink-0">{rs.last_synced.slice(0, 10)}</span>
                  </div>
                  <p className="text-slate-300 text-[11px]">{rs.rejection_reason || 'Blocked by security policy'}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
