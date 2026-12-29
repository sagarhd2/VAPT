import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Search,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Globe,
  Network,
  FolderSearch,
  Layers,
  Cpu,
} from 'lucide-react';
import { apiRequest } from '../api';
import type { ScanAssetRecord, Target } from '../types';

export type AssetExplorerMode = 'all' | 'subdomains' | 'endpoints' | 'network' | 'directories' | 'technology';

interface DiscoveredAssetsViewProps {
  mode: AssetExplorerMode;
  targets: Target[];
  onOpenFindingsForScan: (scanId: number) => void;
}

const MODE_ASSET_TYPES: Record<AssetExplorerMode, { label: string; assetTypeParam: string; description: string }> = {
  all: {
    label: 'All Discovered Assets',
    assetTypeParam: 'ALL',
    description: 'Complete correlated asset inventory recorded across scans (hosts, subdomains, ports, endpoints, parameters, directories, technologies).',
  },
  subdomains: {
    label: 'Subdomains & Domains',
    assetTypeParam: 'subdomain,domain,host',
    description: 'Passive CT log, DNS resolution, and live HTTP/HTTPS host reachability observations within authorized target scope.',
  },
  endpoints: {
    label: 'Endpoints, Forms & Parameters',
    assetTypeParam: 'endpoint,form,parameter',
    description: 'Crawled same-origin routes, JavaScript API routes, HTML forms, and discovered input parameters.',
  },
  network: {
    label: 'Network Ports & Services',
    assetTypeParam: 'port_service',
    description: 'TCP Connect port states, banner grabs, and service fingerprints collected from authorized host checks.',
  },
  directories: {
    label: 'Directory Discovery',
    assetTypeParam: 'directory',
    description: 'Dual-baseline wildcard-filtered accessible, restricted, and redirected directory/file probe results.',
  },
  technology: {
    label: 'Technologies',
    assetTypeParam: 'technology',
    description: 'Multi-signal fingerprinted servers, frameworks, libraries, and runtime platforms.',
  },
};

export function DiscoveredAssetsView({ mode, targets, onOpenFindingsForScan }: DiscoveredAssetsViewProps) {
  const [activeMode, setActiveMode] = useState<AssetExplorerMode>(mode);
  const [assets, setAssets] = useState<ScanAssetRecord[]>([]);
  const [typeCounts, setTypeCounts] = useState<Record<string, number>>({});
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [targetFilter, setTargetFilter] = useState<string>('ALL');
  const [reachableFilter, setReachableFilter] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<'scan_id' | 'asset_type' | 'identifier' | 'reachable' | 'created_at'>('scan_id');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [selectedAsset, setSelectedAsset] = useState<ScanAssetRecord | null>(null);

  useEffect(() => {
    setActiveMode(mode);
    setPage(1);
  }, [mode]);

  const loadAssets = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      params.set('page', String(page));
      params.set('limit', '25');
      params.set('sort_by', sortBy);
      params.set('sort_dir', sortDir);
      const typeParam = MODE_ASSET_TYPES[activeMode].assetTypeParam;
      if (typeParam !== 'ALL') params.set('asset_type', typeParam);
      if (targetFilter !== 'ALL') params.set('target_id', targetFilter);
      if (reachableFilter !== 'ALL') params.set('reachable', reachableFilter);
      if (search.trim()) params.set('search', search.trim());

      const res = await apiRequest<{
        assets: ScanAssetRecord[];
        total: number;
        page: number;
        totalPages: number;
        typeCounts: Record<string, number>;
      }>(`/api/assets/discovered?${params.toString()}`);

      setAssets(res.assets);
      setTotal(res.total);
      setTotalPages(res.totalPages);
      setTypeCounts(res.typeCounts || {});
      if (res.assets.length > 0 && (!selectedAsset || !res.assets.some((a) => a.id === selectedAsset.id))) {
        setSelectedAsset(res.assets[0]);
      } else if (res.assets.length === 0) {
        setSelectedAsset(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load discovered assets');
    } finally {
      setLoading(false);
    }
  }, [activeMode, page, sortBy, sortDir, targetFilter, reachableFilter, search, selectedAsset]);

  useEffect(() => {
    void loadAssets();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeMode, page, sortBy, sortDir, targetFilter, reachableFilter]);

  const parsedMetadata = useMemo(() => {
    if (!selectedAsset?.metadata_json) return null;
    try {
      return JSON.parse(selectedAsset.metadata_json) as Record<string, unknown>;
    } catch {
      return { raw: selectedAsset.metadata_json };
    }
  }, [selectedAsset]);

  const handleSort = (col: typeof sortBy) => {
    if (sortBy === col) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(col);
      setSortDir(col === 'identifier' ? 'asc' : 'desc');
    }
    setPage(1);
  };

  const modeCounts = useMemo(
    () => ({
      all: Object.values(typeCounts).reduce((a, b) => a + b, 0),
      subdomains: (typeCounts.subdomain || 0) + (typeCounts.domain || 0) + (typeCounts.host || 0),
      endpoints: (typeCounts.endpoint || 0) + (typeCounts.form || 0) + (typeCounts.parameter || 0),
      network: typeCounts.port_service || 0,
      directories: typeCounts.directory || 0,
      technology: typeCounts.technology || 0,
    }),
    [typeCounts]
  );

  return (
    <div className="space-y-5">
      {/* Surface Mode Tabs & Summary */}
      <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              {MODE_ASSET_TYPES[activeMode].label}
            </h2>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl">
              {MODE_ASSET_TYPES[activeMode].description}
            </p>
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-400">
            Showing {assets.length} of {total} records
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800/80 pt-3">
          {(
            [
              { id: 'all', label: 'All Assets', icon: Layers, count: modeCounts.all },
              { id: 'subdomains', label: 'Subdomains & Hosts', icon: Globe, count: modeCounts.subdomains },
              { id: 'endpoints', label: 'Endpoints & Params', icon: Layers, count: modeCounts.endpoints },
              { id: 'network', label: 'Ports & Services', icon: Network, count: modeCounts.network },
              { id: 'directories', label: 'Directories', icon: FolderSearch, count: modeCounts.directories },
              { id: 'technology', label: 'Technologies', icon: Cpu, count: modeCounts.technology },
            ] as Array<{ id: AssetExplorerMode; label: string; icon: typeof Layers; count: number }>
          ).map((t) => {
            const Icon = t.icon;
            const active = activeMode === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => {
                  setActiveMode(t.id);
                  setPage(1);
                }}
                className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-2 transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                    : 'bg-[#070B14] text-slate-400 border border-slate-800 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{t.label}</span>
                <span className="font-mono tabular-nums text-[11px] opacity-80">({t.count})</span>
              </button>
            );
          })}
        </div>

        {/* Search & Filters */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setPage(1);
                  void loadAssets();
                }
              }}
              placeholder="Search host, port, URL path, parameter, technology, or banner..."
              className="w-full pl-9 pr-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
            />
          </div>

          <select
            value={targetFilter}
            onChange={(e) => {
              setTargetFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Targets</option>
            {targets.map((t) => (
              <option key={t.id} value={String(t.id)}>
                {t.name}
              </option>
            ))}
          </select>

          <select
            value={reachableFilter}
            onChange={(e) => {
              setReachableFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
          >
            <option value="ALL">All Reachability States</option>
            <option value="1">Reachable / Live Only</option>
            <option value="0">Unreachable / Closed</option>
          </select>

          <button
            type="button"
            onClick={() => {
              setPage(1);
              void loadAssets();
            }}
            className="px-3.5 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded cursor-pointer whitespace-nowrap"
          >
            Apply
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">{error}</div>
      )}

      {/* Table + Metadata Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-8 bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
          {loading ? (
            <div className="p-8 text-center text-xs text-slate-400">Loading discovered attack surface...</div>
          ) : assets.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500">
              No discovered assets match the selected filters. Run a scan in New Assessment to populate telemetry.
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => handleSort('scan_id')}
                          className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                        >
                          <span>Scan</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => handleSort('asset_type')}
                          className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                        >
                          <span>Type</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => handleSort('identifier')}
                          className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                        >
                          <span>Identifier / URI / Service</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4">Target</th>
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => handleSort('reachable')}
                          className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                        >
                          <span>Reachable</span>
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {assets.map((asset) => {
                      const active = selectedAsset?.id === asset.id;
                      return (
                        <tr
                          key={asset.id}
                          onClick={() => setSelectedAsset(asset)}
                          className={`cursor-pointer transition-colors ${
                            active ? 'bg-[#131F38]' : 'hover:bg-[#111A2E]'
                          }`}
                        >
                          <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                            #{asset.scan_id}
                          </td>
                          <td className="py-2.5 px-4 font-mono uppercase text-[11px] text-cyan-300 whitespace-nowrap">
                            {asset.asset_type.replace('_', ' ')}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-slate-100 max-w-md truncate">
                            {asset.identifier}
                          </td>
                          <td className="py-2.5 px-4 text-slate-300 truncate max-w-[160px]">
                            {asset.target_name || `Target #${asset.target_id}`}
                          </td>
                          <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                            <span className={asset.reachable ? 'text-emerald-400' : 'text-slate-500'}>
                              {asset.reachable ? 'YES' : 'NO'}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Pagination */}
              <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono tabular-nums">
                  Page {page} of {totalPages} ({total} total)
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 inline-flex items-center gap-1 cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    <span>Prev</span>
                  </button>
                  <button
                    type="button"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="px-2.5 py-1 bg-[#070B14] border border-slate-800 rounded disabled:opacity-40 hover:bg-slate-800 inline-flex items-center gap-1 cursor-pointer"
                  >
                    <span>Next</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </>
          )}
        </div>

        {/* Right Metadata Inspector Drawer */}
        <div className="lg:col-span-4 bg-[#0D1424] border border-slate-800 rounded-md p-5 space-y-4">
          {!selectedAsset ? (
            <div className="py-12 text-center text-xs text-slate-500">
              Select an asset row to inspect raw discovery metadata and parent relationships.
            </div>
          ) : (
            <>
              <div>
                <div className="text-[11px] font-mono uppercase text-cyan-300 mb-1">
                  {selectedAsset.asset_type.replace('_', ' ')} · Asset #{selectedAsset.id}
                </div>
                <div className="font-mono text-sm text-slate-100 break-all">{selectedAsset.identifier}</div>
                <div className="text-xs text-slate-400 mt-1">
                  Target: {selectedAsset.target_name || `#${selectedAsset.target_id}`} · Scan #{selectedAsset.scan_id}
                  {selectedAsset.scan_profile ? ` (${selectedAsset.scan_profile})` : ''}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3 py-3 border-y border-slate-800 text-xs">
                <div>
                  <div className="text-slate-400">Reachable</div>
                  <div className={`font-mono mt-0.5 ${selectedAsset.reachable ? 'text-emerald-400' : 'text-slate-400'}`}>
                    {selectedAsset.reachable ? 'Live / Reachable' : 'Unreachable / Filtered'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Parent Asset</div>
                  <div className="font-mono text-slate-200 mt-0.5">
                    {selectedAsset.parent_asset_id ? `#${selectedAsset.parent_asset_id}` : 'Root Target'}
                  </div>
                </div>
              </div>

              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Captured Metadata
                </div>
                <pre className="p-3 bg-[#070B14] border border-slate-800 rounded font-mono text-[11px] text-slate-200 overflow-x-auto whitespace-pre-wrap max-h-72 overflow-y-auto">
                  {parsedMetadata ? JSON.stringify(parsedMetadata, null, 2) : 'No extended metadata recorded.'}
                </pre>
              </div>

              <button
                type="button"
                onClick={() => onOpenFindingsForScan(selectedAsset.scan_id)}
                className="w-full px-3 py-2 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 rounded text-xs text-cyan-300 font-medium cursor-pointer"
              >
                View Findings from Scan #{selectedAsset.scan_id}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
