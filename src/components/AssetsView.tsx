import React, { useState } from 'react';
import { Plus, Trash2, Play, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api';
import type { Target } from '../types';
import { ConfirmDialog } from './ConfirmDialog';

interface AssetsViewProps {
  targets: Target[];
  canEdit: boolean;
  onRefresh: () => Promise<void>;
  onLaunchScan: (targetId: number) => void;
}

export function AssetsView({ targets, canEdit, onRefresh, onLaunchScan }: AssetsViewProps) {
  const [name, setName] = useState('');
  const [targetInput, setTargetInput] = useState('');
  const [environment, setEnvironment] = useState<'lab' | 'staging' | 'internal'>('lab');
  const [authorizationNote, setAuthorizationNote] = useState('');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<Target | null>(null);
  const [deleting, setDeleting] = useState(false);

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await apiRequest('/api/targets', {
        method: 'POST',
        body: JSON.stringify({
          name,
          target_input: targetInput,
          environment,
          authorization_note: authorizationNote,
          authorized: authorizedConfirmed,
        }),
      });
      setName('');
      setTargetInput('');
      setAuthorizationNote('');
      setAuthorizedConfirmed(false);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register authorized asset');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await apiRequest(`/api/targets/${pendingDelete.id}`, { method: 'DELETE' });
      setPendingDelete(null);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove asset');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6">
      {canEdit && (
        <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md">
          <div className="flex items-start justify-between gap-4 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Register Authorized Target Asset
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Only targets explicitly registered in this allowlist can be scanned. Link-local metadata IPs (169.254.0.0/16), multicast ranges, and embedded credentials are blocked by SSRF policy.
              </p>
            </div>
          </div>

          {error && (
            <div className="mb-4 px-3.5 py-2.5 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
              {error}
            </div>
          )}

          <form onSubmit={handleAddTarget} className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-4">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Asset Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. OWASP Juice Shop (Local Lab)"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
              />
            </div>

            <div className="md:col-span-5">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Target URL, Domain, or IP</label>
              <input
                type="text"
                required
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="http://127.0.0.1:8080 or https://staging.example.internal"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100 font-mono"
              />
            </div>

            <div className="md:col-span-3">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Environment</label>
              <select
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as 'lab' | 'staging' | 'internal')}
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
              >
                <option value="lab">Ethical Hacking Lab</option>
                <option value="staging">Staging App</option>
                <option value="internal">Internal Service</option>
              </select>
            </div>

            <div className="md:col-span-8">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Authorization Scope & Owner Note</label>
              <input
                type="text"
                required
                minLength={6}
                value={authorizationNote}
                onChange={(e) => setAuthorizationNote(e.target.value)}
                placeholder="e.g. Written permission granted by Lab Instructor / Ticket #SEC-104"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
              />
            </div>

            <div className="md:col-span-4 flex items-end">
              <button
                type="submit"
                disabled={submitting}
                className="w-full px-4 py-2 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm rounded transition-colors flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap"
              >
                <Plus className="w-4 h-4" />
                <span>{submitting ? 'Validating...' : 'Add to Allowlist'}</span>
              </button>
            </div>

            <div className="md:col-span-12">
              <label className="inline-flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={authorizedConfirmed}
                  onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-700 bg-[#070B14] text-cyan-500 focus:ring-cyan-500"
                />
                <span>
                  I confirm I own this target or possess explicit written authorization to perform non-destructive security assessments against it.
                </span>
              </label>
            </div>
          </form>
        </div>
      )}

      {/* Allowlist Table */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <h3 className="font-display text-sm font-semibold text-slate-100">Authorized Target Allowlist</h3>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-400">{targets.length} registered</span>
        </div>

        {targets.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No targets registered in allowlist.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                  <th className="py-2.5 px-4">Asset Name</th>
                  <th className="py-2.5 px-4">Target Endpoint</th>
                  <th className="py-2.5 px-4">Environment</th>
                  <th className="py-2.5 px-4 text-right">Scans</th>
                  <th className="py-2.5 px-4 text-right">Active Findings</th>
                  <th className="py-2.5 px-4">Last Scanned</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {targets.map((t) => (
                  <tr key={t.id} className="hover:bg-[#111A2E] transition-colors">
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100">{t.name}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 max-w-sm truncate">{t.authorization_note}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-cyan-300">{t.base_url}</div>
                      <div className="text-[11px] font-mono text-slate-500">
                        Host: {t.normalized_host} · Type: {t.target_type}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono uppercase text-slate-300">{t.environment}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{t.scan_count ?? 0}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{t.active_findings ?? 0}</td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {t.last_scanned_at ? new Date(t.last_scanned_at).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        {canEdit && (
                          <>
                            <button
                              type="button"
                              onClick={() => onLaunchScan(t.id)}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 rounded text-cyan-300 font-medium cursor-pointer"
                            >
                              <Play className="w-3 h-3" />
                              <span>Scan</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setPendingDelete(t)}
                              title="Remove target from allowlist"
                              className="p-1.5 text-slate-400 hover:text-red-400 transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title="Remove Authorized Target?"
        message={
          pendingDelete
            ? `Remove "${pendingDelete.name}" (${pendingDelete.base_url}) from the authorized allowlist? Historical scan findings associated with this target will be removed.`
            : ''
        }
        confirmLabel="Remove Target"
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => void handleConfirmDelete()}
      />
    </div>
  );
}
