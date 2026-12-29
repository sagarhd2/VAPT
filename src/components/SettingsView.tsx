import { useState } from 'react';
import { ShieldCheck, Wrench, User as UserIcon, LogOut } from 'lucide-react';
import { AssetsView } from './AssetsView';
import { ToolingLabView } from './ToolingLabView';
import type { Target, User } from '../types';

interface SettingsViewProps {
  user: User;
  targets: Target[];
  canEdit: boolean;
  onRefresh: () => Promise<void>;
  onLaunchScan: (targetId: number) => void;
  onLogout: () => Promise<void>;
}

export function SettingsView({
  user,
  targets,
  canEdit,
  onRefresh,
  onLaunchScan,
  onLogout,
}: SettingsViewProps) {
  const [subTab, setSubTab] = useState<'allowlist' | 'tooling' | 'account'>('allowlist');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setSubTab('allowlist')}
          className={`px-4 py-2 rounded text-xs font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap transition-colors ${
            subTab === 'allowlist'
              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
              : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>Authorized Target Allowlist ({targets.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('tooling')}
          className={`px-4 py-2 rounded text-xs font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap transition-colors ${
            subTab === 'tooling'
              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
              : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
          }`}
        >
          <Wrench className="w-3.5 h-3.5" />
          <span>Engine Diagnostics, Lab &amp; Audit Log</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab('account')}
          className={`px-4 py-2 rounded text-xs font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap transition-colors ${
            subTab === 'account'
              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
              : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
          }`}
        >
          <UserIcon className="w-3.5 h-3.5" />
          <span>Operator Account &amp; Scope Policy</span>
        </button>
      </div>

      {subTab === 'allowlist' && (
        <AssetsView
          targets={targets}
          canEdit={canEdit}
          onRefresh={onRefresh}
          onLaunchScan={onLaunchScan}
        />
      )}

      {subTab === 'tooling' && <ToolingLabView />}

      {subTab === 'account' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-6 p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
            <h3 className="font-display text-sm font-semibold text-slate-100">Operator Profile</h3>
            <div className="grid grid-cols-2 gap-4 text-xs">
              <div>
                <div className="text-slate-400">Name</div>
                <div className="text-slate-100 font-medium mt-0.5">{user.name}</div>
              </div>
              <div>
                <div className="text-slate-400">Email</div>
                <div className="text-slate-100 font-mono mt-0.5">{user.email}</div>
              </div>
              <div>
                <div className="text-slate-400">Role</div>
                <div className="text-cyan-300 font-mono uppercase mt-0.5">{user.role}</div>
              </div>
              <div>
                <div className="text-slate-400">Session Capabilities</div>
                <div className="text-slate-300 mt-0.5">
                  {canEdit
                    ? 'Full Assessment, Verification & Target Allowlist Control'
                    : 'Read-Only Assessment Telemetry & Report Export'}
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => void onLogout()}
                className="px-4 py-2 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 inline-flex items-center gap-2 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out of Session</span>
              </button>
            </div>
          </div>

          <div className="lg:col-span-6 p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-3">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Authorization, SSRF &amp; Verification Safeguards
            </h3>
            <ul className="space-y-2 text-xs text-slate-300 list-disc pl-5 leading-relaxed">
              <li>
                All active probes enforce strict target allowlisting, SSRF blocking on link-local metadata ranges (`169.254.0.0/16`), and non-destructive read-only payloads.
              </li>
              <li>
                Single-source scanner detections without baseline-vs-test differential proof or multi-engine corroboration are automatically held at `POTENTIAL` or `NEEDS_MANUAL_REVIEW`.
              </li>
              <li>
                Evidence strings passed to Google Gemini undergo automated redaction of bearer tokens, cookies, API keys, and prompt-injection sequences.
              </li>
              <li>
                Automated assessment coverage never guarantees 100% security or exhaustive discovery of business-logic flaws.
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
