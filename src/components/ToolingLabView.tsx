import { useEffect, useState } from 'react';
import { Terminal, CheckCircle2, AlertCircle, ExternalLink } from 'lucide-react';
import { apiRequest } from '../api';
import type { AuditLog, ToolStatus } from '../types';

export function ToolingLabView() {
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [activeScans, setActiveScans] = useState(0);
  const [maxConcurrentScans, setMaxConcurrentScans] = useState(2);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      apiRequest<{ tools: ToolStatus[]; activeScans: number; maxConcurrentScans: number }>('/api/tools'),
      apiRequest<{ logs: AuditLog[] }>('/api/audit-logs'),
    ])
      .then(([toolRes, logRes]) => {
        setTools(toolRes.tools);
        setActiveScans(toolRes.activeScans);
        setMaxConcurrentScans(toolRes.maxConcurrentScans);
        setLogs(logRes.logs);
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      {/* Scanner Tooling Availability */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              Runtime Security Engine & Dependency Availability
            </h2>
            <p className="text-xs text-slate-400">
              Honest runtime detection of external binaries (Nmap, OWASP ZAP) and built-in Node.js inspection modules.
            </p>
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-300">
            Active Scans: {activeScans} / {maxConcurrentScans} max concurrent
          </div>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-slate-400">Detecting installed tools...</div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {tools.map((t) => (
              <div key={t.name} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    {t.available ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
                    )}
                    <span className="text-sm font-semibold text-slate-100">{t.name}</span>
                    <span className="text-xs font-mono text-slate-400">
                      {t.available ? t.version || 'Available' : 'Not Installed'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 pl-6">{t.notes}</p>
                </div>
                <div className="pl-6 sm:pl-0 text-xs font-mono text-cyan-300 whitespace-nowrap">
                  Engine: {t.available ? t.name : t.fallback}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Built-in Practice Lab Documentation */}
      <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-3">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Isolated Local Practice Lab (/lab)
            </h3>
          </div>
          <a
            href="/lab"
            target="_blank"
            rel="noreferrer"
            className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap"
          >
            <span>Open Lab Root</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          This application hosts an isolated, non-destructive training app on the local server so students and assessors can run real HTTP, port, header, cookie, and safe OWASP indicator checks without touching external infrastructure.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-slate-300">
            GET /lab — Missing CSP/XFO/HSTS headers, Server/X-Powered-By banners, insecure cookie flags, wildcard CORS
          </div>
          <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-slate-300">
            GET /lab/search?q= — Unencoded reflection fixture for safe non-executing XSS marker detection
          </div>
          <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-slate-300">
            GET /lab/item?id= — Simulated SQLITE_ERROR fixture on quote delimiter (no real SQL executed)
          </div>
          <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-slate-300">
            GET /lab/login &amp; /lab/backup-config.txt — Cleartext auth form, missing CSRF token, exposed config fixture
          </div>
        </div>
      </div>

      {/* Security Audit Logs */}
      <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="font-display text-sm font-semibold text-slate-100">Platform Security Audit Trail</h3>
        </div>
        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                <th className="py-2 px-4">Timestamp</th>
                <th className="py-2 px-4">Actor</th>
                <th className="py-2 px-4">Action</th>
                <th className="py-2 px-4">Resource</th>
                <th className="py-2 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-[#111A2E]">
                  <td className="py-2 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {new Date(l.created_at).toLocaleString()}
                  </td>
                  <td className="py-2 px-4 font-mono text-slate-300">{l.user_email || 'anonymous'}</td>
                  <td className="py-2 px-4 font-mono text-cyan-300">{l.action}</td>
                  <td className="py-2 px-4 font-mono text-slate-400">{l.resource}</td>
                  <td className="py-2 px-4 text-slate-300">{l.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
