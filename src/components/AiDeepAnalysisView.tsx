import { useState } from 'react';
import { Microscope, Sparkles } from 'lucide-react';
import { AiAnalystView } from './AiAnalystView';
import { DeepResearchView } from './DeepResearchView';
import type { Scan, Target } from '../types';

interface AiDeepAnalysisViewProps {
  targets: Target[];
  scans: Scan[];
  canEdit: boolean;
}

export function AiDeepAnalysisView({ targets, scans, canEdit }: AiDeepAnalysisViewProps) {
  const [tab, setTab] = useState<'research' | 'chat'>('research');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setTab('research')}
          className={`px-4 py-2 rounded text-xs font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap transition-colors ${
            tab === 'research'
              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
              : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
          }`}
        >
          <Microscope className="w-3.5 h-3.5" />
          <span>Deep Vulnerability &amp; Root-Cause Research</span>
        </button>
        <button
          type="button"
          onClick={() => setTab('chat')}
          className={`px-4 py-2 rounded text-xs font-medium inline-flex items-center gap-2 cursor-pointer whitespace-nowrap transition-colors ${
            tab === 'chat'
              ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
              : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
          }`}
        >
          <Sparkles className="w-3.5 h-3.5" />
          <span>AI Security Analyst Q&amp;A</span>
        </button>
      </div>

      {tab === 'research' ? (
        <DeepResearchView targets={targets} scans={scans} canEdit={canEdit} />
      ) : (
        <AiAnalystView scans={scans} />
      )}
    </div>
  );
}
