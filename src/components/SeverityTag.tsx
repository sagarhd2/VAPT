import type {
  Confidence,
  FindingKind,
  Phase6VerificationStatus,
  RemediationStatus,
  Severity,
  ValidationStatus,
  VerificationStatus,
} from '../types';

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: 'text-red-400 bg-red-950/60 border-red-800/70',
  HIGH: 'text-orange-400 bg-orange-950/60 border-orange-800/70',
  MEDIUM: 'text-amber-300 bg-amber-950/60 border-amber-800/70',
  LOW: 'text-sky-300 bg-sky-950/60 border-sky-800/70',
  INFO: 'text-slate-300 bg-slate-800/70 border-slate-700',
};

export function SeverityIndicator({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block px-2 py-0.5 text-[11px] font-mono font-semibold tracking-wider border rounded whitespace-nowrap ${SEVERITY_COLORS[severity]}`}
    >
      {severity}
    </span>
  );
}

const VALIDATION_COLORS: Record<ValidationStatus, string> = {
  CONFIRMED: 'text-emerald-400',
  POTENTIAL: 'text-amber-300',
  NEEDS_MANUAL_REVIEW: 'text-orange-300',
  NOT_TESTED: 'text-slate-400',
  ERROR: 'text-rose-400',
};

function normalizeToValidationStatus(status?: string | null): ValidationStatus {
  if (status === 'CONFIRMED') return 'CONFIRMED';
  if (status === 'NEEDS_MANUAL_REVIEW') return 'NEEDS_MANUAL_REVIEW';
  if (status === 'NOT_TESTED') return 'NOT_TESTED';
  if (status === 'ERROR') return 'ERROR';
  return 'POTENTIAL';
}

export function ValidationLabel({ status }: { status?: string | null }) {
  const effective = normalizeToValidationStatus(status);
  return (
    <span className={`text-[11px] font-mono font-semibold whitespace-nowrap ${VALIDATION_COLORS[effective]}`}>
      {effective.replace(/_/g, ' ')}
    </span>
  );
}

const PHASE6_STATUS_COLORS: Record<Phase6VerificationStatus, string> = {
  CONFIRMED: 'text-emerald-400',
  POTENTIAL: 'text-amber-300',
  UNVERIFIED: 'text-orange-300',
  INFORMATIONAL: 'text-slate-400',
  NOT_TESTED: 'text-slate-500',
  FALSE_POSITIVE: 'text-slate-500 line-through',
};

export function normalizeToPhase6Status(status?: string | null): Phase6VerificationStatus {
  if (status === 'CONFIRMED') return 'CONFIRMED';
  if (status === 'POTENTIAL') return 'POTENTIAL';
  if (status === 'UNVERIFIED' || status === 'NEEDS_MANUAL_REVIEW') return 'UNVERIFIED';
  if (status === 'INFORMATIONAL') return 'INFORMATIONAL';
  if (status === 'NOT_TESTED') return 'NOT_TESTED';
  if (status === 'FALSE_POSITIVE') return 'FALSE_POSITIVE';
  return 'POTENTIAL';
}

export function Phase6VerificationLabel({ status }: { status?: string | null }) {
  const effective = normalizeToPhase6Status(status);
  return (
    <span className={`text-[11px] font-mono font-semibold whitespace-nowrap ${PHASE6_STATUS_COLORS[effective]}`}>
      {effective.replace(/_/g, ' ')}
    </span>
  );
}

const FINDING_KIND_LABELS: Record<FindingKind, { label: string; color: string }> = {
  verified_vulnerability: { label: 'Verified vulnerability', color: 'text-emerald-300' },
  manually_verified_vulnerability: { label: 'Manually verified', color: 'text-cyan-300' },
  potential_vulnerability: { label: 'Potential vulnerability', color: 'text-amber-300' },
  scanner_observation: { label: 'Scanner observation', color: 'text-slate-300' },
  ai_hypothesis: { label: 'AI hypothesis', color: 'text-indigo-300' },
};

export function FindingKindLabel({ kind }: { kind?: FindingKind | null }) {
  const entry = (kind && FINDING_KIND_LABELS[kind]) || FINDING_KIND_LABELS.scanner_observation;
  return (
    <span className={`text-[11px] font-mono font-medium whitespace-nowrap ${entry.color}`}>
      {entry.label}
    </span>
  );
}

export function PriorityTag({ rank }: { rank?: number | null }) {
  const p = rank && rank >= 1 && rank <= 5 ? rank : 4;
  const color =
    p === 1
      ? 'text-red-300 border-red-800/70 bg-red-950/40'
      : p === 2
        ? 'text-orange-300 border-orange-800/70 bg-orange-950/40'
        : p === 3
          ? 'text-amber-300 border-amber-800/70 bg-amber-950/40'
          : 'text-slate-300 border-slate-700 bg-slate-900/60';
  return (
    <span className={`inline-block px-1.5 py-0.5 text-[10px] font-mono font-semibold border rounded tabular-nums ${color}`}>
      P{p}
    </span>
  );
}

const CONFIDENCE_COLORS: Record<Confidence, string> = {
  VERY_HIGH: 'text-emerald-300',
  HIGH: 'text-cyan-300',
  MEDIUM: 'text-amber-300',
  LOW: 'text-slate-400',
};

export function ConfidenceLabel({ confidence }: { confidence: Confidence }) {
  return (
    <span className={`text-[11px] font-mono font-medium whitespace-nowrap ${CONFIDENCE_COLORS[confidence] || 'text-slate-400'}`}>
      {confidence.replace('_', ' ')}
    </span>
  );
}

const VERIFICATION_COLORS: Record<VerificationStatus, string> = {
  CONFIRMED: 'text-emerald-400',
  SUSPECTED: 'text-amber-300',
  OBSERVED: 'text-cyan-300',
  INFORMATIONAL: 'text-slate-400',
};

export function VerificationLabel({ status }: { status: VerificationStatus }) {
  return <span className={`text-xs font-mono font-medium ${VERIFICATION_COLORS[status]}`}>{status}</span>;
}

const REMEDIATION_COLORS: Record<RemediationStatus, string> = {
  OPEN: 'text-rose-300',
  IN_PROGRESS: 'text-amber-300',
  RESOLVED: 'text-emerald-400',
  FALSE_POSITIVE: 'text-slate-500 line-through',
};

export function RemediationLabel({ status }: { status: RemediationStatus }) {
  return (
    <span className={`text-xs font-mono font-medium ${REMEDIATION_COLORS[status]}`}>
      {status.replace('_', ' ')}
    </span>
  );
}
