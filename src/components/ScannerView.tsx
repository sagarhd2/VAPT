import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Loader2,
  CheckCircle2,
  XCircle,
  Ban,
  FileDown,
  ArrowRight,
  Sparkles,
  Network,
  Layers,
  ShieldCheck,
  Clock,
  SlidersHorizontal,
  RotateCcw,
  RefreshCw,
} from 'lucide-react';
import { apiRequest, downloadAuthorizedFile, recoverScan } from '../api';
import type {
  DirectoryDiscoveryEntry,
  Finding,
  FindingCorrelation,
  LlmAnalysisRecord,
  ProjectRecord,
  Scan,
  ScanAssetRecord,
  ScanCoverageRecord,
  ScanIntensity,
  ScanModuleResult,
  ScanProgress,
  ScanStageRecord,
  ScannerExecutionLog,
  ServiceIdentification,
  SubdomainObservation,
  Target,
  TargetInputType,
  TechnologyObservation,
  WebReconEndpoint,
} from '../types';
import { ConfirmDialog } from './ConfirmDialog';
import { OwaspView } from './OwaspView';
import { SeverityIndicator, ValidationLabel } from './SeverityTag';

interface ScannerViewProps {
  targets: Target[];
  projects: ProjectRecord[];
  recentScans: Scan[];
  preselectedTargetId: number | null;
  initialScanId?: number | null;
  canEdit: boolean;
  onScanFinished: () => Promise<void>;
  onOpenFindingsForScan: (scanId: number) => void;
}

type SelectableModuleId =
  | 'full'
  | 'network'
  | 'subdomain'
  | 'web_recon'
  | 'directory'
  | 'technology'
  | 'http'
  | 'tls'
  | 'owasp'
  | 'deep_research';

interface ScanModuleSpec {
  id: SelectableModuleId;
  label: string;
  description: string;
}

const SCAN_MODULE_OPTIONS: ScanModuleSpec[] = [
  {
    id: 'full',
    label: 'Full VAPT Assessment',
    description: 'Runs all reconnaissance, network, web, directory, technology, TLS, and OWASP 2025 engines.',
  },
  {
    id: 'network',
    label: 'Network Scan',
    description: 'Host availability probes, TCP connect port scanning, service & banner identification.',
  },
  {
    id: 'subdomain',
    label: 'Subdomain Discovery',
    description: 'Certificate transparency & safe DNS enumeration within target domain scope.',
  },
  {
    id: 'web_recon',
    label: 'Endpoint Discovery',
    description: 'Same-origin HTML link crawler, form parser, and JavaScript API route extraction.',
  },
  {
    id: 'directory',
    label: 'Directory Discovery',
    description: 'Rate-limited wordlist probing with wildcard-duplicate filtering.',
  },
  {
    id: 'technology',
    label: 'Technology Detection',
    description: 'Server header, meta tag, cookie, and DOM stack fingerprinting.',
  },
  {
    id: 'http',
    label: 'HTTP Security Analysis',
    description: 'CSP, HSTS, frame options, cookie flags, CORS, and HTTP redirect security checks.',
  },
  {
    id: 'tls',
    label: 'SSL/TLS Assessment',
    description: 'TLS handshake, protocol version, cipher suite, and certificate chain validation.',
  },
  {
    id: 'owasp',
    label: 'OWASP Vulnerability Assessment',
    description: 'Controlled evidence-based SQLi, XSS, Access Control, Auth, and Misconfig testing.',
  },
  {
    id: 'deep_research',
    label: 'AI Deep Vulnerability Analysis',
    description: 'Correlates scan evidence with Phase 4 root-cause and advisory verification.',
  },
];

const INDIVIDUAL_MODULE_IDS: SelectableModuleId[] = [
  'network',
  'subdomain',
  'web_recon',
  'directory',
  'technology',
  'http',
  'tls',
  'owasp',
  'deep_research',
];

const TARGET_TYPE_OPTIONS: Array<{
  id: TargetInputType;
  label: string;
  placeholder: string;
  hint: string;
}> = [
  {
    id: 'url',
    label: 'URL',
    placeholder: 'https://app.internal.local or http://127.0.0.1:3000/lab',
    hint: 'Enter a full HTTP or HTTPS base URL without whitespace or embedded credentials.',
  },
  {
    id: 'domain',
    label: 'Domain',
    placeholder: 'localhost or staging.example.internal',
    hint: 'Enter a hostname or domain name without http:// or URL paths (optional :port allowed).',
  },
  {
    id: 'ip',
    label: 'IP Address',
    placeholder: '127.0.0.1',
    hint: 'Enter an authorized IPv4 or IPv6 address (link-local/metadata ranges are blocked).',
  },
  {
    id: 'local_lab',
    label: 'Local Lab Target',
    placeholder: 'http://127.0.0.1:3000/lab',
    hint: 'Assesses the built-in isolated vulnerable practice lab running on local loopback.',
  },
];

type ResultTab = 'findings' | 'timeline' | 'assets' | 'correlations' | 'ports' | 'http' | 'tls' | 'tech' | 'dirs';

function validateTargetClientSide(rawInput: string, targetType: TargetInputType): string | null {
  const trimmed = rawInput.trim();
  if (!trimmed) return 'Target input is required.';
  if (trimmed.length > 512) return 'Target input cannot exceed 512 characters.';
  if (/[\s<>'"`;|$]/.test(trimmed)) return 'Target contains disallowed whitespace or control characters.';

  if (targetType === 'ip') {
    const ipv4 = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)(\.(25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/;
    const ipv6 = /^[0-9a-fA-F:]+$/;
    if (!ipv4.test(trimmed) && !(trimmed.includes(':') && ipv6.test(trimmed))) {
      return 'Invalid IP Address: enter a valid IPv4 or IPv6 address without http:// or path.';
    }
    if (trimmed.startsWith('169.254.') || trimmed.startsWith('0.')) {
      return 'Restricted metadata or unspecified IP range is blocked by SSRF policy.';
    }
    return null;
  }

  if (targetType === 'domain') {
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      return 'Domain input must not include http:// or https:// (switch Target Type to URL).';
    }
    if (trimmed.includes('/')) {
      return 'Domain input must not include URL paths (switch Target Type to URL).';
    }
    const ipv4 = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)(\.(25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/;
    if (ipv4.test(trimmed)) {
      return 'IP address supplied under Domain mode (switch Target Type to IP Address).';
    }
    const [host, port, ...extra] = trimmed.split(':');
    if (extra.length > 0) return 'Invalid domain:port format.';
    if (port !== undefined && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
      return 'Port must be between 1 and 65535.';
    }
    const domainRe = /^(localhost|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$/;
    if (!domainRe.test(host)) {
      return 'Enter a valid domain name (e.g., localhost or app.internal.local).';
    }
    return null;
  }

  if (targetType === 'url') {
    if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
      return 'URL must start with http:// or https://.';
    }
    try {
      const u = new URL(trimmed);
      if (u.username || u.password) return 'Embedded credentials in URL are prohibited.';
      if (u.hostname === '169.254.169.254' || u.hostname === 'metadata.google.internal') {
        return 'Cloud metadata endpoints are blocked by SSRF policy.';
      }
      return null;
    } catch {
      return 'Enter a valid HTTP or HTTPS URL.';
    }
  }

  // local_lab
  try {
    const candidate = trimmed.startsWith('http://') || trimmed.startsWith('https://') ? trimmed : `http://${trimmed}`;
    const u = new URL(candidate);
    const h = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (h !== '127.0.0.1' && h !== 'localhost' && h !== '::1') {
      return 'Local Lab Target must point to local loopback (127.0.0.1 or localhost).';
    }
    return null;
  } catch {
    return 'Enter a valid Local Lab target URL (e.g., http://127.0.0.1:3000/lab).';
  }
}

function formatStageStatusLabel(status: ScanStageRecord['status']): string {
  switch (status) {
    case 'pending':
      return 'Queued';
    case 'running':
      return 'Running';
    case 'completed':
      return 'Completed';
    case 'failed':
      return 'Failed';
    case 'timeout':
      return 'Timed Out';
    case 'interrupted':
      return 'Interrupted';
    case 'skipped':
      return 'Skipped';
    case 'cancelled':
      return 'Cancelled';
    default:
      return status;
  }
}

export function ScannerView({
  targets,
  projects,
  recentScans,
  preselectedTargetId,
  initialScanId,
  canEdit,
  onScanFinished,
  onOpenFindingsForScan,
}: ScannerViewProps) {
  const labTarget = useMemo(
    () => targets.find((t) => t.environment === 'lab') || targets[0] || null,
    [targets]
  );

  // Section 1: Project Details
  const [projectName, setProjectName] = useState('My Web Security Project');
  const [scanName, setScanName] = useState('Initial Security Assessment');
  const [description, setDescription] = useState('');

  // Section 2: Target Configuration
  const [targetType, setTargetType] = useState<TargetInputType>('local_lab');
  const [targetInput, setTargetInput] = useState<string>(labTarget?.base_url || 'http://127.0.0.1:3000/lab');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(true);
  const [authorizationNote, setAuthorizationNote] = useState(
    'Authorized local ethical hacking lab assessment.'
  );

  // Section 3: Scan Modules
  const [selectedModules, setSelectedModules] = useState<SelectableModuleId[]>(['full']);

  // Section 4: Advanced Settings
  const [intensity, setIntensity] = useState<ScanIntensity>('standard');
  const [maxDurationSec, setMaxDurationSec] = useState('300');
  const [rateLimitRps, setRateLimitRps] = useState('5');
  const [concurrentLimit, setConcurrentLimit] = useState('2');
  const [followRedirects, setFollowRedirects] = useState(false);
  const [aiAnalysisEnabled, setAiAnalysisEnabled] = useState(true);
  const [reportEnabled, setReportEnabled] = useState(true);

  // View & Live Scan Monitor state
  const [consoleMode, setConsoleMode] = useState<'pipeline' | 'owasp'>('pipeline');
  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [stages, setStages] = useState<ScanStageRecord[]>([]);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [scanCoverage, setScanCoverage] = useState<ScanCoverageRecord | null>(null);
  const [scanFindings, setScanFindings] = useState<Finding[]>([]);
  const [moduleResults, setModuleResults] = useState<ScanModuleResult[]>([]);
  const [executionLogs, setExecutionLogs] = useState<ScannerExecutionLog[]>([]);
  const [assets, setAssets] = useState<ScanAssetRecord[]>([]);
  const [llmAnalyses, setLlmAnalyses] = useState<LlmAnalysisRecord[]>([]);
  const [correlations, setCorrelations] = useState<FindingCorrelation[]>([]);
  const [resultTab, setResultTab] = useState<ResultTab>('timeline');
  const [error, setError] = useState<string | null>(null);
  const [launching, setLaunching] = useState(false);
  const [runningAi, setRunningAi] = useState(false);
  const [cancelDialogOpen, setCancelDialogOpen] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [pollWarning, setPollWarning] = useState<string | null>(null);

  const onScanFinishedRef = useRef(onScanFinished);
  useEffect(() => {
    onScanFinishedRef.current = onScanFinished;
  }, [onScanFinished]);

  const activeScanIdRef = useRef<number | null>(null);
  useEffect(() => {
    activeScanIdRef.current = activeScan?.id ?? null;
  }, [activeScan?.id]);

  // Sync preselected allowlisted target from Overview/Settings
  useEffect(() => {
    if (preselectedTargetId) {
      const found = targets.find((t) => t.id === preselectedTargetId);
      if (found) {
        setTargetType(found.environment === 'lab' ? 'local_lab' : found.target_type);
        setTargetInput(found.environment === 'lab' ? found.base_url : found.target_input);
        setAuthorizedConfirmed(found.authorized === 1);
        setAuthorizationNote(found.authorization_note || '');
      }
    }
  }, [preselectedTargetId, targets]);

  const loadScanResults = useCallback(async (scanId: number) => {
    try {
      const [res, covRes] = await Promise.all([
        apiRequest<{
          scan: Scan;
          findings: Finding[];
          moduleResults: ScanModuleResult[];
          executionLogs?: ScannerExecutionLog[];
          assets?: ScanAssetRecord[];
          llmAnalyses?: LlmAnalysisRecord[];
          correlations?: FindingCorrelation[];
          stages?: ScanStageRecord[];
          progress: ScanProgress | null;
        }>(`/api/scans/${scanId}/results`),
        apiRequest<{ coverage: ScanCoverageRecord | null }>(`/api/scans/${scanId}/coverage`).catch(() => ({
          coverage: null,
        })),
      ]);
      // Drop stale response if operator already switched to another scan
      if (activeScanIdRef.current !== null && activeScanIdRef.current !== scanId) {
        return;
      }
      activeScanIdRef.current = res.scan.id;
      setActiveScan(res.scan);
      setScanCoverage(covRes.coverage);
      setScanFindings(res.findings || []);
      setModuleResults(res.moduleResults || []);
      setExecutionLogs(res.executionLogs || []);
      setAssets(res.assets || []);
      setLlmAnalyses(res.llmAnalyses || []);
      setCorrelations(res.correlations || []);
      setStages(res.stages || []);
      setProgress(res.progress || null);
      setPollWarning(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load results for scan #${scanId}`);
    }
  }, []);

  // Load initial scan if navigated from Scan History -> Monitor
  useEffect(() => {
    if (initialScanId) {
      setConsoleMode('pipeline');
      activeScanIdRef.current = initialScanId;
      void loadScanResults(initialScanId);
    }
  }, [initialScanId, loadScanResults]);

  const activeScanId = activeScan?.id ?? null;
  const activeScanStatus = activeScan?.status ?? null;

  // Live poll keyed strictly on scan ID + status so callback identity or tick updates never thrash timers
  useEffect(() => {
    if (!activeScanId || (activeScanStatus !== 'running' && activeScanStatus !== 'queued')) {
      return;
    }

    let cancelled = false;
    let inFlight = false;
    let consecutiveErrors = 0;

    const pollOnce = async () => {
      if (cancelled || inFlight || activeScanIdRef.current !== activeScanId) {
        return;
      }
      inFlight = true;
      try {
        const timelineRes = await apiRequest<{
          scan: Scan;
          executionLogs: ScannerExecutionLog[];
          assets: ScanAssetRecord[];
          stages?: ScanStageRecord[];
          progress: ScanProgress | null;
        }>(`/api/scans/${activeScanId}/timeline`);

        if (cancelled || activeScanIdRef.current !== activeScanId) {
          return;
        }

        consecutiveErrors = 0;
        setPollWarning(null);
        setActiveScan(timelineRes.scan);
        setProgress(timelineRes.progress || null);
        setExecutionLogs(timelineRes.executionLogs || []);
        setAssets(timelineRes.assets || []);
        if (timelineRes.stages) {
          setStages(timelineRes.stages);
        }

        if (
          timelineRes.scan.status === 'completed' ||
          timelineRes.scan.status === 'failed' ||
          timelineRes.scan.status === 'cancelled'
        ) {
          clearInterval(timer);
          await loadScanResults(activeScanId);
          if (!cancelled) {
            try {
              await onScanFinishedRef.current();
            } catch {
              // Workspace refresh errors are surfaced by parent state without breaking active scan details
            }
          }
        }
      } catch (err) {
        if (cancelled) return;
        consecutiveErrors += 1;
        const msg = err instanceof Error ? err.message : 'Temporary connection issue';
        if (consecutiveErrors < 5) {
          setPollWarning(`Live status update delayed (${msg}) — retrying automatically (${consecutiveErrors}/4)...`);
        } else {
          clearInterval(timer);
          setPollWarning(null);
          setError(`Lost connection to live scan stream after retries (${msg}). Click "Inspect existing scan" or Refresh to reload status.`);
        }
      } finally {
        inFlight = false;
      }
    };

    const timer = setInterval(() => {
      void pollOnce();
    }, 750);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [activeScanId, activeScanStatus, loadScanResults]);

  const targetValidationError = useMemo(
    () => validateTargetClientSide(targetInput, targetType),
    [targetInput, targetType]
  );

  const matchedAllowlistTarget = useMemo(() => {
    const clean = targetInput.trim().toLowerCase();
    if (!clean) return null;
    return (
      targets.find(
        (t) =>
          t.base_url.toLowerCase() === clean ||
          t.target_input.toLowerCase() === clean ||
          t.normalized_host.toLowerCase() === clean
      ) || null
    );
  }, [targets, targetInput]);

  const projectError = useMemo(() => {
    const p = projectName.trim();
    if (p.length < 2) return 'Project Name must be at least 2 characters.';
    if (p.length > 100) return 'Project Name cannot exceed 100 characters.';
    return null;
  }, [projectName]);

  const scanNameError = useMemo(() => {
    const s = scanName.trim();
    if (s.length < 2) return 'Scan Name must be at least 2 characters.';
    if (s.length > 120) return 'Scan Name cannot exceed 120 characters.';
    return null;
  }, [scanName]);

  const settingsError = useMemo(() => {
    const dur = Number(maxDurationSec);
    if (!Number.isFinite(dur) || dur < 30 || dur > 3600) {
      return 'Maximum scan duration must be between 30 and 3600 seconds.';
    }
    const rps = Number(rateLimitRps);
    if (!Number.isFinite(rps) || rps < 1 || rps > 20) {
      return 'Request rate limit must be between 1 and 20 req/sec.';
    }
    const conc = Number(concurrentLimit);
    if (!Number.isInteger(conc) || conc < 1 || conc > 3) {
      return 'Concurrent task limit must be an integer between 1 and 3.';
    }
    return null;
  }, [maxDurationSec, rateLimitRps, concurrentLimit]);

  const needsAuthConfirmation = !matchedAllowlistTarget || !matchedAllowlistTarget.authorized;
  const authBlocked = Boolean(matchedAllowlistTarget && !matchedAllowlistTarget.authorized);

  const handleTargetTypeChange = (nextType: TargetInputType) => {
    setTargetType(nextType);
    setError(null);
    if (nextType === 'local_lab') {
      const labUrl = labTarget?.base_url || 'http://127.0.0.1:3000/lab';
      setTargetInput(labUrl);
      setAuthorizedConfirmed(true);
      setAuthorizationNote(labTarget?.authorization_note || 'Built-in isolated practice lab target.');
    } else if (targetType === 'local_lab') {
      setTargetInput('');
      setAuthorizedConfirmed(false);
    }
  };

  const toggleModule = (modId: SelectableModuleId) => {
    setSelectedModules((prev) => {
      if (modId === 'full') {
        if (prev.includes('full')) {
          return prev.filter((m) => m !== 'full');
        }
        return prev.includes('deep_research') ? ['full', 'deep_research'] : ['full'];
      }
      const next = prev.includes(modId) ? prev.filter((m) => m !== modId) : [...prev, modId];
      // Selecting an individual scanner other than deep_research while 'full' is on switches to granular selection
      if (modId !== 'deep_research' && next.includes('full')) {
        return next.filter((m) => m !== 'full');
      }
      return next;
    });
  };

  const handleSelectAllModules = () => {
    setSelectedModules(['full', ...INDIVIDUAL_MODULE_IDS]);
  };

  const handleClearModules = () => {
    setSelectedModules([]);
  };

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (launching) return;

    if (projectError) {
      setError(projectError);
      return;
    }
    if (scanNameError) {
      setError(scanNameError);
      return;
    }
    if (targetValidationError) {
      setError(targetValidationError);
      return;
    }
    if (authBlocked) {
      setError('This target is marked unauthorized in the security allowlist.');
      return;
    }
    if (needsAuthConfirmation && !authorizedConfirmed) {
      setError('Confirm explicit authorization scope before starting a scan against a new target.');
      return;
    }
    if (selectedModules.length === 0) {
      setError('Select at least one scan module.');
      return;
    }
    if (settingsError) {
      setError(settingsError);
      return;
    }

    setError(null);
    setLaunching(true);

    try {
      const payload = {
        project_name: projectName.trim(),
        scan_name: scanName.trim(),
        description: description.trim() || undefined,
        target_type: targetType,
        target: targetInput.trim(),
        authorized: matchedAllowlistTarget?.authorized === 1 ? true : authorizedConfirmed,
        authorization_note: authorizationNote.trim() || undefined,
        selected_modules: selectedModules,
        ai_analysis_enabled: aiAnalysisEnabled,
        report_enabled: reportEnabled,
        scan_settings: {
          intensity,
          max_duration_sec: Number(maxDurationSec),
          rate_limit_rps: Number(rateLimitRps),
          concurrent_limit: Number(concurrentLimit),
          follow_redirects: followRedirects,
          ai_analysis_enabled: aiAnalysisEnabled,
          report_enabled: reportEnabled,
        },
      };

      const res = await apiRequest<{ scan: Scan; stages?: ScanStageRecord[] }>('/api/scans', {
        method: 'POST',
        body: JSON.stringify(payload),
      });

      setScanFindings([]);
      setModuleResults([]);
      setExecutionLogs([]);
      setAssets([]);
      setLlmAnalyses([]);
      setCorrelations([]);
      setScanCoverage(null);
      setProgress(null);
      setPollWarning(null);
      activeScanIdRef.current = res.scan.id;
      setStages(res.stages || []);
      setActiveScan(res.scan);
      setResultTab('timeline');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start scan');
    } finally {
      setLaunching(false);
    }
  };

  const handleConfirmCancelScan = async () => {
    if (!activeScan) return;
    setCancelling(true);
    setError(null);
    try {
      const res = await apiRequest<{ scan: Scan; stages?: ScanStageRecord[] }>(
        `/api/scans/${activeScan.id}/cancel`,
        { method: 'POST' }
      );
      setActiveScan(res.scan);
      if (res.stages) setStages(res.stages);
      setCancelDialogOpen(false);
      await onScanFinishedRef.current();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel scan');
    } finally {
      setCancelling(false);
    }
  };

  const handleRecoverActiveScan = async () => {
    if (!activeScan) return;
    setRecovering(true);
    setError(null);
    try {
      const res = await recoverScan(activeScan.id);
      if (res.stages) setStages(res.stages);
      activeScanIdRef.current = res.scan.id;
      setActiveScan(res.scan);
      if (!res.recovered) {
        await loadScanResults(res.scan.id);
        await onScanFinishedRef.current();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to recover scan');
    } finally {
      setRecovering(false);
    }
  };

  const handleTriggerMultiAgentAi = async () => {
    if (!activeScan) return;
    setRunningAi(true);
    setError(null);
    try {
      const res = await apiRequest<{
        llmStatus: string;
        llmAnalyses: LlmAnalysisRecord[];
        correlations: FindingCorrelation[];
      }>(`/api/scans/${activeScan.id}/analyze`, { method: 'POST' });
      setLlmAnalyses(res.llmAnalyses || []);
      setCorrelations(res.correlations || []);
      await loadScanResults(activeScan.id);
      await onScanFinishedRef.current();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Multi-agent AI analysis failed');
    } finally {
      setRunningAi(false);
    }
  };

  const portMod = useMemo(() => moduleResults.find((m) => m.module_name === 'TCP_PORT_SCAN'), [moduleResults]);
  const httpMod = useMemo(() => moduleResults.find((m) => m.module_name === 'HTTP_SECURITY'), [moduleResults]);
  const tlsMod = useMemo(() => moduleResults.find((m) => m.module_name === 'SSL_TLS_ANALYSIS'), [moduleResults]);
  const techMod = useMemo(() => moduleResults.find((m) => m.module_name === 'TECHNOLOGY_DETECTION'), [moduleResults]);
  const dirMod = useMemo(() => moduleResults.find((m) => m.module_name === 'SAFE_DIRECTORY_DISCOVERY'), [moduleResults]);
  const subMod = useMemo(() => moduleResults.find((m) => m.module_name === 'SUBDOMAIN_RECON'), [moduleResults]);
  const webReconMod = useMemo(() => moduleResults.find((m) => m.module_name === 'WEB_RECON'), [moduleResults]);

  const portServices = (portMod?.metadata?.services as ServiceIdentification[]) || [];
  const technologies = (techMod?.metadata?.technologies as TechnologyObservation[]) || [];
  const dirEntries = (dirMod?.metadata?.entries as DirectoryDiscoveryEntry[]) || [];
  const subdomains = (subMod?.metadata?.subdomains as SubdomainObservation[]) || [];
  const webEndpoints = (webReconMod?.metadata?.endpoints as WebReconEndpoint[]) || [];

  const activeTargetTypeMeta = TARGET_TYPE_OPTIONS.find((t) => t.id === targetType)!;
  const selectedModuleLabels = selectedModules
    .map((id) => SCAN_MODULE_OPTIONS.find((m) => m.id === id)?.label || id)
    .join(', ');

  return (
    <div className="space-y-6">
      <ConfirmDialog
        open={cancelDialogOpen}
        title={`Cancel Scan #${activeScan?.id ?? ''}?`}
        message="This immediately stops remaining scanner stages and marks the scan as Cancelled. Evidence collected so far remains preserved in Scan History."
        confirmLabel="Confirm Cancellation"
        destructive
        busy={cancelling}
        onConfirm={() => void handleConfirmCancelScan()}
        onCancel={() => setCancelDialogOpen(false)}
      />

      {/* Mode Switcher & Recent Scan Loader */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setConsoleMode('pipeline')}
            className={`px-4 py-2 rounded text-xs font-medium cursor-pointer whitespace-nowrap transition-colors ${
              consoleMode === 'pipeline'
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
            }`}
          >
            New Scan Configuration &amp; Monitor
          </button>
          <button
            type="button"
            onClick={() => setConsoleMode('owasp')}
            className={`px-4 py-2 rounded text-xs font-medium cursor-pointer whitespace-nowrap transition-colors ${
              consoleMode === 'owasp'
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                : 'bg-[#0D1424] text-slate-400 border border-slate-800 hover:text-slate-200'
            }`}
          >
            OWASP Top 10:2025 Matrix &amp; Auth Context
          </button>
        </div>

        <div className="flex items-center gap-2">
          {activeScan && (
            <button
              type="button"
              onClick={() => {
                activeScanIdRef.current = null;
                setActiveScan(null);
                setError(null);
                setPollWarning(null);
              }}
              className="px-3 py-1.5 bg-[#0D1424] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Configure New Scan</span>
            </button>
          )}
          {recentScans.length > 0 && (
            <select
              aria-label="Inspect past or running scan"
              value={activeScan?.id || ''}
              onChange={(e) => {
                const id = Number(e.target.value);
                if (id) {
                  setConsoleMode('pipeline');
                  setError(null);
                  setPollWarning(null);
                  activeScanIdRef.current = id;
                  void loadScanResults(id);
                } else {
                  activeScanIdRef.current = null;
                  setActiveScan(null);
                }
              }}
              className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono max-w-xs"
            >
              <option value="">Inspect existing scan...</option>
              {recentScans.slice(0, 15).map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} · {s.scan_name || s.scan_profile.toUpperCase()} · {s.target_name} ({s.status})
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {consoleMode === 'owasp' ? (
        <OwaspView
          targets={targets}
          recentScans={recentScans}
          canEdit={canEdit}
          onScanFinished={onScanFinished}
        />
      ) : (
        <>
          {error && (
            <div className="px-4 py-3 bg-red-950/50 border border-red-800/70 rounded text-xs text-red-200">
              {error}
            </div>
          )}

          {/* NEW SCAN CONFIGURATION WORKFLOW */}
          {!activeScan && (
            <>
              {!canEdit ? (
                <div className="p-6 bg-[#0D1424] border border-slate-800 rounded-md text-xs text-slate-400">
                  Your account role is <span className="font-mono text-slate-200">viewer</span>. Only analysts and
                  administrators can configure and launch security scans.
                </div>
              ) : (
                <form onSubmit={handleStartScan} className="space-y-6">
                  {/* SECTION 1: Project Details */}
                  <section className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-100">
                          01. Project Details
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Organize multiple assessments under a named project and identifiable scan label.
                        </p>
                      </div>
                      {projects.length > 0 && (
                        <div className="flex items-center gap-2">
                          <span className="text-xs text-slate-400">Existing Project:</span>
                          <select
                            aria-label="Choose existing project"
                            value={
                              projects.some((p) => p.name.toLowerCase() === projectName.trim().toLowerCase())
                                ? projectName.trim()
                                : ''
                            }
                            onChange={(e) => {
                              if (e.target.value) setProjectName(e.target.value);
                            }}
                            className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200"
                          >
                            <option value="">Create or enter project...</option>
                            {projects.map((p) => (
                              <option key={p.id} value={p.name}>
                                {p.name} ({p.scan_count ?? 0} scans)
                              </option>
                            ))}
                          </select>
                        </div>
                      )}
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label htmlFor="project-name-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                          Project Name
                        </label>
                        <input
                          id="project-name-input"
                          type="text"
                          value={projectName}
                          onChange={(e) => setProjectName(e.target.value)}
                          placeholder="My Web Security Project"
                          maxLength={100}
                          required
                          className="w-full px-3.5 py-2.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
                        />
                        {projectError && <p className="text-[11px] text-amber-300 mt-1">{projectError}</p>}
                      </div>

                      <div>
                        <label htmlFor="scan-name-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                          Scan Name
                        </label>
                        <input
                          id="scan-name-input"
                          type="text"
                          value={scanName}
                          onChange={(e) => setScanName(e.target.value)}
                          placeholder="Initial Security Assessment"
                          maxLength={120}
                          required
                          className="w-full px-3.5 py-2.5 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-sm text-slate-100"
                        />
                        {scanNameError && <p className="text-[11px] text-amber-300 mt-1">{scanNameError}</p>}
                      </div>
                    </div>

                    <div>
                      <label htmlFor="scan-description-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                        Description (Optional)
                      </label>
                      <textarea
                        id="scan-description-input"
                        rows={2}
                        value={description}
                        onChange={(e) => setDescription(e.target.value)}
                        placeholder="Scope context, release milestone, or specific security concerns to inspect..."
                        maxLength={1000}
                        className="w-full px-3.5 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-100"
                      />
                    </div>
                  </section>

                  {/* SECTION 2: Target Configuration */}
                  <section className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-100">
                          02. Target Configuration
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Choose the target classification and specify the authorized IP, domain, URL, or Local Practice Lab.
                        </p>
                      </div>
                      {targets.length > 0 && (
                        <select
                          aria-label="Load from authorized allowlist"
                          value=""
                          onChange={(e) => {
                            const tid = Number(e.target.value);
                            const found = targets.find((t) => t.id === tid);
                            if (found) {
                              setTargetType(found.environment === 'lab' ? 'local_lab' : found.target_type);
                              setTargetInput(found.environment === 'lab' ? found.base_url : found.target_input);
                              setAuthorizedConfirmed(found.authorized === 1);
                              setAuthorizationNote(found.authorization_note || '');
                            }
                          }}
                          className="px-2.5 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-200 font-mono"
                        >
                          <option value="">Quick-fill from allowlist...</option>
                          {targets.map((t) => (
                            <option key={t.id} value={t.id}>
                              {t.name} ({t.base_url})
                            </option>
                          ))}
                        </select>
                      )}
                    </div>

                    <div>
                      <span className="block text-xs font-medium text-slate-300 mb-2">Target Type</span>
                      <div className="inline-flex flex-wrap gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                        {TARGET_TYPE_OPTIONS.map((opt) => {
                          const active = targetType === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              onClick={() => handleTargetTypeChange(opt.id)}
                              className={`px-3.5 py-2 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                                active
                                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                                  : 'text-slate-400 hover:text-slate-100'
                              }`}
                            >
                              {opt.label}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div>
                      <label htmlFor="target-input-field" className="block text-xs font-medium text-slate-300 mb-1.5">
                        Target Input ({activeTargetTypeMeta.label})
                      </label>
                      <input
                        id="target-input-field"
                        type="text"
                        value={targetInput}
                        onChange={(e) => setTargetInput(e.target.value)}
                        placeholder={activeTargetTypeMeta.placeholder}
                        required
                        className="w-full px-4 py-3 bg-[#070B14] border border-slate-700 focus:border-cyan-500 focus:outline-none rounded text-base font-mono text-slate-100"
                      />
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                        {targetValidationError ? (
                          <span className="text-red-400">{targetValidationError}</span>
                        ) : (
                          <span className="text-slate-400">{activeTargetTypeMeta.hint}</span>
                        )}
                        {matchedAllowlistTarget && (
                          <span
                            className={`font-mono ${
                              matchedAllowlistTarget.authorized ? 'text-emerald-400' : 'text-red-400'
                            }`}
                          >
                            {matchedAllowlistTarget.authorized
                              ? `Allowlisted (#${matchedAllowlistTarget.id})`
                              : 'Marked Unauthorized'}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Explicit Authorization Scope Confirmation */}
                    <div className="pt-3 border-t border-slate-800/80 space-y-3">
                      <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={authorizedConfirmed}
                          onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                          className="mt-0.5 rounded border-slate-700 bg-[#070B14] text-cyan-500"
                        />
                        <span>
                          I confirm explicit written authorization to assess{' '}
                          <span className="font-mono text-cyan-300">{targetInput.trim() || 'this target'}</span> within
                          approved non-destructive assessment scope.
                        </span>
                      </label>

                      <div>
                        <label htmlFor="auth-scope-note" className="block text-[11px] text-slate-400 mb-1">
                          Authorization Scope / Owner Justification Note
                        </label>
                        <input
                          id="auth-scope-note"
                          type="text"
                          value={authorizationNote}
                          onChange={(e) => setAuthorizationNote(e.target.value)}
                          placeholder="e.g., Authorized internal lab environment owned by Security Engineering"
                          className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded text-xs text-slate-200"
                        />
                      </div>
                    </div>
                  </section>

                  {/* SECTION 3: Scan Modules */}
                  <section className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-100">
                          03. Scan Modules
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Choose Full VAPT Assessment or select individual evidence-based security modules.
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={handleSelectAllModules}
                          className="px-3 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 cursor-pointer whitespace-nowrap"
                        >
                          Select All
                        </button>
                        <button
                          type="button"
                          onClick={handleClearModules}
                          className="px-3 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-400 hover:text-slate-200 cursor-pointer whitespace-nowrap"
                        >
                          Clear Selection
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                      {SCAN_MODULE_OPTIONS.map((mod) => {
                        const checked = selectedModules.includes(mod.id);
                        return (
                          <label
                            key={mod.id}
                            className={`flex items-start gap-3 p-3.5 rounded-md border transition-colors cursor-pointer ${
                              checked
                                ? 'bg-cyan-950/25 border-cyan-500/60 text-slate-100'
                                : 'bg-[#070B14] border-slate-800 hover:border-slate-700 text-slate-300'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleModule(mod.id)}
                              className="mt-0.5 rounded border-slate-700 bg-[#0D1424] text-cyan-500"
                            />
                            <div className="min-w-0">
                              <div className="text-xs font-semibold text-slate-100">{mod.label}</div>
                              <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                                {mod.description}
                              </div>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                    {selectedModules.length === 0 && (
                      <p className="text-xs text-amber-300">Select at least one scan module to continue.</p>
                    )}
                  </section>

                  {/* SECTION 4: Advanced Settings */}
                  <section className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-5">
                    <div className="flex items-center gap-2 pb-3 border-b border-slate-800/80">
                      <SlidersHorizontal className="w-4 h-4 text-cyan-400" />
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-100">
                          04. Advanced Settings
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Safe rate-limiting, concurrency, duration bounds, AI correlation, and reporting preferences.
                        </p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                      <div>
                        <span className="block text-xs font-medium text-slate-300 mb-1.5">Scan Intensity</span>
                        <div className="grid grid-cols-3 gap-1 p-1 bg-[#070B14] border border-slate-800 rounded">
                          {(['conservative', 'standard', 'comprehensive'] as ScanIntensity[]).map((level) => (
                            <button
                              key={level}
                              type="button"
                              onClick={() => setIntensity(level)}
                              className={`py-1.5 px-2 text-[11px] font-medium rounded capitalize transition-colors cursor-pointer whitespace-nowrap ${
                                intensity === level
                                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
                              }`}
                            >
                              {level}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <label htmlFor="max-duration-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                          Max Duration (sec, 30–3600)
                        </label>
                        <input
                          id="max-duration-input"
                          type="number"
                          min={30}
                          max={3600}
                          value={maxDurationSec}
                          onChange={(e) => setMaxDurationSec(e.target.value)}
                          className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs font-mono tabular-nums text-slate-100"
                        />
                      </div>

                      <div>
                        <label htmlFor="rate-limit-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                          Request Rate Limit (req/s, 1–20)
                        </label>
                        <input
                          id="rate-limit-input"
                          type="number"
                          min={1}
                          max={20}
                          value={rateLimitRps}
                          onChange={(e) => setRateLimitRps(e.target.value)}
                          className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs font-mono tabular-nums text-slate-100"
                        />
                      </div>

                      <div>
                        <label htmlFor="concurrent-limit-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                          Concurrent Tasks (max 3)
                        </label>
                        <input
                          id="concurrent-limit-input"
                          type="number"
                          min={1}
                          max={3}
                          value={concurrentLimit}
                          onChange={(e) => setConcurrentLimit(e.target.value)}
                          className="w-full px-3 py-2 bg-[#070B14] border border-slate-800 rounded text-xs font-mono tabular-nums text-slate-100"
                        />
                      </div>
                    </div>

                    {settingsError && <p className="text-xs text-red-400">{settingsError}</p>}

                    <div className="flex flex-wrap items-center gap-6 pt-2 border-t border-slate-800/70 text-xs text-slate-200">
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={followRedirects}
                          onChange={(e) => setFollowRedirects(e.target.checked)}
                          className="rounded border-slate-700 bg-[#070B14] text-cyan-500"
                        />
                        <span>Follow same-host redirects</span>
                      </label>

                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={aiAnalysisEnabled}
                          onChange={(e) => setAiAnalysisEnabled(e.target.checked)}
                          className="rounded border-slate-700 bg-[#070B14] text-cyan-500"
                        />
                        <span>Enable Gemini AI analysis</span>
                      </label>

                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={reportEnabled}
                          onChange={(e) => setReportEnabled(e.target.checked)}
                          className="rounded border-slate-700 bg-[#070B14] text-cyan-500"
                        />
                        <span>Generate PDF report after completion</span>
                      </label>
                    </div>
                  </section>

                  {/* SECTION 5: Review and Start */}
                  <section className="p-6 bg-[#0D1424] border border-slate-800 rounded-md space-y-5">
                    <div className="pb-3 border-b border-slate-800/80">
                      <h2 className="font-display text-base font-semibold text-slate-100">
                        05. Review and Start
                      </h2>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Verify project metadata, target scope, selected engines, and safety limits before launching.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                      <div className="space-y-1">
                        <div className="text-slate-400">Project / Scan Name</div>
                        <div className="font-medium text-slate-100 truncate">{projectName.trim() || '—'}</div>
                        <div className="text-slate-400 truncate">{scanName.trim() || '—'}</div>
                      </div>
                      <div className="space-y-1">
                        <div className="text-slate-400">Target Scope ({activeTargetTypeMeta.label})</div>
                        <div className="font-mono text-cyan-300 truncate">{targetInput.trim() || '—'}</div>
                        <div className={authorizedConfirmed && !authBlocked ? 'text-emerald-400' : 'text-amber-300'}>
                          {authBlocked
                            ? 'Blocked (Unauthorized)'
                            : authorizedConfirmed
                              ? 'Authorized Scope Confirmed'
                              : 'Authorization Confirmation Required'}
                        </div>
                      </div>
                      <div className="space-y-1">
                        <div className="text-slate-400">Selected Modules ({selectedModules.length})</div>
                        <div className="text-slate-200 line-clamp-2">{selectedModuleLabels || 'None selected'}</div>
                      </div>
                      <div className="space-y-1">
                        <div className="text-slate-400">Execution Bounds</div>
                        <div className="font-mono tabular-nums text-slate-200 capitalize">
                          {intensity} · {rateLimitRps} req/s · max {maxDurationSec}s
                        </div>
                        <div className="text-slate-400">
                          AI: {aiAnalysisEnabled ? 'Enabled' : 'Disabled'} · PDF Report:{' '}
                          {reportEnabled ? 'Enabled' : 'Disabled'}
                        </div>
                      </div>
                    </div>

                    <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-4">
                      <div className="text-xs text-slate-400">
                        All assessments execute strictly non-destructive verification probes within authorized boundaries.
                      </div>
                      <button
                        type="submit"
                        disabled={
                          launching ||
                          Boolean(projectError || scanNameError || targetValidationError || settingsError) ||
                          selectedModules.length === 0 ||
                          authBlocked ||
                          (needsAuthConfirmation && !authorizedConfirmed)
                        }
                        className="px-6 py-3 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-45 text-slate-950 font-semibold text-sm rounded transition-colors inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
                      >
                        {launching ? (
                          <>
                            <Loader2 className="w-4 h-4 animate-spin" />
                            <span>Starting Assessment...</span>
                          </>
                        ) : (
                          <>
                            <Play className="w-4 h-4" />
                            <span>START SCAN</span>
                          </>
                        )}
                      </button>
                    </div>
                  </section>
                </form>
              )}
            </>
          )}

          {/* LIVE SCAN MONITORING & STRUCTURED RESULTS VIEW */}
          {activeScan && (
            <div className="space-y-6">
              {/* Scan Header Card */}
              <div className="p-5 bg-[#0D1424] border border-slate-800 rounded-md space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex items-start gap-3">
                    {activeScan.status === 'running' || activeScan.status === 'queued' ? (
                      <Loader2 className="w-5 h-5 text-cyan-400 animate-spin mt-0.5 shrink-0" />
                    ) : activeScan.status === 'completed' ? (
                      <CheckCircle2 className="w-5 h-5 text-emerald-400 mt-0.5 shrink-0" />
                    ) : activeScan.status === 'cancelled' ? (
                      <Ban className="w-5 h-5 text-amber-300 mt-0.5 shrink-0" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-400 mt-0.5 shrink-0" />
                    )}
                    <div>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                        <span>{activeScan.project_name || 'Standalone Assessment'}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">Scan #{activeScan.id}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono uppercase">{activeScan.scan_profile}</span>
                      </div>
                      <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                        {activeScan.scan_name || `${activeScan.target_name || 'Target'} Assessment`}
                      </h2>
                      <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-400 mt-1 tabular-nums">
                        <span className="text-cyan-300">{activeScan.target_url || activeScan.target_input_raw}</span>
                        <span aria-hidden="true">·</span>
                        <span>Started {new Date(activeScan.started_at).toLocaleString()}</span>
                        {activeScan.duration_ms !== null && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>Duration {activeScan.duration_ms} ms</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <div className="px-3 py-1.5 bg-[#070B14] border border-slate-800 rounded text-xs font-mono">
                      Status:{' '}
                      <span
                        className={
                          activeScan.status === 'completed'
                            ? 'text-emerald-400'
                            : activeScan.status === 'failed'
                              ? 'text-red-400'
                              : activeScan.status === 'cancelled'
                                ? 'text-amber-300'
                                : 'text-cyan-300'
                        }
                      >
                        {activeScan.status.toUpperCase()}
                      </span>
                    </div>

                    {(activeScan.status === 'running' || activeScan.status === 'queued') && canEdit && (
                      <button
                        type="button"
                        onClick={() => setCancelDialogOpen(true)}
                        className="px-3.5 py-1.5 bg-red-950/60 hover:bg-red-900/70 border border-red-800/80 rounded text-xs font-medium text-red-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        <span>Cancel Scan</span>
                      </button>
                    )}

                    {activeScan.status === 'failed' && canEdit && (
                      <button
                        type="button"
                        disabled={recovering}
                        onClick={() => void handleRecoverActiveScan()}
                        className="px-3.5 py-1.5 bg-amber-950/60 hover:bg-amber-900/70 border border-amber-700/80 rounded text-xs font-medium text-amber-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                      >
                        {recovering ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <RefreshCw className="w-3.5 h-3.5" />
                        )}
                        <span>Recover Incomplete Modules</span>
                      </button>
                    )}

                    {activeScan.status === 'completed' && (
                      <>
                        {canEdit && (
                          <button
                            type="button"
                            disabled={runningAi}
                            onClick={() => void handleTriggerMultiAgentAi()}
                            className="px-3 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-cyan-500/40 rounded text-xs text-cyan-300 flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
                          >
                            {runningAi ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <Sparkles className="w-3.5 h-3.5" />
                            )}
                            <span>{llmAnalyses.length > 0 ? 'Re-Run 8-Agent AI' : 'Run 8-Agent AI'}</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            void downloadAuthorizedFile(
                              activeScan.report_reference || `/api/reports/scan/${activeScan.id}/pdf`,
                              `aegisvapt-scan-${activeScan.id}.pdf`
                            ).catch((err) =>
                              setError(err instanceof Error ? err.message : 'PDF download failed')
                            )
                          }
                          className="px-3 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 rounded text-xs text-slate-200 flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                        >
                          <FileDown className="w-3.5 h-3.5" />
                          <span>17-Section PDF</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenFindingsForScan(activeScan.id)}
                          className="px-3 py-1.5 bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 rounded text-xs text-cyan-300 flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                        >
                          <span>Inspect Findings ({scanFindings.length})</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {activeScan.status === 'running' && progress && (
                  <div className="px-4 py-2.5 bg-[#070B14] border border-slate-800 rounded flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
                    <span className="text-cyan-300">Active Stage: {progress.currentStep}</span>
                    <span className="tabular-nums text-slate-400">
                      Modules completed: {progress.completedModules} / {Math.max(1, progress.totalModules)}
                    </span>
                  </div>
                )}

                {activeScan.status === 'completed' && scanCoverage && (
                  <div className="px-4 py-2.5 bg-[#070B14] border border-slate-800 rounded flex flex-wrap items-center justify-between gap-4 text-xs font-mono tabular-nums">
                    <span className="text-cyan-300">Coverage: {scanCoverage.coverage_percentage.toFixed(1)}%</span>
                    <span className="text-slate-300">
                      Outcome: {scanCoverage.assessment_outcome.replace(/_/g, ' ')}
                    </span>
                    <span className="text-slate-400">
                      Endpoints: {scanCoverage.endpoints_tested}/{scanCoverage.endpoints_discovered}
                    </span>
                    <span className="text-slate-400">
                      Checks: {scanCoverage.checks_completed} ok · {scanCoverage.checks_failed} failed ·{' '}
                      {scanCoverage.checks_skipped} skipped
                    </span>
                  </div>
                )}

                {pollWarning && (
                  <div className="p-3 bg-amber-950/30 border border-amber-800/60 rounded text-xs text-amber-200 font-mono">
                    {pollWarning}
                  </div>
                )}

                {activeScan.error_message && (
                  <div className="p-3 bg-red-950/30 border border-red-900/50 rounded text-xs text-red-300 font-mono">
                    {activeScan.error_message}
                  </div>
                )}

                {/* 10-Stage Real Lifecycle Tracker (No Fake Percentages) */}
                {stages.length > 0 && (
                  <div className="pt-2">
                    <div className="flex items-center justify-between mb-2">
                      <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Live Assessment Pipeline Stages</span>
                      </h3>
                      <span className="text-[11px] font-mono text-slate-400">
                        Real-time backend stage status (no simulated progress)
                      </span>
                    </div>
                    <div className="overflow-x-auto border border-slate-800 rounded">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 bg-[#0A101D] text-[11px] text-slate-400">
                            <th className="py-2 px-3">Stage</th>
                            <th className="py-2 px-3">Engine</th>
                            <th className="py-2 px-3">Status</th>
                            <th className="py-2 px-3 text-right">Items</th>
                            <th className="py-2 px-3 text-right">Duration</th>
                            <th className="py-2 px-3">Detail</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {stages.map((st) => (
                            <tr key={st.stage_key} className="hover:bg-[#111A2E]">
                              <td className="py-2 px-3 font-medium text-slate-100 whitespace-nowrap">{st.label}</td>
                              <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">{st.engine_name}</td>
                              <td className="py-2 px-3 font-mono whitespace-nowrap">
                                <span
                                  className={`inline-flex items-center gap-1.5 ${
                                    st.status === 'completed'
                                      ? 'text-emerald-400'
                                      : st.status === 'running'
                                        ? 'text-cyan-300'
                                        : st.status === 'failed'
                                          ? 'text-red-400'
                                          : st.status === 'timeout' || st.status === 'interrupted'
                                            ? 'text-orange-400'
                                            : st.status === 'cancelled'
                                              ? 'text-amber-300'
                                              : 'text-slate-400'
                                  }`}
                                >
                                  {st.status === 'running' && <Loader2 className="w-3 h-3 animate-spin" />}
                                  {st.status === 'pending' && <Clock className="w-3 h-3" />}
                                  <span>{formatStageStatusLabel(st.status)}</span>
                                </span>
                              </td>
                              <td className="py-2 px-3 text-right font-mono tabular-nums text-cyan-300">
                                {st.items_discovered}
                              </td>
                              <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">
                                {st.duration_ms > 0 ? `${st.duration_ms} ms` : '—'}
                              </td>
                              <td className="py-2 px-3 font-mono text-slate-400 truncate max-w-xs">
                                {st.error_message || (st.status === 'completed' ? 'Completed' : '—')}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>

              {/* Detailed Inspection Tabs */}
              <div className="bg-[#0D1424] border border-slate-800 rounded-md overflow-hidden">
                <div className="px-5 pt-3 border-b border-slate-800 flex flex-wrap gap-1">
                  {(
                    [
                      { id: 'findings', label: `Findings (${scanFindings.length})` },
                      { id: 'timeline', label: `Execution Logs (${executionLogs.length})` },
                      { id: 'assets', label: `Asset Inventory (${assets.length})` },
                      { id: 'correlations', label: `Correlations & AI (${correlations.length}/${llmAnalyses.length})` },
                      { id: 'ports', label: `Ports (${portServices.length})` },
                      { id: 'http', label: 'HTTP & TLS' },
                      { id: 'tech', label: `Tech (${technologies.length})` },
                      { id: 'dirs', label: `Directories (${dirEntries.length})` },
                    ] as Array<{ id: ResultTab; label: string }>
                  ).map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setResultTab(t.id)}
                      className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap ${
                        resultTab === t.id
                          ? 'border-cyan-400 text-cyan-300'
                          : 'border-transparent text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>

                {resultTab === 'timeline' && (
                  <div className="overflow-x-auto">
                    {executionLogs.length === 0 ? (
                      <div className="p-8 text-center text-xs text-slate-500">
                        Waiting for engine execution events...
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                            <th className="py-2.5 px-4">Engine</th>
                            <th className="py-2.5 px-4">Stage</th>
                            <th className="py-2.5 px-4">Status</th>
                            <th className="py-2.5 px-4 text-right">Attempt</th>
                            <th className="py-2.5 px-4 text-right">Items</th>
                            <th className="py-2.5 px-4 text-right">Duration</th>
                            <th className="py-2.5 px-4">Notes</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-xs">
                          {executionLogs.map((log) => (
                            <tr key={log.id} className="hover:bg-[#111A2E]">
                              <td className="py-2.5 px-4 font-mono font-semibold text-slate-100">{log.engine_name}</td>
                              <td className="py-2.5 px-4 text-slate-300">{log.stage}</td>
                              <td className="py-2.5 px-4 font-mono">
                                <span
                                  className={
                                    log.status === 'completed'
                                      ? 'text-emerald-400'
                                      : log.status === 'running' || log.status === 'retrying'
                                        ? 'text-cyan-400'
                                        : log.status === 'skipped' || log.status === 'cancelled'
                                          ? 'text-amber-300'
                                          : 'text-red-400'
                                  }
                                >
                                  {log.status.toUpperCase()}
                                </span>
                              </td>
                              <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">{log.attempt}</td>
                              <td className="py-2.5 px-4 text-right font-mono tabular-nums text-cyan-300">
                                {log.items_discovered}
                              </td>
                              <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                                {log.duration_ms} ms
                              </td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 max-w-xs truncate">
                                {log.error_message || 'Executed cleanly'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {resultTab === 'assets' && (
                  <div className="p-5 space-y-5">
                    {assets.length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-500">
                        No correlated asset inventory recorded yet for this scan.
                      </div>
                    ) : (
                      <>
                        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                          <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                            <div className="text-[11px] text-slate-400">Subdomains / Hosts</div>
                            <div className="text-lg font-mono text-cyan-300 tabular-nums">
                              {assets.filter((a) => a.asset_type === 'subdomain' || a.asset_type === 'host').length}
                            </div>
                          </div>
                          <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                            <div className="text-[11px] text-slate-400">Open Ports / Services</div>
                            <div className="text-lg font-mono text-cyan-300 tabular-nums">
                              {assets.filter((a) => a.asset_type === 'port_service').length}
                            </div>
                          </div>
                          <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                            <div className="text-[11px] text-slate-400">Endpoints &amp; Forms</div>
                            <div className="text-lg font-mono text-cyan-300 tabular-nums">
                              {assets.filter((a) => a.asset_type === 'endpoint' || a.asset_type === 'form').length}
                            </div>
                          </div>
                          <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                            <div className="text-[11px] text-slate-400">Parameters</div>
                            <div className="text-lg font-mono text-cyan-300 tabular-nums">
                              {assets.filter((a) => a.asset_type === 'parameter').length}
                            </div>
                          </div>
                          <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                            <div className="text-[11px] text-slate-400">Directories &amp; Tech</div>
                            <div className="text-lg font-mono text-cyan-300 tabular-nums">
                              {assets.filter((a) => a.asset_type === 'directory' || a.asset_type === 'technology').length}
                            </div>
                          </div>
                        </div>

                        {subdomains.length > 0 && (
                          <div>
                            <h4 className="text-xs font-semibold text-slate-200 mb-2 flex items-center gap-1.5">
                              <Network className="w-3.5 h-3.5 text-cyan-400" />
                              <span>Subdomains &amp; Host Reachability</span>
                            </h4>
                            <div className="overflow-x-auto border border-slate-800 rounded">
                              <table className="w-full text-left border-collapse text-xs">
                                <thead>
                                  <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-[#0A101D]">
                                    <th className="py-2 px-3">Hostname</th>
                                    <th className="py-2 px-3">Source</th>
                                    <th className="py-2 px-3">Resolved IPs</th>
                                    <th className="py-2 px-3">HTTP / HTTPS</th>
                                    <th className="py-2 px-3">Scope</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/70">
                                  {subdomains.map((s) => (
                                    <tr key={s.subdomain} className="hover:bg-[#111A2E]">
                                      <td className="py-2 px-3 font-mono text-slate-100">{s.subdomain}</td>
                                      <td className="py-2 px-3 font-mono text-slate-400">{s.source}</td>
                                      <td className="py-2 px-3 font-mono text-slate-300">
                                        {s.resolved_ips.join(', ') || 'None'}
                                      </td>
                                      <td className="py-2 px-3 font-mono text-cyan-300">
                                        {s.live_https ? 'HTTPS' : s.live_http ? 'HTTP' : 'Not live'}
                                        {s.http_status ? ` (${s.http_status})` : ''}
                                      </td>
                                      <td className="py-2 px-3 font-mono text-emerald-400">
                                        {s.in_scope ? 'IN SCOPE' : 'BLOCKED'}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        )}

                        {webEndpoints.length > 0 && (
                          <div>
                            <h4 className="text-xs font-semibold text-slate-200 mb-2 flex items-center gap-1.5">
                              <Layers className="w-3.5 h-3.5 text-cyan-400" />
                              <span>Discovered Web Endpoints &amp; JS/API Routes</span>
                            </h4>
                            <div className="overflow-x-auto border border-slate-800 rounded max-h-64 overflow-y-auto">
                              <table className="w-full text-left border-collapse text-xs">
                                <thead>
                                  <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-[#0A101D]">
                                    <th className="py-2 px-3">Method</th>
                                    <th className="py-2 px-3">Endpoint URL</th>
                                    <th className="py-2 px-3">Discovery Source</th>
                                    <th className="py-2 px-3">Status</th>
                                    <th className="py-2 px-3">Type</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/70">
                                  {webEndpoints.map((ep, idx) => (
                                    <tr key={idx} className="hover:bg-[#111A2E]">
                                      <td className="py-2 px-3 font-mono text-slate-200">{ep.method}</td>
                                      <td className="py-2 px-3 font-mono text-cyan-300">{ep.url}</td>
                                      <td className="py-2 px-3 font-mono text-slate-400">{ep.source}</td>
                                      <td className="py-2 px-3 font-mono text-slate-300">{ep.status_code ?? '—'}</td>
                                      <td className="py-2 px-3 font-mono text-slate-300">
                                        {ep.is_api ? 'API' : 'Page'}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                {resultTab === 'correlations' && (
                  <div className="p-5 space-y-6">
                    <div>
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                        Correlated Vulnerability Relationships ({correlations.length})
                      </h4>
                      {correlations.length === 0 ? (
                        <div className="p-4 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-500">
                          No multi-finding correlations identified for this scan.
                        </div>
                      ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          {correlations.map((c) => (
                            <div key={c.id} className="p-4 bg-[#070B14] border border-slate-800 rounded space-y-2">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-slate-100">{c.correlation_title}</span>
                                <span className="text-[11px] font-mono text-cyan-300 whitespace-nowrap">
                                  {c.relationship_type.toUpperCase()} · {c.confidence}
                                </span>
                              </div>
                              <div className="text-[11px] font-mono text-slate-400">
                                Linked Finding IDs: {c.finding_ids_json}
                              </div>
                              <p className="text-xs text-slate-300 leading-relaxed">{c.explanation}</p>
                              <div className="text-xs text-emerald-300/90 pt-1 border-t border-slate-800/70">
                                Strategy: {c.remediation_strategy}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div>
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                        8-Agent Gemini Analysis Outputs ({llmAnalyses.length})
                      </h4>
                      {llmAnalyses.length === 0 ? (
                        <div className="p-4 bg-[#070B14] border border-slate-800 rounded text-xs text-slate-500">
                          Multi-agent LLM analysis has not been executed on this scan yet.
                        </div>
                      ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          {llmAnalyses.map((a) => {
                            let parsed: Record<string, unknown> | null = null;
                            try {
                              if (a.structured_json) parsed = JSON.parse(a.structured_json) as Record<string, unknown>;
                            } catch {
                              parsed = null;
                            }
                            const actions = Array.isArray(parsed?.priority_actions)
                              ? (parsed.priority_actions as string[])
                              : [];
                            return (
                              <div key={a.id} className="p-4 bg-[#070B14] border border-slate-800 rounded space-y-2">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-xs font-mono font-semibold text-cyan-300 uppercase">
                                    {a.agent_role.replace(/_/g, ' ')}
                                  </span>
                                  <span className="text-[11px] font-mono text-slate-400">{a.status.toUpperCase()}</span>
                                </div>
                                <p className="text-xs text-slate-200 leading-relaxed">
                                  {a.raw_summary || a.error_message || 'No summary generated.'}
                                </p>
                                {actions.length > 0 && (
                                  <ul className="text-[11px] text-slate-400 list-disc pl-4 space-y-0.5">
                                    {actions.map((act, idx) => (
                                      <li key={idx}>{act}</li>
                                    ))}
                                  </ul>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {resultTab === 'findings' && (
                  <div className="overflow-x-auto">
                    {scanFindings.length === 0 ? (
                      <div className="p-8 text-center text-xs text-slate-500">
                        {activeScan.status === 'running'
                          ? 'Scan running — verified findings will populate upon stage completion.'
                          : 'No findings recorded for this scan.'}
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                            <th className="py-2.5 px-4">Severity</th>
                            <th className="py-2.5 px-4">Verification</th>
                            <th className="py-2.5 px-4">Finding</th>
                            <th className="py-2.5 px-4">Module</th>
                            <th className="py-2.5 px-4">Component</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-xs">
                          {scanFindings.map((f) => (
                            <tr key={f.id} className="hover:bg-[#111A2E]">
                              <td className="py-2.5 px-4 whitespace-nowrap">
                                <SeverityIndicator severity={f.severity} />
                              </td>
                              <td className="py-2.5 px-4 whitespace-nowrap">
                                <ValidationLabel
                                  status={f.validation_status || f.detection_status || f.verification_status}
                                />
                              </td>
                              <td className="py-2.5 px-4 text-slate-100 font-medium">{f.title}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                                {f.scanner_module}
                              </td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 truncate max-w-xs">
                                {f.affected_component}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {resultTab === 'ports' && (
                  <div className="overflow-x-auto">
                    {portServices.length === 0 ? (
                      <div className="p-8 text-center text-xs text-slate-500">
                        Network port scan module was not included in this scan.
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                            <th className="py-2.5 px-4">Port</th>
                            <th className="py-2.5 px-4">State</th>
                            <th className="py-2.5 px-4">Identified Service</th>
                            <th className="py-2.5 px-4">Basis</th>
                            <th className="py-2.5 px-4">Confidence</th>
                            <th className="py-2.5 px-4">Banner / Version</th>
                            <th className="py-2.5 px-4 text-right">Latency</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-xs">
                          {portServices.map((p) => (
                            <tr key={p.port} className="hover:bg-[#111A2E]">
                              <td className="py-2.5 px-4 font-mono tabular-nums text-slate-100">
                                {p.port}/{p.protocol}
                              </td>
                              <td className="py-2.5 px-4 font-mono">
                                <span
                                  className={
                                    p.state === 'OPEN'
                                      ? 'text-emerald-400'
                                      : p.state === 'FILTERED'
                                        ? 'text-amber-300'
                                        : 'text-slate-500'
                                  }
                                >
                                  {p.state}
                                </span>
                              </td>
                              <td className="py-2.5 px-4 text-slate-200">{p.identified_service}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400">{p.identification_source}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-300">{p.confidence}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 max-w-xs truncate">
                                {p.banner || p.version || 'None observed'}
                              </td>
                              <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                                {p.latency_ms} ms
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {resultTab === 'http' && (
                  <div className="p-5 space-y-4 text-xs">
                    {!httpMod?.metadata && !tlsMod?.metadata ? (
                      <div className="py-6 text-center text-xs text-slate-500">
                        HTTP &amp; TLS modules were not executed in this scan.
                      </div>
                    ) : (
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                        {httpMod?.metadata && (
                          <>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">HTTP Status Code</div>
                              <div className="font-mono text-sm text-slate-100">
                                {String(httpMod.metadata.http_status)}
                              </div>
                            </div>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">Response Time</div>
                              <div className="font-mono text-sm text-cyan-300 tabular-nums">
                                {String(httpMod.metadata.response_time_ms ?? '—')} ms
                              </div>
                            </div>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">Content-Type</div>
                              <div className="font-mono text-slate-200 truncate">
                                {String(httpMod.metadata.content_type || 'Omitted')}
                              </div>
                            </div>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">HTTP-to-HTTPS Redirect</div>
                              <div className="font-mono text-slate-200 truncate">
                                {String(httpMod.metadata.http_to_https_redirect || 'N/A')}
                              </div>
                            </div>
                          </>
                        )}
                        {tlsMod?.metadata && (
                          <>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">HTTPS Configured</div>
                              <div className="font-mono text-slate-100">
                                {tlsMod.metadata.https_configured ? 'Yes (TLS)' : 'No (Cleartext HTTP)'}
                              </div>
                            </div>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                              <div className="text-slate-400 mb-1">TLS Protocol</div>
                              <div className="font-mono text-slate-200">{String(tlsMod.metadata.protocol || 'N/A')}</div>
                            </div>
                            <div className="p-3 bg-[#070B14] border border-slate-800 rounded md:col-span-2">
                              <div className="text-slate-400 mb-1">Cipher Suite</div>
                              <div className="font-mono text-slate-200">{String(tlsMod.metadata.cipher || 'N/A')}</div>
                            </div>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {resultTab === 'tech' && (
                  <div className="overflow-x-auto">
                    {technologies.length === 0 ? (
                      <div className="p-8 text-center text-xs text-slate-500">
                        {techMod
                          ? 'No recognizable technology signatures observed.'
                          : 'Technology detection was not included in this scan.'}
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                            <th className="py-2.5 px-4">Technology</th>
                            <th className="py-2.5 px-4">Category</th>
                            <th className="py-2.5 px-4">Method</th>
                            <th className="py-2.5 px-4">Version</th>
                            <th className="py-2.5 px-4">Confidence</th>
                            <th className="py-2.5 px-4">Evidence</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-xs">
                          {technologies.map((t, idx) => (
                            <tr key={idx} className="hover:bg-[#111A2E]">
                              <td className="py-2.5 px-4 font-semibold text-slate-100">{t.name}</td>
                              <td className="py-2.5 px-4 text-slate-300">{t.category}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400">{t.method}</td>
                              <td className="py-2.5 px-4 font-mono text-cyan-300">{t.version || 'Not disclosed'}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-300">{t.confidence}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 max-w-md truncate">{t.evidence}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {resultTab === 'dirs' && (
                  <div className="overflow-x-auto">
                    {dirEntries.length === 0 ? (
                      <div className="p-8 text-center text-xs text-slate-500">
                        Directory discovery was not included in this scan.
                      </div>
                    ) : (
                      <table className="w-full text-left border-collapse">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#0A101D]">
                            <th className="py-2.5 px-4">Path</th>
                            <th className="py-2.5 px-4">HTTP Status</th>
                            <th className="py-2.5 px-4">Classification</th>
                            <th className="py-2.5 px-4">Content-Type</th>
                            <th className="py-2.5 px-4 text-right">Size</th>
                            <th className="py-2.5 px-4">Observation</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 text-xs">
                          {dirEntries.map((d) => (
                            <tr key={d.path} className="hover:bg-[#111A2E]">
                              <td className="py-2.5 px-4 font-mono text-cyan-300">{d.path}</td>
                              <td className="py-2.5 px-4 font-mono tabular-nums text-slate-200">{d.status_code}</td>
                              <td className="py-2.5 px-4 font-mono uppercase text-slate-300">{d.classification}</td>
                              <td className="py-2.5 px-4 font-mono text-slate-400 truncate max-w-xs">
                                {d.content_type || '—'}
                              </td>
                              <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                                {d.response_size} B
                              </td>
                              <td className="py-2.5 px-4 font-mono text-slate-300">{d.observation_status}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
