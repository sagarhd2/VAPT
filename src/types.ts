export type UserRole = 'admin' | 'analyst' | 'viewer';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type Confidence = 'VERY_HIGH' | 'HIGH' | 'MEDIUM' | 'LOW';
export type VerificationStatus = 'CONFIRMED' | 'SUSPECTED' | 'OBSERVED' | 'INFORMATIONAL';
export type ValidationStatus =
  | 'CONFIRMED'
  | 'POTENTIAL'
  | 'NEEDS_MANUAL_REVIEW'
  | 'NOT_TESTED'
  | 'ERROR';
export type Phase6VerificationStatus =
  | 'CONFIRMED'
  | 'POTENTIAL'
  | 'UNVERIFIED'
  | 'INFORMATIONAL'
  | 'NOT_TESTED'
  | 'FALSE_POSITIVE';
export type FindingKind =
  | 'scanner_observation'
  | 'ai_hypothesis'
  | 'potential_vulnerability'
  | 'verified_vulnerability'
  | 'manually_verified_vulnerability';
export type AssessmentOutcome =
  | 'VULNERABILITIES_OBSERVED'
  | 'NO_VULNERABILITY_DETECTED'
  | 'NOT_TESTED'
  | 'SCAN_FAILED'
  | 'TARGET_UNAVAILABLE';
export type DetectionStatus =
  | 'CONFIRMED'
  | 'POTENTIAL'
  | 'OBSERVATION'
  | 'INFORMATIONAL'
  | 'NOT_TESTED'
  | 'ERROR';
export type RemediationStatus = 'OPEN' | 'IN_PROGRESS' | 'RESOLVED' | 'FALSE_POSITIVE';
export type ScanProfile =
  | 'full'
  | 'network'
  | 'web'
  | 'recon'
  | 'owasp'
  | 'config'
  | 'custom'
  | 'ports'
  | 'tls'
  | 'technology'
  | 'directory'
  | 'owasp-full'
  | 'owasp-sqli'
  | 'owasp-xss'
  | 'owasp-access-control'
  | 'owasp-auth'
  | 'owasp-misconfig';

export type CustomScanEngine =
  | 'network'
  | 'subdomain'
  | 'web_recon'
  | 'directory'
  | 'http'
  | 'tls'
  | 'technology'
  | 'owasp'
  | 'deep_research'
  | 'llm';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
export type LlmExecutionStatus = 'pending' | 'running' | 'completed' | 'skipped' | 'failed';
export type TargetInputType = 'ip' | 'domain' | 'url' | 'local_lab';
export type ScanIntensity = 'conservative' | 'standard' | 'comprehensive';

export interface ProjectRecord {
  id: number;
  name: string;
  description: string | null;
  created_by: number;
  created_at: string;
  scan_count?: number;
  last_scanned_at?: string | null;
}

export interface ScanSettingsConfig {
  intensity?: ScanIntensity;
  max_duration_sec?: number;
  rate_limit_rps?: number;
  concurrent_limit?: number;
  follow_redirects?: boolean;
  ai_analysis_enabled?: boolean;
  report_enabled?: boolean;
}

export interface ScanStageRecord {
  stage_key: string;
  label: string;
  engine_name: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | 'cancelled' | 'timeout' | 'interrupted';
  items_discovered: number;
  duration_ms: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface User {
  id: number;
  email: string;
  name: string;
  role: UserRole;
  created_at: string;
}

export interface Target {
  id: number;
  name: string;
  target_input: string;
  normalized_host: string;
  target_type: 'url' | 'domain' | 'ip';
  base_url: string;
  authorized: number;
  authorization_note: string;
  environment: 'lab' | 'staging' | 'internal';
  created_by: number;
  created_at: string;
  last_scanned_at: string | null;
  scan_count?: number;
  active_findings?: number;
}

export interface Scan {
  id: number;
  project_id?: number | null;
  project_name?: string | null;
  scan_name?: string | null;
  description?: string | null;
  target_id: number;
  target_input_raw?: string | null;
  target_type?: string | null;
  scan_profile: ScanProfile;
  status: ScanStatus;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  tools_used: string;
  selected_modules_json?: string | null;
  scan_settings_json?: string | null;
  summary_json: string | null;
  ai_summary: string | null;
  llm_status?: LlmExecutionStatus | null;
  report_reference?: string | null;
  recovery_status?: string | null;
  error_message: string | null;
  created_by: number;
  target_name?: string;
  target_url?: string;
  normalized_host?: string;
  finding_count?: number;
  coverage_percentage?: number | null;
  assessment_outcome?: AssessmentOutcome | null;
}

export interface ScanCoverageRecord {
  id?: number;
  scan_id: number;
  total_in_scope_hosts: number;
  hosts_assessed: number;
  hosts_unavailable: number;
  endpoints_discovered: number;
  endpoints_tested: number;
  endpoints_not_tested: number;
  parameters_discovered: number;
  parameters_assessed: number;
  checks_completed: number;
  checks_failed: number;
  checks_skipped: number;
  coverage_percentage: number;
  assessment_outcome: AssessmentOutcome;
  untested_assets_json: string;
  scanner_errors_json: string;
  notes: string;
  created_at: string;
}

export interface NotificationItem {
  id: string;
  type: 'alert' | 'error' | 'info';
  title: string;
  detail: string;
  timestamp: string;
  targetTab: string;
  scanId?: number;
}

export interface GlobalSearchResult {
  targets: Array<{ id: number; name: string; base_url: string; normalized_host: string; environment: string }>;
  findings: Array<{ id: number; finding_uid: string | null; title: string; severity: Severity; validation_status: ValidationStatus | null; affected_component: string; scan_id: number; target_name: string }>;
  assets: Array<{ asset_type: string; identifier: string; target_id: number; target_name: string; scan_id: number }>;
  scans: Array<{ id: number; scan_profile: string; status: ScanStatus; started_at: string; target_name: string }>;
}

export interface ServiceIdentification {
  port: number;
  state: 'OPEN' | 'CLOSED' | 'FILTERED';
  protocol: 'tcp';
  identified_service: string;
  identification_source: 'banner_match' | 'port_heuristic' | 'unidentified';
  confidence: Confidence;
  banner: string | null;
  version: string | null;
  latency_ms: number;
}

export interface SubdomainObservation {
  subdomain: string;
  parent_domain: string;
  source: string;
  dns_resolved: boolean;
  resolved_ips: string[];
  cname: string | null;
  live_http: boolean;
  live_https: boolean;
  http_status: number | null;
  in_scope: boolean;
}

export interface WebReconEndpoint {
  url: string;
  path: string;
  method: string;
  source: string;
  status_code: number | null;
  content_type: string | null;
  is_api: boolean;
}

export interface TechnologyObservation {
  name: string;
  category: string;
  method: string;
  evidence: string;
  confidence: Confidence;
  version: string | null;
}

export interface DirectoryDiscoveryEntry {
  path: string;
  url: string;
  status_code: number;
  content_type: string | null;
  response_size: number;
  redirect_location: string | null;
  classification: 'accessible' | 'redirect' | 'restricted' | 'not_found' | 'wildcard_duplicate' | 'error';
  observation_status: string;
}

export interface ScanModuleResult {
  id: number;
  scan_id: number;
  module_name: string;
  status: string;
  duration_ms: number;
  tool_used: string;
  metadata: Record<string, unknown> | null;
  error_message: string | null;
}

export interface ScanAssetRecord {
  id: number;
  scan_id: number;
  target_id: number;
  asset_type: 'domain' | 'subdomain' | 'host' | 'port_service' | 'webapp' | 'endpoint' | 'parameter' | 'form' | 'directory' | 'technology';
  identifier: string;
  parent_asset_id: number | null;
  metadata_json: string | null;
  reachable: number;
  created_at: string;
  target_name?: string;
  target_url?: string;
  scan_profile?: string;
}

export interface ScannerExecutionLog {
  id: number;
  scan_id: number;
  engine_name: string;
  stage: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | 'retrying' | 'cancelled' | 'timeout' | 'interrupted';
  attempt: number;
  duration_ms: number;
  items_discovered: number;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
  scan_profile?: string;
}

export interface LlmAnalysisRecord {
  id: number;
  scan_id: number;
  agent_role: string;
  model_name: string;
  status: 'completed' | 'skipped' | 'failed';
  structured_json: string | null;
  raw_summary: string | null;
  error_message: string | null;
  created_at: string;
}

export interface FindingCorrelation {
  id: number;
  scan_id: number;
  correlation_title: string;
  relationship_type: 'related_misconfig' | 'duplicate_indicator' | 'attack_chain' | 'shared_root_cause';
  finding_ids_json: string;
  explanation: string;
  remediation_strategy: string;
  confidence: Confidence;
  created_at: string;
}

export interface ScanProgress {
  currentStep: string;
  completedModules: number;
  totalModules: number;
}

export interface Finding {
  id: number;
  scan_id: number;
  target_id: number;
  finding_uid?: string | null;
  title: string;
  category: string;
  owasp_code: string | null;
  scanner_module: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  detection_status?: DetectionStatus | null;
  validation_status?: ValidationStatus | null;
  remediation_status: RemediationStatus;
  remediation_priority: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  affected_component: string;
  http_method?: string | null;
  parameter?: string | null;
  technical_description?: string | null;
  evidence: string;
  expected_behavior?: string | null;
  actual_behavior?: string | null;
  impact: string;
  business_impact: string;
  remediation: string;
  limitations: string;
  references_json?: string | null;
  classification_rationale?: string | null;
  verification_notes?: string | null;
  raw_evidence_ref?: string | null;
  corroborating_engines_json?: string | null;
  evidence_completeness_score?: number | null;
  asset_id?: string | null;
  cve_id?: string | null;
  cwe_id?: string | null;
  cpe_uri?: string | null;
  cvss_v4_score?: number | null;
  cvss_v4_vector?: string | null;
  kev_listed?: number | boolean | null;
  kev_notes?: string | null;
  detection_source?: string | null;
  remediation_priority_rank?: number | null;
  finding_kind?: FindingKind | null;
  phase6_status?: Phase6VerificationStatus | null;
  knowledge_sources_json?: string | null;
  first_detected_at?: string | null;
  last_verified_at?: string | null;
  ai_explanation: string | null;
  ai_remediation_code: string | null;
  created_at: string;
  updated_at: string;
  target_name?: string;
  target_url?: string;
}

export interface OwaspCategorySummary {
  code: string;
  name: string;
  description: string;
  automatable_scope: string;
  manual_verification_required: string;
  total_findings: number;
  confirmed_count: number;
  potential_count: number;
  not_tested_count: number;
}

export interface KnowledgeSourceAttribution {
  knowledge_id: number;
  title: string;
  category_name: string;
  repository: string;
  file_path: string;
  author: string;
  license: string;
  relevance_score?: number;
  retest_recommendation?: string;
  false_positive_indicators?: string;
  evidence_requirements?: string;
}

export interface AiFindingAnalysis {
  plain_explanation: string;
  simple_english_explanation?: string;
  why_it_matters: string;
  potential_impact: string;
  remediation_steps: string[];
  secure_code_example: string;
  verification_note: string;
  what_was_detected?: string;
  affected_asset?: string;
  affected_component_or_endpoint?: string;
  why_security_concern?: string;
  supporting_evidence?: string;
  missing_evidence_analysis?: string;
  false_positive_considerations?: string;
  business_impact?: string;
  preconditions_required?: string;
  safe_verification_performed?: string;
  unverified_aspects?: string;
  developer_fix_steps?: string[];
  fix_confirmation_steps?: string[];
  retest_recommendations?: string[];
  epistemic_classification?: FindingKind;
  cross_finding_risk_notes?: string;
  knowledge_sources?: KnowledgeSourceAttribution[];
}

export interface VulnerabilityCategoryRecord {
  category_id: number;
  category_name: string;
  description: string;
  knowledge_count: number;
}

export interface VulnerabilityKnowledgeItem {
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
  relevance_score?: number;
  embedding_model?: string;
}

export interface KnowledgeVersionRecord {
  version_id: number;
  knowledge_id: number;
  version: number;
  content_hash: string;
  title: string;
  summary_change: string;
  recorded_at: string;
}

export interface SkillSyncHistoryRecord {
  sync_id: number;
  repository: string;
  sync_started: string;
  sync_completed: string | null;
  files_processed: number;
  files_accepted: number;
  files_rejected: number;
  duplicates_skipped: number;
  rejected_details_json: string;
  errors: string | null;
  status: 'running' | 'completed' | 'partial' | 'failed';
}

export interface KnowledgeOverviewMetrics {
  total_sources: number;
  files_indexed: number;
  files_rejected: number;
  vulnerability_categories: number;
  knowledge_records: number;
  last_sync_time: string | null;
  last_sync_status: string | null;
  failed_sync_jobs: number;
  embedding_models: string[];
}

export interface DashboardData {
  appliedFilters?: {
    scan_id: number | null;
    target_id: number | null;
    date_from: string | null;
    date_to: string | null;
    status: string;
  };
  totalAssets: number;
  mappedAssetsTotal?: number;
  totalScans: number;
  activeScans: number;
  totalFindings: number;
  totalFindingsIncludingFalsePositives: number;
  confirmedFindings?: number;
  potentialFindings?: number;
  discoveredSubdomains?: number;
  liveHosts?: number;
  openPorts?: number;
  identifiedServices?: number;
  discoveredEndpoints?: number;
  discoveredDirectories?: number;
  technologiesDetected?: number;
  correlationsCount?: number;
  scanCoverage?: {
    averageCoveragePct: number;
    latestCoverage: ScanCoverageRecord | null;
  };
  llmStats?: { completed: number; skipped: number; failed: number; pending: number };
  recentScannerLogs?: ScannerExecutionLog[];
  severityCounts: Record<Severity, number>;
  verificationCounts: Record<VerificationStatus, number>;
  validationCounts?: Record<ValidationStatus, number>;
  recentScans: Scan[];
  trendScans: Array<{
    id: number;
    started_at: string;
    target_name: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
}

export interface ToolStatus {
  name: string;
  available: boolean;
  version: string | null;
  fallback: string;
  notes: string;
}

export interface AuditLog {
  id: number;
  user_id: number | null;
  user_email: string | null;
  action: string;
  resource: string;
  details: string;
  created_at: string;
}

export type Phase4QualityStatus =
  | 'CONFIRMED'
  | 'POTENTIAL'
  | 'NEEDS_MANUAL_REVIEW'
  | 'OBSERVATION'
  | 'INFORMATIONAL'
  | 'NOT_TESTED';

export interface ResearchScopePreset {
  id: string;
  label: string;
  codebase_scope: string;
  description: string;
}

export interface ResearchSoftwareComponent {
  name: string;
  category: string;
  language_or_runtime: string;
  version: string | null;
  detection_source: string;
  purpose: string;
  confidence: Confidence;
}

export interface ResearchDependencyRecord {
  name: string;
  ecosystem: string;
  declared_spec: string;
  resolved_version: string | null;
  manifest_file: string;
  line_number: number | null;
  is_custom_or_local_build: boolean;
  backport_or_build_note: string | null;
}

export interface SecuritySensitiveComponent {
  component_name: string;
  component_type: string;
  file_path: string;
  line_start: number;
  line_end: number;
  purpose: string;
  security_operations: string[];
  trust_boundaries: string[];
}

export interface RootCauseBreakdown {
  involved_component: string;
  security_assumption: string;
  influencing_input_or_state: string;
  missing_validation_or_protection: string;
  expected_behavior: string;
  divergent_evidence: string;
  required_conditions: string;
  potential_impact: string;
  remaining_uncertainties: string;
}

export interface ResearchAdvisoryCorrelation {
  cve_id: string;
  affected_product: string;
  ecosystem: string;
  installed_version: string | null;
  affected_version_range: string;
  fixed_version: string | null;
  advisory_source: string;
  publication_date: string;
  match_confidence: Confidence;
  match_status:
    | 'VERSION_MATCH_UNCONFIRMED_EXPLOITABILITY'
    | 'VERSION_MATCH_BACKPORT_POSSIBLE'
    | 'NOT_AFFECTED_FIXED_VERSION'
    | 'VERSION_UNKNOWN_REJECTED';
  summary: string;
  references: string[];
  backport_note?: string;
  rejected_reason?: string | null;
}

export interface SafeValidationResult {
  method: string;
  executed: boolean;
  outcome: 'verified_vulnerable_pattern' | 'verified_protected' | 'inconclusive' | 'not_applicable';
  details: string;
  non_destructive_guarantee: string;
}

export interface QualityControlVerdict {
  passed: boolean;
  original_status: Phase4QualityStatus;
  enforced_status: Phase4QualityStatus;
  checks_performed: string[];
  downgrade_reason: string | null;
  hallucination_flags: string[];
}

export interface ResearchCrossCorrelation {
  title: string;
  sources: string[];
  linked_hypothesis_ids: string[];
  explanation: string;
  shared_root_cause: string;
}

export interface ResearchHypothesis {
  id: number;
  session_id: number;
  scan_id: number | null;
  finding_uid: string;
  title: string;
  category: string;
  affected_component: string;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  code_evidence: string | null;
  suspicious_behavior: string;
  security_impact: string;
  severity: Severity;
  confidence: Confidence;
  validation_status: Phase4QualityStatus;
  recommended_safe_validation: string;
  remediation: string;
  root_cause_json: string;
  supporting_evidence_json: string;
  contradicting_evidence_json: string;
  analysis_steps_json: string;
  related_cve_ids_json: string;
  safe_validation_json: string | null;
  quality_control_json: string | null;
  final_conclusion: string;
  revisit_count: number;
  created_at: string;
  updated_at: string;
}

export interface ResearchSession {
  id: number;
  scan_id: number | null;
  target_id: number | null;
  codebase_scope: string;
  status: 'running' | 'completed' | 'failed';
  llm_status: LlmExecutionStatus;
  executive_summary: string | null;
  software_inventory_json: string | null;
  dependency_analysis_json: string | null;
  code_review_summary_json: string | null;
  sensitive_components_json: string | null;
  advisory_correlations_json: string | null;
  rejected_advisories_json: string | null;
  cross_correlations_json: string | null;
  safe_validation_summary_json: string | null;
  rejected_false_positives_json: string | null;
  remaining_uncertainties_json: string | null;
  quality_control_summary_json: string | null;
  error_message: string | null;
  created_by: number;
  created_at: string;
  completed_at: string | null;
  scan_profile?: string;
  target_name?: string;
  target_url?: string;
  hypothesis_count?: number;
}

export interface ServerErrorLog {
  id: number;
  timestamp: string;
  scan_id: number | null;
  module_name: string;
  function_name: string;
  error_category: string;
  error_message: string;
  stack_trace: string | null;
  retry_count: number;
  recovery_status: string;
  resolved: number;
  resolved_at: string | null;
}

export interface SystemHealthResponse {
  status: 'healthy' | 'degraded' | 'error';
  checkedAt: string;
  uptimeSeconds: number;
  backend: {
    status: string;
    nodeVersion: string;
    pid: number;
  };
  database: {
    status: 'healthy' | 'recovered' | 'error';
    dbPath: string;
    latencyMs: number;
    integrityCheck: string;
    recoveryInfo: {
      recoveredFromCorruption: boolean;
      quarantineDir: string | null;
      corruptionReason: string | null;
      occurredAt: string | null;
    };
    error: string | null;
  };
  gemini: {
    configured: boolean;
    model: string;
    status: 'healthy' | 'unconfigured' | 'rate_limited' | 'quota_exhausted' | 'auth_error' | 'error';
    lastCheckedAt: string | null;
    lastSuccessAt: string | null;
    lastErrorCategory: string | null;
    lastErrorMessage: string | null;
    consecutiveFailures: number;
  };
  scannerEngine: {
    status: string;
    tools: {
      nmap: boolean;
      zap: boolean;
      subfinder: boolean;
      tlsSocket: boolean;
      htmlParser: boolean;
    };
  };
  backgroundWorker: {
    activeScans: number;
    maxConcurrentScans: number;
    availableSlots: number;
    activeScanIds: number[];
  };
  counters: {
    totalScans: number;
    activeScans: number;
    interruptedScans: number;
    failedScans: number;
    timedOutModules: number;
    failedModules: number;
    unresolvedErrors: number;
  };
  recentErrors: ServerErrorLog[];
}
