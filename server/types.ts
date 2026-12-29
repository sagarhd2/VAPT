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
export type Phase2ObservationStatus =
  | 'CONFIRMED_OBSERVATION'
  | 'POTENTIAL_FINDING'
  | 'INFORMATIONAL'
  | 'ERROR'
  | 'NOT_TESTED';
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

export type StandardizedModuleStatus =
  | 'QUEUED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'FAILED'
  | 'SKIPPED'
  | 'CANCELLED'
  | 'TIMEOUT';

export interface StandardizedModuleResult {
  module_name: string;
  status: StandardizedModuleStatus;
  started_at: string;
  completed_at: string | null;
  duration: number;
  results: ScannerModuleResult | null;
  error: string | null;
  retry_count: number;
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

export interface UserRecord {
  id: number;
  email: string;
  name: string;
  role: UserRole;
  created_at: string;
}

export interface TargetRecord {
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
}

export interface PortScanOptions {
  ports?: number[];
  portStart?: number;
  portEnd?: number;
  timeoutMs?: number;
}

export interface DirectoryScanOptions {
  maxPaths?: number;
  delayMs?: number;
  wordlistPaths?: string[];
}

export interface SubdomainScanOptions {
  enablePassiveCt?: boolean;
  maxCandidates?: number;
  timeoutMs?: number;
}

export interface WebReconOptions {
  maxPages?: number;
  maxScripts?: number;
  timeoutMs?: number;
}

export interface OwaspAuthTestContext {
  roleLabel: string;
  cookie?: string;
  authorizationHeader?: string;
  customHeaderName?: string;
  customHeaderValue?: string;
}

export interface OwaspScanOptions {
  modules?: Array<'A01' | 'A02' | 'A03' | 'A04' | 'A05' | 'A06' | 'A07' | 'A08' | 'A09' | 'A10' | 'sqli' | 'xss'>;
  maxRequests?: number;
  delayMs?: number;
  timeoutMs?: number;
  userContext?: OwaspAuthTestContext;
  adminContext?: OwaspAuthTestContext;
  protectedEndpoints?: string[];
}

export interface ScanExecutionOptions {
  selectedModules?: CustomScanEngine[];
  rawSelectedModules?: string[];
  enableAiAnalysis?: boolean;
  reportEnabled?: boolean;
  projectId?: number | null;
  projectName?: string | null;
  scanName?: string | null;
  description?: string | null;
  targetInputRaw?: string | null;
  targetType?: TargetInputType | null;
  scanSettings?: ScanSettingsConfig;
  portOptions?: PortScanOptions;
  directoryOptions?: DirectoryScanOptions;
  subdomainOptions?: SubdomainScanOptions;
  webReconOptions?: WebReconOptions;
  owaspOptions?: OwaspScanOptions;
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
  source: 'certificate_transparency' | 'dns_common_prefix' | 'target_host';
  dns_resolved: boolean;
  resolved_ips: string[];
  cname: string | null;
  live_http: boolean;
  live_https: boolean;
  http_status: number | null;
  in_scope: boolean;
  blocked_reason: string | null;
}

export interface WebReconEndpoint {
  url: string;
  path: string;
  method: string;
  source: 'crawl_link' | 'form_action' | 'js_bundle' | 'inline_script' | 'target_root';
  status_code: number | null;
  content_type: string | null;
  is_api: boolean;
}

export interface WebReconParam {
  endpoint: string;
  name: string;
  method: string;
  source: 'query' | 'form' | 'js_reference';
}

export interface WebReconForm {
  page_url: string;
  action: string;
  method: string;
  inputs: Array<{ name: string; type: string }>;
  has_password: boolean;
  has_csrf_token: boolean;
}

export interface TechnologyObservation {
  name: string;
  category: string;
  method: 'HTTP Header' | 'HTML Meta' | 'Script Source' | 'DOM Indicator' | 'Cookie Pattern';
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
  body_hash?: string | null;
  duplicate_cluster?: string | null;
  redirect_location: string | null;
  classification: 'accessible' | 'redirect' | 'restricted' | 'not_found' | 'wildcard_duplicate' | 'error';
  observation_status: Phase2ObservationStatus;
}

export interface ScannerFindingInput {
  finding_uid?: string | null;
  title: string;
  category: string;
  owasp_code?: string;
  scanner_module: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  detection_status?: DetectionStatus | null;
  validation_status?: ValidationStatus | null;
  observation_status?: Phase2ObservationStatus;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  affected_component: string;
  http_method?: string | null;
  parameter?: string | null;
  technical_description?: string | null;
  evidence: string;
  expected_behavior?: string | null;
  actual_behavior?: string | null;
  impact: string;
  remediation: string;
  limitations: string;
  references?: string[];
  classification_rationale?: string | null;
  verification_notes?: string | null;
  raw_evidence_ref?: string | null;
  corroborating_engines?: string[];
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
  finding_kind?: FindingKind | null;
  phase6_status?: Phase6VerificationStatus | null;
  knowledge_sources_json?: string | null;
}

export interface ScannerModuleResult {
  target: string;
  scan_type: string;
  timestamp: string;
  status: 'completed' | 'partial' | 'unavailable' | 'failed';
  duration_ms: number;
  tool_used: string;
  metadata?: Record<string, unknown>;
  findings: ScannerFindingInput[];
  error?: string;
}

export interface ScanModuleResultRecord {
  id: number;
  scan_id: number;
  module_name: string;
  status: string;
  duration_ms: number;
  tool_used: string;
  metadata_json: string | null;
  error_message: string | null;
  created_at: string;
}

export interface FindingRecord extends ScannerFindingInput {
  id: number;
  scan_id: number;
  target_id: number;
  finding_uid: string | null;
  http_method: string | null;
  parameter: string | null;
  detection_status: DetectionStatus | null;
  validation_status?: ValidationStatus | null;
  technical_description: string | null;
  expected_behavior: string | null;
  actual_behavior: string | null;
  references_json: string | null;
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
  remediation_status: RemediationStatus;
  remediation_priority: string;
  business_impact: string;
  ai_explanation: string | null;
  ai_remediation_code: string | null;
  created_at: string;
  updated_at: string;
  target_name?: string;
  target_url?: string;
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

export interface ScanRecord {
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
  configuration_json?: string | null;
  report_reference?: string | null;
  error_message: string | null;
  recovery_status?: string | null;
  stages_json?: string | null;
  cancelled_at?: string | null;
  created_by: number;
  target_name?: string;
  target_url?: string;
  normalized_host?: string;
}

export type ScanAssetType =
  | 'domain'
  | 'subdomain'
  | 'host'
  | 'port_service'
  | 'webapp'
  | 'endpoint'
  | 'parameter'
  | 'form'
  | 'directory'
  | 'technology';

export interface ScanAssetRecord {
  id: number;
  scan_id: number;
  target_id: number;
  asset_type: ScanAssetType;
  identifier: string;
  parent_asset_id: number | null;
  metadata_json: string | null;
  reachable: number;
  created_at: string;
}

export interface ScannerExecutionLogRecord {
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
}

export type LlmAgentRole =
  | 'recon_analyst'
  | 'network_analyst'
  | 'web_analyst'
  | 'owasp_analyst'
  | 'correlation_analyst'
  | 'risk_analyst'
  | 'remediation_analyst'
  | 'final_report_analyst';

export interface LlmAnalysisRecord {
  id: number;
  scan_id: number;
  agent_role: LlmAgentRole;
  model_name: string;
  status: 'completed' | 'skipped' | 'failed';
  structured_json: string | null;
  raw_summary: string | null;
  error_message: string | null;
  created_at: string;
}

export interface FindingCorrelationRecord {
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

export interface ToolStatus {
  name: string;
  available: boolean;
  version: string | null;
  fallback: string;
  notes: string;
}

export interface OwaspCategorySpec {
  code: string;
  name: string;
  description: string;
  automatable_scope: string;
  manual_verification_required: string;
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

export interface VulnerabilityCategoryRecord {
  category_id: number;
  category_name: string;
  description: string;
  knowledge_count?: number;
}

export interface SkillSourceRecord {
  source_id: number;
  repository: string;
  file_path: string;
  author: string;
  license: string;
  content_hash: string;
  review_status: 'accepted' | 'rejected' | 'sanitized';
  rejection_reason: string | null;
  last_synced: string;
}

export interface VulnerabilityKnowledgeRecord {
  knowledge_id: number;
  category_id: number;
  category_name?: string;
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
  repository?: string;
  file_path?: string;
  author?: string;
  license?: string;
  content_hash: string;
  version: number;
  updated_at: string;
}

export interface KnowledgeSearchHit extends VulnerabilityKnowledgeRecord {
  relevance_score: number;
  embedding_model: string;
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

