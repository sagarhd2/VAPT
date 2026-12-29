"""Data models and quality-control taxonomy for Phase 4 Deep Vulnerability Research."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Optional

QualityStatus = Literal[
    "CONFIRMED",
    "POTENTIAL",
    "NEEDS_MANUAL_REVIEW",
    "OBSERVATION",
    "INFORMATIONAL",
    "NOT_TESTED",
]

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]

QUALITY_STATUSES: tuple[QualityStatus, ...] = (
    "CONFIRMED",
    "POTENTIAL",
    "NEEDS_MANUAL_REVIEW",
    "OBSERVATION",
    "INFORMATIONAL",
    "NOT_TESTED",
)


@dataclass
class SoftwareComponent:
    name: str
    category: str
    language_or_runtime: str
    version: Optional[str]
    detection_source: str
    purpose: str
    confidence: ConfidenceLevel = "MEDIUM"


@dataclass
class DependencyRecord:
    name: str
    ecosystem: str
    declared_spec: str
    resolved_version: Optional[str]
    manifest_file: str
    line_number: Optional[int] = None
    is_custom_or_local_build: bool = False
    backport_or_build_note: Optional[str] = None


@dataclass
class SecuritySensitiveComponent:
    component_name: str
    component_type: str
    file_path: str
    line_start: int
    line_end: int
    purpose: str
    security_operations: list[str] = field(default_factory=list)
    trust_boundaries: list[str] = field(default_factory=list)


@dataclass
class CodeEvidence:
    file_path: str
    line_start: int
    line_end: int
    snippet: str
    language: str
    context_summary: str
    sanitization_or_guards_observed: list[str] = field(default_factory=list)


@dataclass
class RootCauseBreakdown:
    involved_component: str
    security_assumption: str
    influencing_input_or_state: str
    missing_validation_or_protection: str
    expected_behavior: str
    divergent_evidence: str
    required_conditions: str
    potential_impact: str
    remaining_uncertainties: str


@dataclass
class AdvisoryCorrelation:
    cve_id: str
    affected_product: str
    ecosystem: str
    installed_version: Optional[str]
    affected_version_range: str
    fixed_version: Optional[str]
    advisory_source: str
    publication_date: str
    match_confidence: ConfidenceLevel
    match_status: Literal[
        "VERSION_MATCH_UNCONFIRMED_EXPLOITABILITY",
        "VERSION_MATCH_BACKPORT_POSSIBLE",
        "NOT_AFFECTED_FIXED_VERSION",
        "VERSION_UNKNOWN_REJECTED",
    ]
    summary: str
    references: list[str] = field(default_factory=list)
    backport_note: str = ""
    rejected_reason: Optional[str] = None


@dataclass
class SafeValidationResult:
    method: Literal[
        "source_code_review",
        "dependency_version_verification",
        "configuration_verification",
        "benign_local_fixture_check",
        "unit_or_regression_check",
        "not_validated",
    ]
    executed: bool
    outcome: Literal["verified_vulnerable_pattern", "verified_protected", "inconclusive", "not_applicable"]
    details: str
    non_destructive_guarantee: str = "Static inspection, version comparison, or benign non-mutating check only."


@dataclass
class QualityControlVerdict:
    passed: bool
    original_status: QualityStatus
    enforced_status: QualityStatus
    checks_performed: list[str] = field(default_factory=list)
    downgrade_reason: Optional[str] = None
    hallucination_flags: list[str] = field(default_factory=list)


@dataclass
class VulnerabilityHypothesis:
    finding_id: str
    title: str
    category: str
    affected_component: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    validation_status: QualityStatus
    code_evidence: Optional[CodeEvidence]
    suspicious_behavior: str
    security_impact: str
    recommended_safe_validation: str
    remediation: str
    root_cause: RootCauseBreakdown
    supporting_evidence: list[str] = field(default_factory=list)
    contradicting_evidence: list[str] = field(default_factory=list)
    analysis_steps: list[str] = field(default_factory=list)
    related_cve_ids: list[str] = field(default_factory=list)
    safe_validation: Optional[SafeValidationResult] = None
    quality_control: Optional[QualityControlVerdict] = None
    final_conclusion: str = ""
    revisit_count: int = 0


@dataclass
class ResearchMemoryRecord:
    session_key: str
    initial_observations: list[str] = field(default_factory=list)
    hypotheses: list[VulnerabilityHypothesis] = field(default_factory=list)
    cross_source_correlations: list[dict[str, Any]] = field(default_factory=list)
    rejected_false_positives: list[dict[str, Any]] = field(default_factory=list)
    remaining_uncertainties: list[str] = field(default_factory=list)


@dataclass
class DeepResearchReport:
    executive_summary: str
    software_inventory: list[SoftwareComponent]
    dependency_analysis: list[DependencyRecord]
    source_code_review_summary: dict[str, Any]
    security_sensitive_components: list[SecuritySensitiveComponent]
    hypotheses: list[VulnerabilityHypothesis]
    advisory_correlations: list[AdvisoryCorrelation]
    rejected_advisories: list[AdvisoryCorrelation]
    cross_source_correlations: list[dict[str, Any]]
    safe_validation_summary: dict[str, Any]
    rejected_false_positives: list[dict[str, Any]]
    remaining_uncertainties: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
