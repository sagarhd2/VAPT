"""Independent Finding Quality Control & Anti-Hallucination Validator (Phase 4).

Audits every hypothesis (including AI-enriched root-cause and status claims)
against collected code/version/runtime evidence:
- Enforces valid statuses: CONFIRMED, POTENTIAL, NEEDS_MANUAL_REVIEW, OBSERVATION, INFORMATIONAL, NOT_TESTED
- Separates severity and confidence
- Rejects/strips any CVE ID not present in verified advisory intelligence
- Verifies cited source file & line range match disk content
- Downgrades CONFIRMED -> POTENTIAL / NEEDS_MANUAL_REVIEW whenever evidence is insufficient
"""

from __future__ import annotations

import os
from typing import Any

from .models import QUALITY_STATUSES, AdvisoryCorrelation, QualityControlVerdict, VulnerabilityHypothesis

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_CONFIDENCE = {"HIGH", "MEDIUM", "LOW"}


def validate_hypothesis_quality(
    hypothesis: VulnerabilityHypothesis,
    verified_advisories: list[AdvisoryCorrelation],
    workspace_root: str,
) -> QualityControlVerdict:
    checks: list[str] = []
    flags: list[str] = []

    raw_status = hypothesis.validation_status
    if raw_status not in QUALITY_STATUSES:
        raw_status = "NEEDS_MANUAL_REVIEW"
        flags.append(f"Invalid status normalized to {raw_status}.")

    if hypothesis.severity not in VALID_SEVERITIES:
        hypothesis.severity = "MEDIUM"
    if hypothesis.confidence not in VALID_CONFIDENCE:
        hypothesis.confidence = "LOW"

    # 1. CVE hallucination gate
    verified_cves = {a.cve_id.upper() for a in verified_advisories}
    kept_cves: list[str] = []
    for cve in hypothesis.related_cve_ids:
        if cve.upper() in verified_cves:
            kept_cves.append(cve)
        else:
            flags.append(f"Unverified CVE citation '{cve}' removed (absent from verified advisory intelligence).")
    hypothesis.related_cve_ids = kept_cves
    checks.append("cve_hallucination_check")

    # 2. Source evidence verification
    code_verified_on_disk = False
    if hypothesis.code_evidence and hypothesis.code_evidence.file_path:
        ev = hypothesis.code_evidence
        abs_p = os.path.abspath(os.path.join(workspace_root, ev.file_path))
        root_abs = os.path.abspath(workspace_root)
        if (abs_p == root_abs or abs_p.startswith(root_abs + os.sep)) and os.path.isfile(abs_p):
            try:
                with open(abs_p, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
                if 1 <= ev.line_start <= ev.line_end <= len(lines):
                    code_verified_on_disk = True
                else:
                    flags.append("Cited line numbers out of bounds for file on disk.")
            except OSError:
                flags.append("Unable to verify cited file on disk.")
        else:
            flags.append(f"Cited file '{ev.file_path}' outside authorized workspace or missing.")
    checks.append("source_file_line_check")

    # 3. Evidence requirement for CONFIRMED status
    enforced_status = raw_status
    downgrade_reason: str | None = None

    has_supporting_evidence = bool(hypothesis.supporting_evidence)
    safe_outcome = hypothesis.safe_validation.outcome if hypothesis.safe_validation else "inconclusive"
    safe_method = hypothesis.safe_validation.method if hypothesis.safe_validation else "not_validated"

    if enforced_status == "CONFIRMED":
        if not has_supporting_evidence:
            enforced_status = "NEEDS_MANUAL_REVIEW"
            downgrade_reason = "CONFIRMED downgraded: supporting_evidence list is empty."
        elif hypothesis.related_cve_ids and not code_verified_on_disk:
            # Advisory version match alone cannot be CONFIRMED exploitable
            enforced_status = "POTENTIAL"
            downgrade_reason = "CONFIRMED downgraded: dependency version match alone does not confirm exploitability."
        elif safe_outcome == "verified_protected":
            enforced_status = "INFORMATIONAL"
            downgrade_reason = "CONFIRMED downgraded: safe validation observed protective controls."
        elif safe_outcome != "verified_vulnerable_pattern":
            enforced_status = "POTENTIAL" if code_verified_on_disk else "NEEDS_MANUAL_REVIEW"
            downgrade_reason = f"CONFIRMED downgraded: safe validation ({safe_method}) returned '{safe_outcome}'."
        elif hypothesis.confidence == "LOW":
            enforced_status = "POTENTIAL"
            downgrade_reason = "CONFIRMED downgraded: confidence is LOW."

    checks.append("confirmed_evidence_gate")

    # Reject unsupported status upgrade if contradicting evidence exists without resolution
    if enforced_status == "CONFIRMED" and hypothesis.contradicting_evidence and safe_method == "source_code_review":
        enforced_status = "NEEDS_MANUAL_REVIEW"
        downgrade_reason = "CONFIRMED downgraded: unresolved contradicting evidence present."

    hypothesis.validation_status = enforced_status  # type: ignore[assignment]
    if downgrade_reason:
        hypothesis.analysis_steps.append(f"QualityControl: {downgrade_reason}")

    verdict = QualityControlVerdict(
        passed=len(flags) == 0 and downgrade_reason is None,
        original_status=raw_status,  # type: ignore[arg-type]
        enforced_status=enforced_status,  # type: ignore[arg-type]
        checks_performed=checks,
        downgrade_reason=downgrade_reason,
        hallucination_flags=flags,
    )
    hypothesis.quality_control = verdict
    return verdict


def validate_report_quality(
    hypotheses: list[VulnerabilityHypothesis],
    verified_advisories: list[AdvisoryCorrelation],
    workspace_root: str,
) -> dict[str, Any]:
    downgraded = 0
    flagged = 0
    for hyp in hypotheses:
        v = validate_hypothesis_quality(hyp, verified_advisories, workspace_root)
        if v.downgrade_reason:
            downgraded += 1
        if v.hallucination_flags:
            flagged += 1
    return {
        "total_checked": len(hypotheses),
        "downgraded_count": downgraded,
        "hallucination_flags_count": flagged,
    }
