"""CLI bridge invoked by Node/Express server for Phase 4 Deep Vulnerability Research."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

# Ensure repo root is importable when invoked directly as `python3 backend/research/cli.py`
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from backend.research.analyzer import run_deep_research_pipeline
from backend.research.models import (
    AdvisoryCorrelation,
    CodeEvidence,
    RootCauseBreakdown,
    SafeValidationResult,
    VulnerabilityHypothesis,
)
from backend.research.quality_control import validate_report_quality


def _dict_to_hypothesis(raw: dict[str, Any]) -> VulnerabilityHypothesis:
    ce_raw = raw.get("code_evidence")
    ce = CodeEvidence(**ce_raw) if isinstance(ce_raw, dict) else None
    rc_raw = raw.get("root_cause") or {}
    rc = RootCauseBreakdown(
        involved_component=str(rc_raw.get("involved_component") or raw.get("affected_component") or ""),
        security_assumption=str(rc_raw.get("security_assumption") or ""),
        influencing_input_or_state=str(rc_raw.get("influencing_input_or_state") or ""),
        missing_validation_or_protection=str(rc_raw.get("missing_validation_or_protection") or ""),
        expected_behavior=str(rc_raw.get("expected_behavior") or ""),
        divergent_evidence=str(rc_raw.get("divergent_evidence") or ""),
        required_conditions=str(rc_raw.get("required_conditions") or ""),
        potential_impact=str(rc_raw.get("potential_impact") or ""),
        remaining_uncertainties=str(rc_raw.get("remaining_uncertainties") or ""),
    )
    sv_raw = raw.get("safe_validation")
    sv = SafeValidationResult(**sv_raw) if isinstance(sv_raw, dict) else None
    return VulnerabilityHypothesis(
        finding_id=str(raw.get("finding_id") or "DR-HYP-000"),
        title=str(raw.get("title") or ""),
        category=str(raw.get("category") or "General"),
        affected_component=str(raw.get("affected_component") or ""),
        severity=str(raw.get("severity") or "MEDIUM"),  # type: ignore[arg-type]
        confidence=str(raw.get("confidence") or "LOW"),  # type: ignore[arg-type]
        validation_status=str(raw.get("validation_status") or "NEEDS_MANUAL_REVIEW"),  # type: ignore[arg-type]
        code_evidence=ce,
        suspicious_behavior=str(raw.get("suspicious_behavior") or ""),
        security_impact=str(raw.get("security_impact") or ""),
        recommended_safe_validation=str(raw.get("recommended_safe_validation") or ""),
        remediation=str(raw.get("remediation") or ""),
        root_cause=rc,
        supporting_evidence=list(raw.get("supporting_evidence") or []),
        contradicting_evidence=list(raw.get("contradicting_evidence") or []),
        analysis_steps=list(raw.get("analysis_steps") or []),
        related_cve_ids=list(raw.get("related_cve_ids") or []),
        safe_validation=sv,
        final_conclusion=str(raw.get("final_conclusion") or ""),
        revisit_count=int(raw.get("revisit_count") or 0),
    )


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError as exc:
        sys.stderr.write(f"Invalid JSON input: {exc}\n")
        return 2

    mode = payload.get("mode", "analyze")
    workspace_root = str(payload.get("workspace_root") or REPO_ROOT)

    if mode == "analyze":
        scope = str(payload.get("codebase_scope") or "server/labRoutes.ts")
        scan_context = payload.get("scan_context") or {}
        enable_osv = bool(payload.get("enable_osv_lookup", False))
        enable_local_http = bool(payload.get("enable_benign_local_http", False))
        report = run_deep_research_pipeline(
            workspace_root=workspace_root,
            requested_scope=scope,
            scan_context=scan_context,
            enable_osv_lookup=enable_osv,
            enable_benign_local_http=enable_local_http,
        )
        qc_summary = validate_report_quality(report.hypotheses, report.advisory_correlations, workspace_root)
        out = report.to_dict()
        out["quality_control_summary"] = qc_summary
        print(json.dumps(out))
        return 0

    if mode == "validate_qc":
        hyps_raw = payload.get("hypotheses") or []
        advs_raw = payload.get("advisories") or []
        hyps = [_dict_to_hypothesis(h) for h in hyps_raw]
        advs = [AdvisoryCorrelation(**a) for a in advs_raw]
        qc_summary = validate_report_quality(hyps, advs, workspace_root)
        from dataclasses import asdict
        print(json.dumps({"hypotheses": [asdict(h) for h in hyps], "quality_control_summary": qc_summary}))
        return 0

    sys.stderr.write(f"Unsupported mode: {mode}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
