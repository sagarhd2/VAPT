import http.server
import os
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from backend.research.analyzer import run_deep_research_pipeline
from backend.research.models import (
    CodeEvidence,
    DependencyRecord,
    RootCauseBreakdown,
    SafeValidationResult,
    VulnerabilityHypothesis,
)
from backend.research.quality_control import validate_hypothesis_quality
from backend.research.safe_validator import verify_benign_local_http_reflection
from backend.research.vuln_intel import correlate_known_vulnerabilities

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class _LabReflectionHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query).get("q", [""])[0]
        if parsed.path == "/lab/search":
            body = f"<html><body>Query: {q}</body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/lab/encoded-search":
            safe = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            body = f"<html><body>Query: {safe}</body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class TestPhase4DeepResearch(unittest.TestCase):
    def test_multilang_ast_and_counterfactual_suppression(self) -> None:
        report = run_deep_research_pipeline(
            workspace_root=WORKSPACE_ROOT,
            requested_scope="tests/fixtures/vuln_training_app",
            enable_osv_lookup=False,
            enable_benign_local_http=False,
        )

        titles = [h.title for h in report.hypotheses]
        self.assertTrue(any("Dynamic SQL Query Construction" in t for t in titles))
        self.assertTrue(any("yaml.load" in t for t in titles))
        self.assertTrue(any("Path Traversal" in t for t in titles))
        self.assertTrue(any("hashlib.md5" in t for t in titles))
        self.assertTrue(any("Direct PHP SQL Query" in t for t in titles))
        self.assertTrue(any("PHP Insecure Deserialization" in t for t in titles))
        self.assertTrue(any("Dynamic Shell Command Construction" in t for t in titles))
        self.assertTrue(any("Unencoded HTML Template Reflection" in t for t in titles))

        # Verify /diag reflection at routes.js:7 wasn't suppressed by adjacent /safe-note
        diag_hyp = next((h for h in report.hypotheses if "Unencoded HTML Template Reflection" in h.title), None)
        self.assertIsNotNone(diag_hyp)
        self.assertIsNotNone(diag_hyp.code_evidence)
        self.assertTrue(diag_hyp.code_evidence.file_path.endswith("routes.js"))

        # Verify safe counterfactuals were suppressed into rejected_false_positives
        suppressed_lines = {fp["line"] for fp in report.rejected_false_positives}
        self.assertIn(17, suppressed_lines)  # parameterized cur.execute in app.py
        self.assertIn(37, suppressed_lines)  # commonpath-guarded os.path.join in app.py
        self.assertIn(16, suppressed_lines)  # htmlspecialchars echo in handler.php
        self.assertIn(14, suppressed_lines)  # escaped /safe-note in routes.js

    def test_cve_version_matching_rejection_and_backports(self) -> None:
        deps = [
            DependencyRecord(name="express", ecosystem="npm", declared_spec="4.18.2", resolved_version="4.18.2", manifest_file="package.json"),
            DependencyRecord(name="lodash", ecosystem="npm", declared_spec="4.17.21", resolved_version="4.17.21", manifest_file="package.json"),
            DependencyRecord(name="pyyaml", ecosystem="PyPI", declared_spec="5.3.1+deb11u1", resolved_version="5.3.1+deb11u1", manifest_file="requirements.txt"),
            DependencyRecord(name="requests", ecosystem="PyPI", declared_spec="*", resolved_version=None, manifest_file="requirements.txt"),
        ]
        matched, rejected = correlate_known_vulnerabilities(deps, [], enable_osv_lookup=False)

        matched_cves = {m.cve_id: m for m in matched}
        rejected_cves = {r.cve_id: r for r in rejected}

        self.assertIn("CVE-2024-43796", matched_cves)
        self.assertEqual(matched_cves["CVE-2024-43796"].match_status, "VERSION_MATCH_UNCONFIRMED_EXPLOITABILITY")
        self.assertIn("CVE-2020-14343", matched_cves)
        self.assertEqual(matched_cves["CVE-2020-14343"].match_status, "VERSION_MATCH_BACKPORT_POSSIBLE")
        self.assertEqual(matched_cves["CVE-2020-14343"].match_confidence, "MEDIUM")

        self.assertIn("CVE-2021-23337", rejected_cves)
        self.assertEqual(rejected_cves["CVE-2021-23337"].match_status, "NOT_AFFECTED_FIXED_VERSION")
        self.assertIn("CVE-2023-32681", rejected_cves)
        self.assertEqual(rejected_cves["CVE-2023-32681"].match_status, "VERSION_UNKNOWN_REJECTED")

    def test_quality_control_strips_fabricated_cve_and_downgrades_confirmed(self) -> None:
        hyp = VulnerabilityHypothesis(
            finding_id="DR-TEST-QC",
            title="Dependency Test",
            category="Dependencies",
            affected_component="express",
            severity="HIGH",
            confidence="LOW",
            validation_status="CONFIRMED",
            code_evidence=CodeEvidence(
                file_path="tests/fixtures/vuln_training_app/routes.js",
                line_start=9999,
                line_end=10000,
                snippet="fake()",
                language="javascript",
                context_summary="",
            ),
            suspicious_behavior="Test",
            security_impact="Test",
            recommended_safe_validation="Manual review",
            remediation="Patch",
            root_cause=RootCauseBreakdown(
                involved_component="express",
                security_assumption="n/a",
                influencing_input_or_state="n/a",
                missing_validation_or_protection="n/a",
                expected_behavior="n/a",
                divergent_evidence="n/a",
                required_conditions="n/a",
                potential_impact="n/a",
                remaining_uncertainties="n/a",
            ),
            supporting_evidence=[],
            related_cve_ids=["CVE-9999-12345"],
            safe_validation=SafeValidationResult(
                method="source_code_review",
                executed=True,
                outcome="inconclusive",
                details="Out of bounds",
            ),
        )

        verdict = validate_hypothesis_quality(hyp, verified_advisories=[], workspace_root=WORKSPACE_ROOT)
        self.assertFalse(verdict.passed)
        self.assertNotEqual(hyp.validation_status, "CONFIRMED")
        self.assertEqual(hyp.related_cve_ids, [])
        self.assertGreaterEqual(len(verdict.hallucination_flags), 2)
        self.assertIsNotNone(verdict.downgrade_reason)

    def test_benign_local_http_reflection_check(self) -> None:
        server = http.server.HTTPServer(("127.0.0.1", 0), _LabReflectionHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res = verify_benign_local_http_reflection(f"http://127.0.0.1:{port}/lab")
            self.assertIsNotNone(res)
            self.assertEqual(res.method, "benign_local_fixture_check")
            self.assertEqual(res.outcome, "verified_vulnerable_pattern")

            # Non-localhost URL must be strictly refused
            self.assertIsNone(verify_benign_local_http_reflection("https://example.com/lab"))
        finally:
            server.shutdown()
            server.server_close()

    def test_workspace_boundary_blocks_path_traversal(self) -> None:
        with self.assertRaises(ValueError):
            run_deep_research_pipeline(
                workspace_root=WORKSPACE_ROOT,
                requested_scope="../../etc/passwd",
            )


if __name__ == "__main__":
    unittest.main()
