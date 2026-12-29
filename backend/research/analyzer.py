"""Deep Multi-Level Application & Multi-Language Source-Code Analyzer (Phase 4).

Performs 10-level defensive security research on authorized local codebases and
associated scan telemetry:
1. Software and framework identification
2. Dependency and version analysis
3. Multi-language AST/context static code analysis (Python AST, JS/TS, PHP)
4. Configuration analysis
5. Input-handling analysis
6. Authentication and authorization logic review
7. Memory and resource-management pattern review
8. Error-handling analysis
9. Security-boundary analysis
10. Advisory correlation & cross-source linking
"""

from __future__ import annotations

import ast
from dataclasses import asdict
import json
import os
import re
from typing import Any, Optional

from .models import (
    AdvisoryCorrelation,
    CodeEvidence,
    DeepResearchReport,
    DependencyRecord,
    RootCauseBreakdown,
    SecuritySensitiveComponent,
    SoftwareComponent,
    VulnerabilityHypothesis,
)
from .safe_validator import run_safe_validation
from .vuln_intel import correlate_known_vulnerabilities

IGNORED_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        "dist",
        "build",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        "data",
    }
)

MAX_ANALYZED_FILES = 160
MAX_FILE_BYTES = 256 * 1024


def validate_authorized_scope(workspace_root: str, requested_scope: str) -> str:
    """Resolve and enforce strictly bounded local workspace path."""
    root_abs = os.path.abspath(workspace_root)
    rel = (requested_scope or ".").strip() or "."
    if os.path.isabs(rel):
        candidate = os.path.abspath(rel)
    else:
        candidate = os.path.abspath(os.path.join(root_abs, rel))

    if not (candidate == root_abs or candidate.startswith(root_abs + os.sep)):
        raise ValueError(f"Scope '{requested_scope}' escapes authorized workspace root.")
    if not os.path.exists(candidate):
        raise ValueError(f"Authorized scope path does not exist: '{requested_scope}'.")
    return candidate


def _rel_path(workspace_root: str, abs_path: str) -> str:
    return os.path.relpath(abs_path, os.path.abspath(workspace_root)).replace(os.sep, "/")


def _collect_files(scope_abs: str) -> list[str]:
    if os.path.isfile(scope_abs):
        return [scope_abs]
    collected: list[str] = []
    for root, dirs, files in os.walk(scope_abs):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS and not d.startswith("."))
        for fname in sorted(files):
            full = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()
            if ext in {".py", ".js", ".ts", ".tsx", ".jsx", ".php", ".json", ".txt", ".toml", ".env"} or fname in {
                "requirements.txt",
                "package.json",
                "composer.json",
                "pyproject.toml",
            }:
                try:
                    if os.path.getsize(full) <= MAX_FILE_BYTES:
                        collected.append(full)
                except OSError:
                    continue
            if len(collected) >= MAX_ANALYZED_FILES:
                return collected
    return collected


def _read_lines(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.readlines()


def _snippet(lines: list[str], start: int, end: int) -> str:
    s = max(1, start)
    e = min(len(lines), end)
    return "".join(lines[s - 1 : e]).rstrip()


# ---------------------------------------------------------------------------
# 1 & 2. Software, Framework & Dependency Analysis
# ---------------------------------------------------------------------------

def extract_dependencies_and_software(
    files: list[str],
    workspace_root: str,
    scan_context: dict[str, Any],
) -> tuple[list[DependencyRecord], list[SoftwareComponent]]:
    deps: list[DependencyRecord] = []
    software: list[SoftwareComponent] = []
    seen_sw: set[str] = set()

    def add_sw(name: str, category: str, runtime: str, ver: Optional[str], src: str, purpose: str, conf: str = "HIGH") -> None:
        key = f"{name.lower()}:{ver or ''}"
        if key in seen_sw:
            return
        seen_sw.add(key)
        software.append(
            SoftwareComponent(
                name=name,
                category=category,
                language_or_runtime=runtime,
                version=ver,
                detection_source=src,
                purpose=purpose,
                confidence=conf,  # type: ignore[arg-type]
            )
        )

    for fpath in files:
        base = os.path.basename(fpath)
        rel = _rel_path(workspace_root, fpath)

        if base == "package.json":
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    raw = fh.read()
                pkg = json.loads(raw)
                for section in ("dependencies", "devDependencies"):
                    for name, spec in (pkg.get(section) or {}).items():
                        clean_ver = str(spec).lstrip("^~>=< ")
                        is_custom = any(tok in str(spec).lower() for tok in ("git+", "file:", "workspace:", "link:", "custom", "local"))
                        deps.append(
                            DependencyRecord(
                                name=str(name),
                                ecosystem="npm",
                                declared_spec=str(spec),
                                resolved_version=clean_ver if re.search(r"\d+\.\d+", clean_ver) else None,
                                manifest_file=rel,
                                is_custom_or_local_build=is_custom,
                                backport_or_build_note="Local/custom package reference" if is_custom else None,
                            )
                        )
                        if name.lower() in {"express", "react", "vite", "fastify", "next", "better-sqlite3", "axios", "lodash"}:
                            add_sw(name, "Web Framework / Library", "Node.js / TypeScript", str(spec), f"Manifest ({rel})", f"Application dependency ({section}).")
            except (OSError, ValueError):
                pass

        elif base == "requirements.txt":
            try:
                for idx, line in enumerate(_read_lines(fpath), start=1):
                    stripped = line.split("#", 1)[0].strip()
                    if not stripped:
                        continue
                    m = re.match(r"^([A-Za-z0-9_.-]+)\s*([=<>!~]=?)?\s*([A-Za-z0-9_.*+-]+)?", stripped)
                    if not m:
                        continue
                    pkg_name = m.group(1)
                    op = m.group(2) or ""
                    ver = m.group(3)
                    is_custom = bool(ver and any(t in ver.lower() for t in ("ubuntu", "deb", "local", "dev", "custom")))
                    deps.append(
                        DependencyRecord(
                            name=pkg_name,
                            ecosystem="PyPI",
                            declared_spec=stripped,
                            resolved_version=ver if op == "==" else ver,
                            manifest_file=rel,
                            line_number=idx,
                            is_custom_or_local_build=is_custom,
                            backport_or_build_note="Custom/distro package tag" if is_custom else None,
                        )
                    )
                    if pkg_name.lower() in {"flask", "django", "fastapi", "werkzeug", "jinja2", "pyyaml", "requests", "sqlalchemy"}:
                        add_sw(pkg_name, "Python Framework / Package", "Python", ver, f"Manifest ({rel}:{idx})", "Python backend/library dependency.")
            except OSError:
                pass

        elif base == "composer.json":
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    pkg = json.loads(fh.read())
                for section in ("require", "require-dev"):
                    for name, spec in (pkg.get(section) or {}).items():
                        if name == "php":
                            add_sw("PHP", "Runtime", "PHP", str(spec), f"Manifest ({rel})", "PHP runtime requirement.")
                            continue
                        clean_ver = str(spec).lstrip("^~>=< v")
                        deps.append(
                            DependencyRecord(
                                name=str(name),
                                ecosystem="Packagist",
                                declared_spec=str(spec),
                                resolved_version=clean_ver if re.search(r"\d+\.\d+", clean_ver) else None,
                                manifest_file=rel,
                            )
                        )
                        if any(fw in name.lower() for fw in ("laravel", "symfony", "slim", "guzzle")):
                            add_sw(name, "PHP Framework / Library", "PHP", str(spec), f"Manifest ({rel})", "PHP dependency.")
            except (OSError, ValueError):
                pass

    # Merge runtime technologies from scan_context (HTTP headers, tech scanner)
    for tech in scan_context.get("technologies") or []:
        if isinstance(tech, dict) and tech.get("name"):
            add_sw(
                str(tech["name"]),
                str(tech.get("category") or "Runtime Technology"),
                "HTTP / Runtime",
                tech.get("version"),
                f"Runtime Telemetry ({tech.get('method') or 'Header'})",
                "Observed in HTTP response / runtime fingerprint.",
                str(tech.get("confidence") or "MEDIUM"),
            )

    return deps, software


# ---------------------------------------------------------------------------
# 3. Context-Aware Multi-Language Source Code Analysis
# ---------------------------------------------------------------------------

def _make_hypothesis(
    idx: int,
    title: str,
    category: str,
    component: str,
    severity: str,
    confidence: str,
    status: str,
    evidence: CodeEvidence,
    suspicious: str,
    impact: str,
    validation_rec: str,
    remediation: str,
    root_cause: RootCauseBreakdown,
    supporting: list[str],
    contradicting: Optional[list[str]] = None,
) -> VulnerabilityHypothesis:
    return VulnerabilityHypothesis(
        finding_id=f"DR-HYP-{idx:03d}",
        title=title,
        category=category,
        affected_component=component,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        validation_status=status,  # type: ignore[arg-type]
        code_evidence=evidence,
        suspicious_behavior=suspicious,
        security_impact=impact,
        recommended_safe_validation=validation_rec,
        remediation=remediation,
        root_cause=root_cause,
        supporting_evidence=supporting,
        contradicting_evidence=contradicting or [],
        analysis_steps=[
            f"StaticAnalysis: Inspected {evidence.file_path}:{evidence.line_start}-{evidence.line_end} ({evidence.language}).",
            f"ContextEvaluation: Guards observed={evidence.sanitization_or_guards_observed or ['none']}.",
        ],
        final_conclusion=f"Initial research hypothesis classified as {status} pending non-destructive validation.",
    )


class _PythonAstAuditor(ast.NodeVisitor):
    """Real Python AST auditor inspecting execution & sanitization context per function."""

    def __init__(self, rel_path: str, lines: list[str], next_id_fn) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.next_id = next_id_fn
        self.hypotheses: list[VulnerabilityHypothesis] = []
        self.rejected_false_positives: list[dict[str, Any]] = []
        self.sensitive_components: list[SecuritySensitiveComponent] = []
        self._current_func: Optional[ast.FunctionDef | ast.AsyncFunctionDef] = None

    def _func_text(self, node: ast.AST) -> str:
        start = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", start)
        return _snippet(self.lines, start, end)

    def _has_route_or_auth_context(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, bool]:
        decs = [ast.unparse(d) if hasattr(ast, "unparse") else "" for d in fn.decorator_list]
        dec_blob = " ".join(decs).lower()
        is_route = any(k in dec_blob for k in ("route", ".get", ".post", ".put", ".delete"))
        has_auth = any(k in dec_blob for k in ("login_required", "auth", "require_role", "permission", "jwt"))
        body_blob = self._func_text(fn).lower()
        if any(k in body_blob for k in ("current_user", "verify_token", "session.get('user", "is_authenticated", "require_auth")):
            has_auth = True
        return is_route, has_auth

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._inspect_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._inspect_function(node)

    def _inspect_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev = self._current_func
        self._current_func = node
        is_route, has_auth = self._has_route_or_auth_context(node)
        fn_src = self._func_text(node)
        fn_lower = fn_src.lower()
        end_line = getattr(node, "end_lineno", node.lineno)

        sec_ops: list[str] = []
        if "execute" in fn_lower or "select " in fn_lower:
            sec_ops.append("Database Query Execution")
        if "open(" in fn_lower or "path" in fn_lower:
            sec_ops.append("File System Access")
        if "yaml." in fn_lower or "pickle." in fn_lower:
            sec_ops.append("Deserialization")
        if is_route:
            sec_ops.append("HTTP Route Handler")
        if "password" in fn_lower or "hash" in fn_lower or "token" in fn_lower:
            sec_ops.append("Authentication / Cryptography")

        if sec_ops:
            self.sensitive_components.append(
                SecuritySensitiveComponent(
                    component_name=node.name,
                    component_type="Python Route/Function" if is_route else "Python Function",
                    file_path=self.rel_path,
                    line_start=node.lineno,
                    line_end=end_line,
                    purpose=ast.get_docstring(node) or f"Handles {', '.join(sec_ops).lower()} in {self.rel_path}.",
                    security_operations=sec_ops,
                    trust_boundaries=["Untrusted HTTP input -> Server handler"] if is_route else ["Caller arguments -> Internal sink"],
                )
            )

        # Missing auth check on sensitive route (admin/delete/update/export)
        if is_route and not has_auth and any(k in node.name.lower() or k in fn_lower for k in ("admin", "delete", "update_role", "config", "users")):
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=min(end_line, node.lineno + 10),
                snippet=_snippet(self.lines, node.lineno, min(end_line, node.lineno + 10)),
                language="python",
                context_summary=f"Route handler '{node.name}' exposes privileged/state-changing naming without visible auth decorator or session check.",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    f"Missing Authorization Guard Indicator in Route '{node.name}'",
                    "Authentication & Authorization",
                    f"{self.rel_path}:{node.name}",
                    "HIGH",
                    "MEDIUM",
                    "POTENTIAL",
                    ev,
                    f"Handler '{node.name}' lacks an authentication/authorization decorator or session check in function scope.",
                    "Unauthenticated or low-privilege callers could invoke administrative or state-changing functionality if not enforced by global middleware.",
                    "Verify Flask/FastAPI before_request/Depends middleware and write an anonymous vs admin unit test.",
                    "Enforce explicit authentication and role-based authorization decorators/dependencies on sensitive handlers.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.name}",
                        security_assumption="Assumes caller is already authorized or global middleware enforces access control.",
                        influencing_input_or_state="Incoming HTTP request session/headers.",
                        missing_validation_or_protection="No visible @login_required / role check inside route handler.",
                        expected_behavior="Unauthenticated or non-admin requests receive HTTP 401/403.",
                        divergent_evidence=f"Route '{node.name}' executes directly without local authorization guard.",
                        required_conditions="No global before_request/router-level auth enforcement covers this path.",
                        potential_impact="Unauthorized access to sensitive administrative or data-mutating actions.",
                        remaining_uncertainties="Router-level or gateway-level middleware outside this file could still enforce auth.",
                    ),
                    [f"AST inspected route '{node.name}' at {self.rel_path}:{node.lineno}-{end_line}."],
                )
            )

        # Resource management: open() without 'with' and without .close()
        has_open = False
        has_with_open = False
        for sub in ast.walk(node):
            if isinstance(sub, ast.With):
                for item in sub.items:
                    if isinstance(item.context_expr, ast.Call) and getattr(item.context_expr.func, "id", "") == "open":
                        has_with_open = True
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "open":
                has_open = True
        if has_open and not has_with_open and ".close()" not in fn_lower:
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=min(end_line, node.lineno + 12),
                snippet=_snippet(self.lines, node.lineno, min(end_line, node.lineno + 12)),
                language="python",
                context_summary=f"Function '{node.name}' calls open() without a 'with' context manager or visible .close().",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    f"Unmanaged File Descriptor / Resource Leak in '{node.name}'",
                    "Resource & Memory Management",
                    f"{self.rel_path}:{node.name}",
                    "LOW",
                    "HIGH",
                    "POTENTIAL",
                    ev,
                    "open() is invoked outside a context manager without deterministic cleanup on exceptions.",
                    "Repeated invocations or exceptions can exhaust file descriptors (DoS / resource starvation).",
                    "Review exception paths in a unit test checking open file descriptor cleanup.",
                    "Wrap file operations in 'with open(...) as fh:' so descriptors are deterministically closed.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.name}",
                        security_assumption="Assumes garbage collection closes descriptors promptly without exception leaks.",
                        influencing_input_or_state="Request frequency and exception paths in file-handling code.",
                        missing_validation_or_protection="Missing 'with' context manager or try/finally .close().",
                        expected_behavior="File handles close deterministically on normal exit and error.",
                        divergent_evidence=f"open() detected in '{node.name}' without 'with' or .close().",
                        required_conditions="Sustained traffic or early return/exception before GC finalization.",
                        potential_impact="File descriptor exhaustion leading to service unavailability.",
                        remaining_uncertainties="Caller wrapper could theoretically manage returned handle if returned.",
                    ),
                    [f"AST verified open() call without With/close in {self.rel_path}:{node.lineno}."],
                )
            )

        # TOCTOU race-condition indicator: os.path.exists -> open
        if "os.path.exists" in fn_lower and "open(" in fn_lower and "lock" not in fn_lower:
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=min(end_line, node.lineno + 12),
                snippet=_snippet(self.lines, node.lineno, min(end_line, node.lineno + 12)),
                language="python",
                context_summary=f"Check-then-act file access (os.path.exists followed by open) without locking in '{node.name}'.",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    f"TOCTOU Race-Condition Pattern in '{node.name}'",
                    "Race Condition & Resource Safety",
                    f"{self.rel_path}:{node.name}",
                    "MEDIUM",
                    "MEDIUM",
                    "NEEDS_MANUAL_REVIEW",
                    ev,
                    "File existence check precedes open() without atomic creation flags (os.open O_CREAT|O_EXCL) or locking.",
                    "Concurrent requests or local filesystem changes between check and open could alter target file state.",
                    "Review concurrency model and replace check-then-act with atomic file operations.",
                    "Use atomic open/creation (O_CREAT|O_EXCL or try/except FileExistsError) or thread/file locks.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.name}",
                        security_assumption="Assumes filesystem state remains unchanged between os.path.exists() and open().",
                        influencing_input_or_state="Concurrent execution timing.",
                        missing_validation_or_protection="Missing atomic open flags or synchronization lock.",
                        expected_behavior="File state check and open occur atomically.",
                        divergent_evidence="Separate os.path.exists() and open() calls observed in same function.",
                        required_conditions="Concurrent requests or local shared directory access.",
                        potential_impact="Data corruption, unintended overwrite, or symlink/file race conditions.",
                        remaining_uncertainties="Single-worker sequential execution may reduce practical reachability.",
                    ),
                    [f"AST detected os.path.exists + open pattern in {self.rel_path}:{node.lineno}-{end_line}."],
                )
            )

        self.generic_visit(node)
        self._current_func = prev

    def visit_Call(self, node: ast.Call) -> None:
        func_name = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
        fn_ctx_text = self._func_text(self._current_func) if self._current_func else _snippet(self.lines, max(1, node.lineno - 4), node.lineno + 4)
        fn_ctx_lower = fn_ctx_text.lower()

        # 1. SQL Injection via string formatting/concatenation in .execute()
        if func_name.endswith(".execute") and node.args:
            arg0 = node.args[0]
            is_dynamic = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format"
            )
            if is_dynamic:
                ev = CodeEvidence(
                    file_path=self.rel_path,
                    line_start=node.lineno,
                    line_end=getattr(node, "end_lineno", node.lineno),
                    snippet=_snippet(self.lines, max(1, node.lineno - 2), getattr(node, "end_lineno", node.lineno) + 1),
                    language="python",
                    context_summary=f"Dynamic string interpolation/concatenation passed as SQL query to {func_name}.",
                )
                self.hypotheses.append(
                    _make_hypothesis(
                        self.next_id(),
                        f"Dynamic SQL Query Construction in {func_name}",
                        "Input Handling & Injection",
                        f"{self.rel_path}:{node.lineno}",
                        "HIGH",
                        "HIGH",
                        "POTENTIAL",
                        ev,
                        f"{func_name} receives an interpolated/concatenated SQL string instead of bound parameters.",
                        "If caller-controlled input reaches the interpolated variable, attackers could alter SQL query logic.",
                        "Inspect caller input flow and confirm parameterized placeholders in a unit test.",
                        "Pass parameterized bindings: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
                        RootCauseBreakdown(
                            involved_component=f"{self.rel_path}:{node.lineno}",
                            security_assumption="Assumes interpolated expression cannot alter SQL syntax.",
                            influencing_input_or_state="Variables interpolated into SQL string argument.",
                            missing_validation_or_protection="Parameterized query binding absent in execute() call.",
                            expected_behavior="SQL command structure and data values remain strictly separated.",
                            divergent_evidence=f"AST detected dynamic {type(arg0).__name__} passed to {func_name}.",
                            required_conditions="Upstream caller supplies unvalidated string into query variable.",
                            potential_impact="Unauthorized database read/modification via SQL injection.",
                            remaining_uncertainties="Whether upstream caller restricts variable strictly to trusted constants.",
                        ),
                        [f"AST verified dynamic SQL expression at {self.rel_path}:{node.lineno}."],
                    )
                )
            elif len(node.args) >= 2:
                # Parameterized execute(sql, params) -> False-positive suppression record!
                self.rejected_false_positives.append(
                    {
                        "file_path": self.rel_path,
                        "line": node.lineno,
                        "pattern": func_name,
                        "reason": "Parameterized query arguments supplied; safely separates SQL structure from data.",
                    }
                )

        # 2. Insecure deserialization: pickle.loads / yaml.load without SafeLoader
        if func_name in {"pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load"}:
            has_safe_loader = func_name == "yaml.load" and any(
                kw.arg == "Loader" and "SafeLoader" in (ast.unparse(kw.value) if hasattr(ast, "unparse") else "")
                for kw in node.keywords
            )
            if has_safe_loader:
                self.rejected_false_positives.append(
                    {
                        "file_path": self.rel_path,
                        "line": node.lineno,
                        "pattern": func_name,
                        "reason": "yaml.load explicitly specifies SafeLoader.",
                    }
                )
            else:
                ev = CodeEvidence(
                    file_path=self.rel_path,
                    line_start=node.lineno,
                    line_end=getattr(node, "end_lineno", node.lineno),
                    snippet=_snippet(self.lines, max(1, node.lineno - 1), getattr(node, "end_lineno", node.lineno) + 1),
                    language="python",
                    context_summary=f"Unsafe deserialization call {func_name} without SafeLoader restriction.",
                )
                self.hypotheses.append(
                    _make_hypothesis(
                        self.next_id(),
                        f"Insecure Deserialization Pattern ({func_name})",
                        "Insecure Deserialization",
                        f"{self.rel_path}:{node.lineno}",
                        "HIGH",
                        "HIGH",
                        "POTENTIAL",
                        ev,
                        f"{func_name} can instantiate arbitrary Python objects if called on untrusted data.",
                        "Arbitrary object construction leading to denial of service or code execution if reachable by untrusted bytes.",
                        "Verify input origin and replace with yaml.safe_load() or JSON schema validation via unit test.",
                        "Use yaml.safe_load() or strict JSON/Pydantic parsing for untrusted input.",
                        RootCauseBreakdown(
                            involved_component=f"{self.rel_path}:{node.lineno}",
                            security_assumption="Assumes serialized payload originates exclusively from a trusted internal producer.",
                            influencing_input_or_state="Serialized payload passed to deserialization sink.",
                            missing_validation_or_protection="SafeLoader or type-safe parser (JSON) is not used.",
                            expected_behavior="Parser restricts output strictly to primitive data types.",
                            divergent_evidence=f"AST observed {func_name} without SafeLoader.",
                            required_conditions="Untrusted user or network payload reaches this call.",
                            potential_impact="Arbitrary object instantiation / application compromise.",
                            remaining_uncertainties="Whether input payload is cryptographically signed or strictly internal.",
                        ),
                        [f"AST detected {func_name} at {self.rel_path}:{node.lineno}."],
                    )
                )

        # 3. Path traversal: os.path.join / open with unvalidated path vs commonpath/is_relative_to guard
        if func_name in {"os.path.join", "open"} and self._current_func:
            if any(k in fn_ctx_lower for k in ("commonpath", "is_relative_to", "startswith(base", "secure_filename")):
                self.rejected_false_positives.append(
                    {
                        "file_path": self.rel_path,
                        "line": node.lineno,
                        "pattern": func_name,
                        "reason": "Path confinement / secure_filename guard detected in surrounding function context.",
                    }
                )
            elif func_name == "os.path.join" and any(k in fn_ctx_lower for k in ("request.", "filename", "user_path", "filepath")):
                ev = CodeEvidence(
                    file_path=self.rel_path,
                    line_start=node.lineno,
                    line_end=getattr(node, "end_lineno", node.lineno),
                    snippet=_snippet(self.lines, max(1, node.lineno - 2), getattr(node, "end_lineno", node.lineno) + 2),
                    language="python",
                    context_summary="os.path.join with user/filename-like variable without visible commonpath/is_relative_to confinement.",
                )
                self.hypotheses.append(
                    _make_hypothesis(
                        self.next_id(),
                        "Potential Path Traversal via Unconfined os.path.join()",
                        "File Handling & Path Traversal",
                        f"{self.rel_path}:{node.lineno}",
                        "HIGH",
                        "MEDIUM",
                        "POTENTIAL",
                        ev,
                        "os.path.join() discards base directory if second argument starts with '/' and permits '..' traversal unless canonicalized and bounded.",
                        "Unauthorized read/write outside intended directory.",
                        "Test path normalization with a benign '../' unit test confirming confinement enforcement.",
                        "Resolve canonical path via Path(base).resolve() and verify .is_relative_to(base_resolved).",
                        RootCauseBreakdown(
                            involved_component=f"{self.rel_path}:{node.lineno}",
                            security_assumption="Assumes filename argument is strictly a relative leaf name without '/' or '..'.",
                            influencing_input_or_state="Filename/path argument passed into os.path.join().",
                            missing_validation_or_protection="No canonicalization + base-prefix check (commonpath / is_relative_to) observed.",
                            expected_behavior="Resolved file path remains strictly inside configured base directory.",
                            divergent_evidence="os.path.join used near request/filename input without confinement guard.",
                            required_conditions="Caller can supply '../' or leading '/' in path input.",
                            potential_impact="Arbitrary local file read or overwrite within process permissions.",
                            remaining_uncertainties="Upstream sanitizer or allowlist outside this function may constrain characters.",
                        ),
                        [f"AST inspected os.path.join context at {self.rel_path}:{node.lineno}."],
                    )
                )

        # 4. Command execution / eval
        if func_name in {"eval", "exec", "os.system"} or (
            func_name.startswith("subprocess.")
            and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
        ):
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=getattr(node, "end_lineno", node.lineno),
                snippet=_snippet(self.lines, max(1, node.lineno - 1), getattr(node, "end_lineno", node.lineno) + 1),
                language="python",
                context_summary=f"Dangerous execution primitive '{func_name}' invoked.",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    f"Command / Dynamic Code Execution Sink ({func_name})",
                    "Input Handling & Execution Safety",
                    f"{self.rel_path}:{node.lineno}",
                    "HIGH",
                    "MEDIUM",
                    "NEEDS_MANUAL_REVIEW",
                    ev,
                    f"{func_name} invokes dynamic code or shell interpretation.",
                    "If untrusted input reaches arguments, command or code injection can occur.",
                    "Trace data flow from entrypoints via code review and unit tests (do not send live OS payloads).",
                    "Replace shell=True with argument-list subprocess.run([...], shell=False) and remove eval/exec.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.lineno}",
                        security_assumption="Assumes arguments contain no shell metacharacters or executable expressions.",
                        influencing_input_or_state="Arguments forwarded into execution call.",
                        missing_validation_or_protection="Missing shell=False parameterization or static allowlist.",
                        expected_behavior="Subprocesses run fixed binaries with strict argument arrays.",
                        divergent_evidence=f"AST found {func_name} invocation.",
                        required_conditions="Untrusted input reaches sink without strict validation.",
                        potential_impact="OS command or code execution under service account.",
                        remaining_uncertainties="Arguments may be hardcoded internal constants; requires caller trace.",
                    ),
                    [f"AST located {func_name} at {self.rel_path}:{node.lineno}."],
                )
            )

        # 5. Weak cryptography (MD5/SHA1 for password/token)
        if func_name in {"hashlib.md5", "hashlib.sha1"} and any(k in fn_ctx_lower for k in ("password", "passwd", "secret", "auth", "token")):
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=getattr(node, "end_lineno", node.lineno),
                snippet=_snippet(self.lines, max(1, node.lineno - 1), getattr(node, "end_lineno", node.lineno) + 1),
                language="python",
                context_summary=f"Legacy digest {func_name} used in authentication/password context.",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    f"Weak Cryptographic Hash ({func_name}) in Credential Context",
                    "Cryptography & Secrets",
                    f"{self.rel_path}:{node.lineno}",
                    "MEDIUM",
                    "HIGH",
                    "POTENTIAL",
                    ev,
                    f"{func_name} is fast and unsalted by default, unsuitable for password storage.",
                    "Offline brute-force / rainbow-table recovery if password hashes leak.",
                    "Verify via unit test that password hashing uses Argon2id/scrypt/bcrypt with unique per-user salts.",
                    "Replace with hashlib.scrypt, bcrypt, or argon2-cffi.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.lineno}",
                        security_assumption="Assumes fast cryptographic hash provides adequate credential protection.",
                        influencing_input_or_state="Password/credential strings passed into digest function.",
                        missing_validation_or_protection="Memory-hard salted KDF missing.",
                        expected_behavior="Credentials are derived with slow, uniquely salted KDF.",
                        divergent_evidence=f"{func_name} called in password-related function context.",
                        required_conditions="Credential digest is persisted or used for verification.",
                        potential_impact="Accelerated offline password cracking upon DB exposure.",
                        remaining_uncertainties="Verify whether digest is strictly for non-security cache key.",
                    ),
                    [f"AST detected {func_name} in credential context at {self.rel_path}:{node.lineno}."],
                )
            )

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
        is_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
        if is_broad and is_pass:
            ev = CodeEvidence(
                file_path=self.rel_path,
                line_start=node.lineno,
                line_end=getattr(node, "end_lineno", node.lineno),
                snippet=_snippet(self.lines, max(1, node.lineno - 2), getattr(node, "end_lineno", node.lineno) + 1),
                language="python",
                context_summary="Broad exception swallowed silently with 'pass'.",
            )
            self.hypotheses.append(
                _make_hypothesis(
                    self.next_id(),
                    "Silent Broad Exception Suppression (except Exception: pass)",
                    "Error Handling",
                    f"{self.rel_path}:{node.lineno}",
                    "LOW",
                    "HIGH",
                    "OBSERVATION",
                    ev,
                    "Broad exception block silently ignores failures, hiding security errors or authorization failures.",
                    "Can mask failed security checks, corrupt state silently, and hinder incident forensics.",
                    "Review error handling unit tests to confirm security-relevant exceptions fail closed.",
                    "Catch specific exception types, log safely without secrets, and fail closed.",
                    RootCauseBreakdown(
                        involved_component=f"{self.rel_path}:{node.lineno}",
                        security_assumption="Assumes failing operation is always benign to ignore.",
                        influencing_input_or_state="Any runtime exception inside try block.",
                        missing_validation_or_protection="No explicit failure propagation or structured audit log.",
                        expected_behavior="Security-relevant operations fail closed and log errors.",
                        divergent_evidence="AST found broad ExceptHandler with single Pass statement.",
                        required_conditions="Exception raised inside protected try block.",
                        potential_impact="Fail-open behavior or blind operational failures.",
                        remaining_uncertainties="Whether surrounding try block guards non-security optional telemetry.",
                    ),
                    [f"AST identified broad silent except block at {self.rel_path}:{node.lineno}."],
                )
            )
        self.generic_visit(node)


def _analyze_js_ts_file(
    fpath: str,
    workspace_root: str,
    next_id_fn,
) -> tuple[list[VulnerabilityHypothesis], list[SecuritySensitiveComponent], list[dict[str, Any]]]:
    rel = _rel_path(workspace_root, fpath)
    lines = _read_lines(fpath)
    text = "".join(lines)
    hyps: list[VulnerabilityHypothesis] = []
    comps: list[SecuritySensitiveComponent] = []
    rejected: list[dict[str, Any]] = []

    # Identify Express routes & sensitive components
    route_re = re.compile(r"\b(?:app|router|labRouter)\.(get|post|put|delete|patch)\(\s*['\"`]([^'\"`]+)['\"`]")
    for idx, line in enumerate(lines, start=1):
        m = route_re.search(line)
        if m:
            method, route_path = m.group(1).upper(), m.group(2)
            window = _snippet(lines, idx, min(len(lines), idx + 18))
            has_auth = any(k in line or k in window for k in ("requireAuth", "verifyCsrf", "requireRole", "authenticate"))
            ops = [f"HTTP {method} {route_path}"]
            if "db." in window or "sql" in window.lower():
                ops.append("Database Access")
            if "res.send" in window or "res.json" in window:
                ops.append("HTTP Response Output")
            comps.append(
                SecuritySensitiveComponent(
                    component_name=f"{method} {route_path}",
                    component_type="JS/TS HTTP Route",
                    file_path=rel,
                    line_start=idx,
                    line_end=min(len(lines), idx + 18),
                    purpose=f"Handles {method} requests to {route_path} ({'auth guarded' if has_auth else 'no inline auth middleware'}).",
                    security_operations=ops,
                    trust_boundaries=["HTTP Request -> Express Handler"],
                )
            )

        # Unencoded HTML reflection in res.send(`...${var}...`) vs encoded counterfactual
        if ".send(`" in line:
            handler_start = idx
            for back in range(idx - 1, max(0, idx - 12), -1):
                if route_re.search(lines[back - 1]):
                    handler_start = back
                    break
            handler_end = min(len(lines), idx + 12)
            for fwd in range(idx + 1, min(len(lines) + 1, idx + 14)):
                if route_re.search(lines[fwd - 1]):
                    handler_end = fwd - 1
                    break
            block = _snippet(lines, handler_start, handler_end)
            if "${" in block:
                has_html_escape = "&lt;" in block and "&gt;" in block and ".replace(" in block
                has_strip = ".replace(/[<>" in block
                if has_html_escape or has_strip:
                    rejected.append(
                        {
                            "file_path": rel,
                            "line": idx,
                            "pattern": "Template HTML output",
                            "reason": "HTML entity encoding / dangerous character escaping observed in surrounding handler block.",
                        }
                    )
                elif "req.query" in block or "req.body" in block or "req.params" in block:
                    ev = CodeEvidence(
                        file_path=rel,
                        line_start=handler_start,
                        line_end=handler_end,
                        snippet=block,
                        language="javascript",
                        context_summary="User request input interpolated into HTML template response without entity encoding.",
                    )
                    hyps.append(
                        _make_hypothesis(
                            next_id_fn(),
                            f"Unencoded HTML Template Reflection in {rel}:{idx}",
                            "Output Encoding & XSS",
                            f"{rel}:{idx}",
                            "MEDIUM",
                            "HIGH",
                            "POTENTIAL",
                            ev,
                            "Request parameter is interpolated directly into an HTML template string without escaping '<', '>', '\"', or '&'.",
                            "Allows injected markup/script execution in victim browsers if Content-Security-Policy does not block inline scripts.",
                            "Verify with a benign non-script probe (e.g. '<test>') whether '<' is entity-encoded to '&lt;'.",
                            "HTML-encode all dynamic values before HTML template interpolation or use a safe auto-escaping template engine.",
                            RootCauseBreakdown(
                                involved_component=f"{rel}:{idx}",
                                security_assumption="Assumes query/body parameter contains plain non-markup text.",
                                influencing_input_or_state="req.query / req.body / req.params interpolated into HTML template.",
                                missing_validation_or_protection="HTML entity encoding and strict CSP missing.",
                                expected_behavior="Untrusted characters (<, >, \", ') are HTML-entity encoded before rendering.",
                                divergent_evidence="Template literal contains raw interpolation from req.* without escape helper.",
                                required_conditions="Endpoint serves text/html containing user-supplied query/body parameter.",
                                potential_impact="Reflected cross-site scripting (XSS) in client browser session.",
                                remaining_uncertainties="Verify whether Content-Security-Policy header restricts script execution.",
                            ),
                            [f"Static block inspection at {rel}:{idx} found req.* interpolated into .send(`...`) without encoding."],
                        )
                    )

        # child_process.exec with template/concatenation
        if re.search(r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]+['\"]\s*\+)", line):
            ev = CodeEvidence(
                file_path=rel,
                line_start=idx,
                line_end=min(len(lines), idx + 2),
                snippet=_snippet(lines, max(1, idx - 1), idx + 2),
                language="javascript",
                context_summary="Shell command constructed via string interpolation/concatenation in child_process.exec.",
            )
            hyps.append(
                _make_hypothesis(
                    next_id_fn(),
                    f"Dynamic Shell Command Construction in {rel}:{idx}",
                    "Input Handling & Execution Safety",
                    f"{rel}:{idx}",
                    "HIGH",
                    "HIGH",
                    "POTENTIAL",
                    ev,
                    "child_process.exec/execSync invokes a shell with interpolated string arguments.",
                    "Shell metacharacters in upstream variables can execute unintended commands.",
                    "Verify caller arguments and replace with execFile/spawn argument arrays via unit tests.",
                    "Replace exec() with execFile(bin, [arg1, ...], { shell: false }).",
                    RootCauseBreakdown(
                        involved_component=f"{rel}:{idx}",
                        security_assumption="Assumes interpolated value contains no shell metacharacters.",
                        influencing_input_or_state="Interpolated expression passed to exec/execSync.",
                        missing_validation_or_protection="Argument array separation via execFile/spawn missing.",
                        expected_behavior="Commands run without shell interpolation.",
                        divergent_evidence=f"Dynamic string in exec/execSync at {rel}:{idx}.",
                        required_conditions="Untrusted input reaches command string.",
                        potential_impact="OS command injection.",
                        remaining_uncertainties="Verify if variable is constrained to trusted internal enum.",
                    ),
                    [f"Matched dynamic exec() at {rel}:{idx}."],
                )
            )

        # Stack trace disclosure in HTTP response
        if re.search(r"err(?:or)?\.stack", line) and "res." in _snippet(lines, max(1, idx - 2), idx + 2):
            ev = CodeEvidence(
                file_path=rel,
                line_start=idx,
                line_end=min(len(lines), idx + 2),
                snippet=_snippet(lines, max(1, idx - 1), idx + 2),
                language="javascript",
                context_summary="Internal error stack trace returned in HTTP response.",
            )
            hyps.append(
                _make_hypothesis(
                    next_id_fn(),
                    f"Stack Trace Exposure in HTTP Response ({rel}:{idx})",
                    "Error Handling",
                    f"{rel}:{idx}",
                    "MEDIUM",
                    "HIGH",
                    "POTENTIAL",
                    ev,
                    "Error stack trace is transmitted directly to HTTP clients.",
                    "Reveals internal file paths, dependencies, and control flow to external observers.",
                    "Trigger a benign invalid parameter in local test environment and confirm generic error response.",
                    "Log full stack traces server-side only and return generic correlation IDs to clients.",
                    RootCauseBreakdown(
                        involved_component=f"{rel}:{idx}",
                        security_assumption="Assumes debugging error details are safe to expose in responses.",
                        influencing_input_or_state="Unhandled exception reaching error serializer.",
                        missing_validation_or_protection="Environment-aware redaction of err.stack missing.",
                        expected_behavior="Clients receive a generic error message without stack frames.",
                        divergent_evidence=f"err.stack referenced in HTTP response block at {rel}:{idx}.",
                        required_conditions="Exception path reaches response handler.",
                        potential_impact="Internal path and architecture disclosure.",
                        remaining_uncertainties="Confirm NODE_ENV guard is not applied upstream.",
                    ),
                    [f"Detected err.stack in HTTP response at {rel}:{idx}."],
                )
            )

        # Unbounded Map/Cache memory-growth pattern check
        if re.search(r"new\s+Map\s*\(", line) and "max" not in text.lower() and "evict" not in text.lower() and "cleanup" not in text.lower():
            # Only note as low observation if set() happens inside request flow
            if ".set(" in text and "req" in text:
                ev = CodeEvidence(
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    snippet=line.strip(),
                    language="javascript",
                    context_summary="In-memory Map populated during request handling without explicit size cap or eviction policy.",
                )
                hyps.append(
                    _make_hypothesis(
                        next_id_fn(),
                        f"Unbounded In-Memory Map Growth Indicator ({rel}:{idx})",
                        "Resource & Memory Management",
                        f"{rel}:{idx}",
                        "LOW",
                        "LOW",
                        "OBSERVATION",
                        ev,
                        "In-memory Map is populated without a visible max-entries limit or TTL eviction.",
                        "Long-running processes handling high cardinality inputs could experience steady heap growth.",
                        "Review Map lifecycle and add LRU cap or TTL cleanup in unit tests.",
                        "Bound in-memory caches with a max-entry cap or TTL sweep.",
                        RootCauseBreakdown(
                            involved_component=f"{rel}:{idx}",
                            security_assumption="Assumes number of distinct keys remains small over process lifetime.",
                            influencing_input_or_state="Unique keys stored per request/session.",
                            missing_validation_or_protection="No explicit max-size cap or eviction observed in file.",
                            expected_behavior="Memory usage stays bounded regardless of key cardinality.",
                            divergent_evidence=f"new Map() at {rel}:{idx} without max/evict markers.",
                            required_conditions="High volume of distinct keys retained over time.",
                            potential_impact="Gradual memory exhaustion / OOM.",
                            remaining_uncertainties="Entries may be removed explicitly via .delete() on session end.",
                        ),
                        [f"Observed new Map() in {rel}:{idx}."],
                    )
                )

    return hyps, comps, rejected


def _analyze_php_file(
    fpath: str,
    workspace_root: str,
    next_id_fn,
) -> tuple[list[VulnerabilityHypothesis], list[SecuritySensitiveComponent], list[dict[str, Any]]]:
    rel = _rel_path(workspace_root, fpath)
    lines = _read_lines(fpath)
    hyps: list[VulnerabilityHypothesis] = []
    comps: list[SecuritySensitiveComponent] = []
    rejected: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        block = _snippet(lines, max(1, idx - 3), min(len(lines), idx + 4))
        # PHP SQLi vs prepared statement
        if re.search(r"mysqli_query\s*\(|->query\s*\(", line):
            if "prepare(" in block or "bind_param" in block or "execute([" in block:
                rejected.append({"file_path": rel, "line": idx, "pattern": "PHP DB Query", "reason": "Prepared statement observed in local block."})
            elif re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$\w+\s*\.", line) or re.search(r"\$_(?:GET|POST|REQUEST)\b", block):
                ev = CodeEvidence(
                    file_path=rel,
                    line_start=max(1, idx - 2),
                    line_end=min(len(lines), idx + 2),
                    snippet=block,
                    language="php",
                    context_summary="Superglobal input flows into direct SQL query call without prepared statement.",
                )
                hyps.append(
                    _make_hypothesis(
                        next_id_fn(),
                        f"Direct PHP SQL Query With User Input ({rel}:{idx})",
                        "Input Handling & Injection",
                        f"{rel}:{idx}",
                        "HIGH",
                        "HIGH",
                        "POTENTIAL",
                        ev,
                        "Request superglobal reaches mysqli_query/PDO::query via string interpolation/concatenation.",
                        "Enables SQL query manipulation if input is not strictly cast/allowlisted.",
                        "Verify via PHP code review and local unit test using prepared statements.",
                        "Use PDO/mysqli prepare() with bind_param() / bound parameters.",
                        RootCauseBreakdown(
                            involved_component=f"{rel}:{idx}",
                            security_assumption="Assumes superglobal parameter is safe for direct SQL interpolation.",
                            influencing_input_or_state="$_GET/$_POST/$_REQUEST parameter.",
                            missing_validation_or_protection="Prepared statement parameterization missing.",
                            expected_behavior="SQL query structure is fixed using bound parameters.",
                            divergent_evidence=f"Direct query call near superglobal at {rel}:{idx}.",
                            required_conditions="Endpoint reachable with unvalidated query string.",
                            potential_impact="Unauthorized database read/modification.",
                            remaining_uncertainties="Verify upstream intval() or strict allowlist if applied earlier.",
                        ),
                        [f"PHP static analyzer matched direct SQL query at {rel}:{idx}."],
                    )
                )

        # PHP unserialize()
        if "unserialize(" in line and re.search(r"\$_(?:GET|POST|REQUEST|COOKIE)", block):
            ev = CodeEvidence(
                file_path=rel,
                line_start=max(1, idx - 1),
                line_end=min(len(lines), idx + 1),
                snippet=_snippet(lines, max(1, idx - 1), idx + 1),
                language="php",
                context_summary="PHP unserialize() invoked on HTTP request superglobal.",
            )
            hyps.append(
                _make_hypothesis(
                    next_id_fn(),
                    f"PHP Insecure Deserialization via unserialize() ({rel}:{idx})",
                    "Insecure Deserialization",
                    f"{rel}:{idx}",
                    "HIGH",
                    "HIGH",
                    "POTENTIAL",
                    ev,
                    "unserialize() on untrusted input can trigger PHP object injection magic methods.",
                    "Depending on autoloaded classes, could allow file manipulation or arbitrary logic execution.",
                    "Verify input source and replace unserialize() with json_decode() in unit tests.",
                    "Use json_decode() instead of unserialize(), or enforce allowed_classes => false.",
                    RootCauseBreakdown(
                        involved_component=f"{rel}:{idx}",
                        security_assumption="Assumes serialized string was not tampered with by client.",
                        influencing_input_or_state="Serialized request payload.",
                        missing_validation_or_protection="json_decode() or allowed_classes => false missing.",
                        expected_behavior="Untrusted input is parsed as inert JSON data.",
                        divergent_evidence=f"unserialize() called on request superglobal at {rel}:{idx}.",
                        required_conditions="Gadget classes available in autoloader.",
                        potential_impact="PHP object injection.",
                        remaining_uncertainties="Verify whether HMAC signature precedes unserialize().",
                    ),
                    [f"Matched PHP unserialize() on request input at {rel}:{idx}."],
                )
            )

        # PHP XSS echo vs htmlspecialchars
        if re.search(r"\becho\b", line) and re.search(r"\$_(?:GET|POST|REQUEST)", line):
            if "htmlspecialchars" in line or "htmlentities" in line:
                rejected.append({"file_path": rel, "line": idx, "pattern": "PHP echo", "reason": "htmlspecialchars/htmlentities encoding applied inline."})
            else:
                ev = CodeEvidence(
                    file_path=rel,
                    line_start=idx,
                    line_end=idx,
                    snippet=line.strip(),
                    language="php",
                    context_summary="PHP echo outputs superglobal input without htmlspecialchars encoding.",
                )
                hyps.append(
                    _make_hypothesis(
                        next_id_fn(),
                        f"Unescaped PHP Echo Reflection ({rel}:{idx})",
                        "Output Encoding & XSS",
                        f"{rel}:{idx}",
                        "MEDIUM",
                        "HIGH",
                        "POTENTIAL",
                        ev,
                        "Echoing raw $_GET/$_POST values into HTML allows reflected markup injection.",
                        "Cross-site scripting in client browsers.",
                        "Verify output encoding with a benign '<test>' check against isolated fixture.",
                        "Wrap output with htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').",
                        RootCauseBreakdown(
                            involved_component=f"{rel}:{idx}",
                            security_assumption="Assumes request parameter does not contain HTML metacharacters.",
                            influencing_input_or_state="$_GET/$_POST/$_REQUEST value.",
                            missing_validation_or_protection="htmlspecialchars(..., ENT_QUOTES, 'UTF-8') missing.",
                            expected_behavior="HTML characters are entity-encoded.",
                            divergent_evidence=f"Raw echo of superglobal at {rel}:{idx}.",
                            required_conditions="Response Content-Type is text/html.",
                            potential_impact="Reflected XSS.",
                            remaining_uncertainties="Confirm Content-Type is HTML rather than text/plain or JSON.",
                        ),
                        [f"Detected unescaped PHP echo at {rel}:{idx}."],
                    )
                )

    if hyps or rejected:
        comps.append(
            SecuritySensitiveComponent(
                component_name=os.path.basename(fpath),
                component_type="PHP Script",
                file_path=rel,
                line_start=1,
                line_end=len(lines),
                purpose="PHP request handler processing superglobal inputs and responses.",
                security_operations=["HTTP Input Parsing", "Database / Output Operations"],
                trust_boundaries=["PHP Superglobals -> Application Logic"],
            )
        )
    return hyps, comps, rejected


# ---------------------------------------------------------------------------
# 6. Cross-Source Correlation
# ---------------------------------------------------------------------------

def build_cross_source_correlations(
    hypotheses: list[VulnerabilityHypothesis],
    advisories: list[AdvisoryCorrelation],
    scan_context: dict[str, Any],
) -> list[dict[str, Any]]:
    correlations: list[dict[str, Any]] = []
    scan_findings = scan_context.get("findings") or []

    # Correlate runtime HTTP header / cookie findings with static HTML reflection hypotheses
    xss_hyps = [h for h in hypotheses if "Output Encoding" in h.category or "reflection" in h.title.lower()]
    missing_csp = [f for f in scan_findings if "content-security-policy" in str(f.get("title", "")).lower()]
    insecure_cookie = [f for f in scan_findings if "httponly" in str(f.get("title", "")).lower()]

    if xss_hyps and (missing_csp or insecure_cookie):
        correlations.append(
            {
                "title": "Unencoded HTML Reflection Amplified by Missing CSP & HttpOnly Cookie Flags",
                "sources": ["Static Source Analysis", "HTTP Header Observation", "Cookie Config"],
                "linked_hypothesis_ids": [h.finding_id for h in xss_hyps],
                "linked_scan_finding_ids": [f.get("id") for f in (missing_csp + insecure_cookie) if f.get("id")],
                "explanation": "Static analysis identified unencoded reflection in HTML output while runtime HTTP inspection confirmed absent Content-Security-Policy and missing HttpOnly cookie attributes, increasing session exposure impact.",
                "shared_root_cause": "Missing defense-in-depth output encoding and browser security header middleware.",
            }
        )

    # Correlate error-handling static observation with runtime stack trace disclosure
    err_hyps = [h for h in hypotheses if h.category == "Error Handling"]
    err_scans = [f for f in scan_findings if "stack trace" in str(f.get("title", "")).lower() or "verbose error" in str(f.get("title", "")).lower()]
    if err_hyps and err_scans:
        correlations.append(
            {
                "title": "Source Stack-Trace Handling Linked to Runtime Exception Disclosure",
                "sources": ["Static Error-Handling Review", "OWASP Exception Telemetry"],
                "linked_hypothesis_ids": [h.finding_id for h in err_hyps],
                "linked_scan_finding_ids": [f.get("id") for f in err_scans if f.get("id")],
                "explanation": "Both source-code inspection and runtime exception testing confirm verbose error details reach HTTP responses.",
                "shared_root_cause": "Missing centralized production error redaction middleware.",
            }
        )

    # Correlate matched dependency advisories with related static usage
    if advisories:
        correlations.append(
            {
                "title": "Dependency Advisory Exposure Context Review",
                "sources": ["Dependency Manifest Analysis", "Known Vulnerability Intelligence"],
                "linked_hypothesis_ids": [h.finding_id for h in hypotheses if h.related_cve_ids],
                "linked_cve_ids": [a.cve_id for a in advisories],
                "explanation": f"{len(advisories)} dependency version match(es) identified across NVD/GHSA/OSV intelligence; exploitability depends on whether affected library APIs are invoked in reachable code.",
                "shared_root_cause": "Pinned dependencies trailing upstream security patch releases.",
            }
        )

    return correlations


def run_deep_research_pipeline(
    workspace_root: str,
    requested_scope: str,
    scan_context: Optional[dict[str, Any]] = None,
    enable_osv_lookup: bool = False,
    enable_benign_local_http: bool = False,
) -> DeepResearchReport:
    """Execute full Phase 4 static, dependency, advisory, correlation & safe-validation pipeline."""
    ctx = scan_context or {}
    scope_abs = validate_authorized_scope(workspace_root, requested_scope)
    files = _collect_files(scope_abs)

    deps, software = extract_dependencies_and_software(files, workspace_root, ctx)
    advisories, rejected_advisories = correlate_known_vulnerabilities(deps, software, enable_osv_lookup=enable_osv_lookup)

    hyp_counter = 0

    def next_id() -> int:
        nonlocal hyp_counter
        hyp_counter += 1
        return hyp_counter

    hypotheses: list[VulnerabilityHypothesis] = []
    sensitive_components: list[SecuritySensitiveComponent] = []
    rejected_fps: list[dict[str, Any]] = []
    languages_seen: set[str] = set()

    for fpath in files:
        ext = os.path.splitext(fpath)[1].lower()
        rel = _rel_path(workspace_root, fpath)

        if ext == ".py":
            languages_seen.add("Python")
            try:
                src_lines = _read_lines(fpath)
                tree = ast.parse("".join(src_lines), filename=rel)
                auditor = _PythonAstAuditor(rel, src_lines, next_id)
                auditor.visit(tree)
                hypotheses.extend(auditor.hypotheses)
                sensitive_components.extend(auditor.sensitive_components)
                rejected_fps.extend(auditor.rejected_false_positives)
            except (SyntaxError, OSError):
                continue

        elif ext in {".js", ".ts", ".jsx", ".tsx"}:
            languages_seen.add("JavaScript/TypeScript")
            try:
                h, c, r = _analyze_js_ts_file(fpath, workspace_root, next_id)
                hypotheses.extend(h)
                sensitive_components.extend(c)
                rejected_fps.extend(r)
            except OSError:
                continue

        elif ext == ".php":
            languages_seen.add("PHP")
            try:
                h, c, r = _analyze_php_file(fpath, workspace_root, next_id)
                hypotheses.extend(h)
                sensitive_components.extend(c)
                rejected_fps.extend(r)
            except OSError:
                continue

    # Create advisory-backed hypotheses (strictly POTENTIAL — version match != confirmed exploitability)
    for adv in advisories[:10]:
        hypotheses.append(
            VulnerabilityHypothesis(
                finding_id=f"DR-HYP-{next_id():03d}",
                title=f"Dependency Version Advisory Match: {adv.cve_id} ({adv.affected_product} {adv.installed_version})",
                category="Dependency & Supply Chain",
                affected_component=f"{adv.affected_product} ({adv.ecosystem})",
                severity="MEDIUM",
                confidence=adv.match_confidence,
                validation_status="POTENTIAL",
                code_evidence=None,
                suspicious_behavior=f"Installed version '{adv.installed_version}' falls in advisory range {adv.affected_version_range}. {adv.summary}",
                security_impact=f"Potential exposure to {adv.cve_id} if application invokes the affected functionality; version match alone does not confirm exploitability.",
                recommended_safe_validation=f"Audit call sites of {adv.affected_product} and upgrade to >= {adv.fixed_version or 'latest patched release'}.",
                remediation=f"Upgrade {adv.affected_product} to >= {adv.fixed_version or 'patched release'} and run regression tests.",
                root_cause=RootCauseBreakdown(
                    involved_component=f"{adv.affected_product} {adv.installed_version}",
                    security_assumption="Assumes installed dependency version contains upstream security patches.",
                    influencing_input_or_state="Application data passed into affected dependency API.",
                    missing_validation_or_protection=f"Fixed release >= {adv.fixed_version or 'latest'} not yet applied.",
                    expected_behavior=f"Dependency runs at or above fixed version {adv.fixed_version or 'N/A'}.",
                    divergent_evidence=adv.backport_note,
                    required_conditions="Vulnerable library API must be reachable in runtime execution.",
                    potential_impact=adv.summary,
                    remaining_uncertainties="Vendor backports or unused vulnerable functions may render CVE non-exploitable.",
                ),
                supporting_evidence=[f"Manifest/version match: {adv.affected_product} {adv.installed_version} vs {adv.affected_version_range} ({adv.advisory_source})."],
                contradicting_evidence=[adv.backport_note] if adv.backport_note else [],
                analysis_steps=[
                    f"AdvisoryCorrelation: Matched {adv.cve_id} against {adv.affected_product} {adv.installed_version}.",
                    "ExploitabilityBoundary: Maintained POTENTIAL status because version presence alone does not confirm reachability.",
                ],
                related_cve_ids=[adv.cve_id],
                final_conclusion="Version-range match recorded as POTENTIAL pending call-path verification or upgrade.",
            )
        )

    # Link scan-context HTTP/config observations when relevant
    target_url = str(ctx.get("target_url") or "")
    safe_val_summary = run_safe_validation(
        hypotheses=hypotheses,
        advisories=advisories,
        workspace_root=workspace_root,
        target_url=target_url or None,
        enable_benign_local_http=enable_benign_local_http,
    )

    correlations = build_cross_source_correlations(hypotheses, advisories, ctx)

    uncertainties = [
        "Static AST and pattern analysis inspects local scope; cross-file or upstream gateway middleware protections require runtime verification.",
        "Dependency CVE correlations reflect declared/observed versions and require call-graph verification and vendor backport checks before confirming exploitability.",
        "No live RCE, memory-extraction, or destructive exploitation payloads were executed per defensive research policy.",
    ]

    exec_summary = (
        f"Deep Vulnerability Research evaluated {len(files)} authorized source/manifest file(s) across "
        f"{', '.join(sorted(languages_seen)) or 'manifests/telemetry'}, identifying {len(software)} software components, "
        f"{len(deps)} dependencies, {len(sensitive_components)} security-sensitive components, "
        f"{len(hypotheses)} vulnerability hypotheses, {len(advisories)} version-matched advisories "
        f"({len(rejected_advisories)} unsupported/fixed CVEs rejected), and {len(rejected_fps)} protected patterns verified as non-vulnerable."
    )

    return DeepResearchReport(
        executive_summary=exec_summary,
        software_inventory=software,
        dependency_analysis=deps,
        source_code_review_summary={
            "scope_analyzed": _rel_path(workspace_root, scope_abs),
            "files_analyzed": len(files),
            "languages_detected": sorted(languages_seen),
            "hypotheses_generated": len(hypotheses),
            "false_positives_suppressed": len(rejected_fps),
        },
        security_sensitive_components=sensitive_components,
        hypotheses=hypotheses,
        advisory_correlations=advisories,
        rejected_advisories=rejected_advisories,
        cross_source_correlations=correlations,
        safe_validation_summary=safe_val_summary,
        rejected_false_positives=rejected_fps,
        remaining_uncertainties=uncertainties,
    )
