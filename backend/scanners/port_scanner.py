"""Nmap-based TCP Connect Port Scanning Engine with service banner retrieval.

This module implements an evidence-based, non-destructive port scanner designed for
authorized lab targets and private/allowlisted networks. It prioritizes Nmap TCP
Connect scanning (``-sT``) with XML output parsing when the ``nmap`` binary is
available on the host, and provides a safe Python ``socket`` TCP Connect fallback
with passive banner retrieval when ``nmap`` is absent.

All states, banners, and service metadata are derived strictly from observed
network responses or Nmap output—never fabricated or guessed.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import errno
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import time
from typing import Any, Iterable, Literal, Optional
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

PortState = Literal["OPEN", "CLOSED", "FILTERED"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]
IdentificationSource = Literal["nmap_probe", "banner_match", "port_heuristic", "unidentified"]

DEFAULT_COMMON_PORTS: tuple[int, ...] = (
    21,
    22,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    3000,
    3306,
    5432,
    6379,
    8000,
    8080,
    8443,
)

MAX_PORTS_PER_SCAN = 256
DEFAULT_TIMEOUT_SEC = 1.5
MIN_TIMEOUT_SEC = 0.2
MAX_TIMEOUT_SEC = 10.0
DEFAULT_SCAN_TIMEOUT_SEC = 45.0
DEFAULT_MAX_WORKERS = 8
MAX_BANNER_BYTES = 512

PORT_SERVICE_HEURISTICS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3000: "HTTP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP",
    8080: "HTTP",
    8443: "HTTPS",
}

BANNER_SIGNATURES: tuple[tuple[str, re.Pattern[str], Optional[re.Pattern[str]]], ...] = (
    ("SSH", re.compile(r"^SSH-\d+\.\d+-", re.IGNORECASE), re.compile(r"^SSH-\d+\.\d+-([^\s]+)", re.IGNORECASE)),
    (
        "FTP",
        re.compile(r"^220[\s-].*(ftp|vsftpd|proftpd|pure-ftpd|filezilla)", re.IGNORECASE),
        re.compile(r"(?:vsftpd|ProFTPD|Pure-FTPd|FileZilla Server)\s+([\d.a-zA-Z-]+)", re.IGNORECASE),
    ),
    (
        "SMTP",
        re.compile(r"^220[\s-].*(smtp|esmtp|postfix|exim|sendmail)", re.IGNORECASE),
        re.compile(r"(?:Postfix|Exim|Sendmail)\s+([\d.]+)", re.IGNORECASE),
    ),
    ("HTTP", re.compile(r"^HTTP/\d\.\d\s+\d{3}", re.IGNORECASE), re.compile(r"Server:\s*([^\r\n]+)", re.IGNORECASE)),
    ("Redis", re.compile(r"^(\+PONG|-ERR\s|[$*:]\d+)", re.IGNORECASE), None),
    (
        "MySQL",
        re.compile(r"(mysql|mariadb)", re.IGNORECASE),
        re.compile(r"([\d]+\.[\d]+\.[\d]+(?:-[a-zA-Z0-9]+)?)", re.IGNORECASE),
    ),
    ("PostgreSQL", re.compile(r"(postgresql|FATAL:\s+invalid)", re.IGNORECASE), None),
)

BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
    }
)


class PortScanError(Exception):
    """Base exception for port scanning failures."""


class InvalidTargetError(PortScanError):
    """Raised when a target hostname, URL, or IP fails safety validation."""


class UnreachableTargetError(PortScanError):
    """Raised when DNS resolution fails or the target network/host is unreachable."""


class ScanTimeoutError(PortScanError):
    """Raised when the overall Nmap or socket scan exceeds its timeout budget."""


@dataclass(frozen=True)
class PortScanConfig:
    """Configuration options for TCP Connect port scanning."""

    ports: Optional[list[int]] = None
    port_start: Optional[int] = None
    port_end: Optional[int] = None
    timeout_sec: float = DEFAULT_TIMEOUT_SEC
    scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC
    max_workers: int = DEFAULT_MAX_WORKERS
    retrieve_banners: bool = True
    prefer_nmap: bool = True
    allow_private_targets: bool = True
    fallback_on_nmap_timeout: bool = False


@dataclass
class PortObservation:
    """Observed state and service identification for a single TCP port."""

    port: int
    state: PortState
    protocol: str = "tcp"
    identified_service: str = "Unidentified"
    identification_source: IdentificationSource = "unidentified"
    confidence: ConfidenceLevel = "LOW"
    banner: Optional[str] = None
    version: Optional[str] = None
    latency_ms: int = 0
    reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PortScanResult:
    """Structured result emitted by :class:`NmapPortScanner`."""

    target: str
    resolved_ip: Optional[str]
    scan_type: str
    timestamp: str
    status: Literal["completed", "failed"]
    duration_ms: int
    tool_used: str
    nmap_available: bool
    ports_probed: list[int] = field(default_factory=list)
    open_count: int = 0
    closed_count: int = 0
    filtered_count: int = 0
    services: list[PortObservation] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    error_code: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["services"] = [svc.to_dict() for svc in self.services]
        return payload


def is_nmap_available() -> bool:
    """Return True if the ``nmap`` binary is executable on PATH."""
    return shutil.which("nmap") is not None


def get_nmap_version() -> Optional[str]:
    """Return the installed Nmap version string if available, else None."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return None
    try:
        proc = subprocess.run(
            [nmap_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            first_line = proc.stdout.strip().splitlines()[0]
            return first_line.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def sanitize_banner(raw_bytes: bytes) -> Optional[str]:
    """Decode and strip control characters from a passive TCP banner."""
    if not raw_bytes:
        return None
    decoded = raw_bytes[:MAX_BANNER_BYTES].decode("utf-8", errors="replace")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", decoded)
    collapsed = re.sub(r"[\r\n\t]+", " ", cleaned).strip()
    return collapsed[:180] if collapsed else None


def is_blocked_ip(ip_str: str, allow_private: bool = True) -> bool:
    """Check whether an IP address is disallowed for scanning (metadata, multicast, unspecified)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_loopback):
        return True
    return False


def extract_host(target: str) -> tuple[str, Optional[int]]:
    """Normalize a hostname, IP address, or URL into ``(host, optional_port)``."""
    raw = (target or "").strip()
    if not raw:
        raise InvalidTargetError("Target cannot be empty.")

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https"):
            raise InvalidTargetError(f"Unsupported URL scheme '{parsed.scheme}'. Only http/https, IP, or hostname are supported.")
        if parsed.username or parsed.password:
            raise InvalidTargetError("Targets with embedded URL credentials are not permitted.")
        host = parsed.hostname
        port = parsed.port
    else:
        if "/" in raw or any(ch.isspace() for ch in raw):
            raise InvalidTargetError(f"Invalid hostname or IP format: '{raw}'.")
        # Handle host:port while avoiding splitting bare IPv6 addresses
        if raw.startswith("[") and "]" in raw:
            parsed = urlparse(f"http://{raw}")
            host = parsed.hostname
            port = parsed.port
        elif raw.count(":") == 1:
            host_part, port_part = raw.split(":", 1)
            host = host_part
            if not port_part.isdigit():
                raise InvalidTargetError(f"Invalid port specifier in target '{raw}'.")
            port = int(port_part)
        else:
            host = raw
            port = None

    if not host:
        raise InvalidTargetError(f"Could not extract a valid host from target '{raw}'.")

    lowered = host.lower().rstrip(".")
    if lowered in BLOCKED_HOSTNAMES:
        raise InvalidTargetError(f"Target host '{host}' is blocked by SSRF policy.")

    if port is not None and not (1 <= port <= 65535):
        raise InvalidTargetError(f"Target port {port} is outside valid range 1-65535.")

    return host, port


def resolve_target_ip(host: str, allow_private: bool = True) -> str:
    """Resolve ``host`` to a concrete IP address and validate against SSRF rules."""
    try:
        ip_obj = ipaddress.ip_address(host)
        ip_str = str(ip_obj)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UnreachableTargetError(f"DNS resolution failed for '{host}': {exc}") from exc
        if not infos:
            raise UnreachableTargetError(f"DNS resolution returned no addresses for '{host}'.")

        # Prefer IPv4 when both IPv4 and IPv6 are returned unless only IPv6 exists
        ipv4_addrs = [info[4][0] for info in infos if info[0] == socket.AF_INET]
        ip_str = ipv4_addrs[0] if ipv4_addrs else infos[0][4][0]

    if is_blocked_ip(ip_str, allow_private=allow_private):
        raise InvalidTargetError(f"Resolved IP address '{ip_str}' for host '{host}' is blocked by security policy.")

    return ip_str


def resolve_safe_ports(config: PortScanConfig, target_port: Optional[int] = None) -> list[int]:
    """Validate and bound the list of TCP ports to probe."""
    port_set: set[int] = set()

    if config.ports:
        for p in config.ports:
            if not isinstance(p, int) or isinstance(p, bool) or not (1 <= p <= 65535):
                raise InvalidTargetError(f"Invalid TCP port '{p}'; ports must be integers between 1 and 65535.")
            port_set.add(p)
            if len(port_set) >= MAX_PORTS_PER_SCAN:
                break
    elif config.port_start is not None and config.port_end is not None:
        if (
            not (1 <= config.port_start <= 65535)
            or not (1 <= config.port_end <= 65535)
            or config.port_start > config.port_end
        ):
            raise InvalidTargetError(
                f"Invalid port range {config.port_start}-{config.port_end}. Expected 1 <= start <= end <= 65535."
            )
        count = min(config.port_end - config.port_start + 1, MAX_PORTS_PER_SCAN)
        for p in range(config.port_start, config.port_start + count):
            port_set.add(p)
    else:
        port_set.update(DEFAULT_COMMON_PORTS)
        if target_port is not None and 1 <= target_port <= 65535:
            port_set.add(target_port)

    if not port_set:
        raise InvalidTargetError("No valid ports resolved for scanning.")

    return sorted(port_set)[:MAX_PORTS_PER_SCAN]


def identify_service(
    port: int,
    state: PortState,
    banner: Optional[str] = None,
    latency_ms: int = 0,
    nmap_service: Optional[str] = None,
    nmap_version: Optional[str] = None,
    reason: Optional[str] = None,
) -> PortObservation:
    """Associate observed service evidence with a port without guessing versions."""
    if state != "OPEN":
        expected = PORT_SERVICE_HEURISTICS.get(port)
        return PortObservation(
            port=port,
            state=state,
            identified_service=f"Expected ({expected})" if expected else "Unprobed",
            identification_source="unidentified",
            confidence="LOW",
            banner=None,
            version=None,
            latency_ms=latency_ms,
            reason=reason,
        )

    cleaned_nmap_svc = (nmap_service or "").strip()
    if cleaned_nmap_svc and cleaned_nmap_svc.lower() not in ("unknown", "tcpwrapped"):
        return PortObservation(
            port=port,
            state=state,
            identified_service=cleaned_nmap_svc.upper(),
            identification_source="nmap_probe",
            confidence="HIGH" if nmap_version else "MEDIUM",
            banner=banner,
            version=nmap_version or None,
            latency_ms=latency_ms,
            reason=reason,
        )

    if banner:
        for service_name, pattern, version_pattern in BANNER_SIGNATURES:
            if pattern.search(banner):
                version = None
                if version_pattern:
                    match = version_pattern.search(banner)
                    if match:
                        version = match.group(1)
                return PortObservation(
                    port=port,
                    state=state,
                    identified_service=service_name,
                    identification_source="banner_match",
                    confidence="HIGH",
                    banner=banner,
                    version=version,
                    latency_ms=latency_ms,
                    reason=reason,
                )

    heuristic = PORT_SERVICE_HEURISTICS.get(port)
    if heuristic:
        return PortObservation(
            port=port,
            state=state,
            identified_service=heuristic,
            identification_source="port_heuristic",
            confidence="LOW",
            banner=banner,
            version=None,
            latency_ms=latency_ms,
            reason=reason,
        )

    return PortObservation(
        port=port,
        state=state,
        identified_service="Unknown TCP Service",
        identification_source="unidentified",
        confidence="LOW",
        banner=banner,
        version=None,
        latency_ms=latency_ms,
        reason=reason,
    )


class NmapPortScanner:
    """Nmap-first TCP Connect port scanner with safe socket banner retrieval."""

    def __init__(self, nmap_path: Optional[str] = None) -> None:
        self.nmap_path = nmap_path if nmap_path is not None else shutil.which("nmap")

    @property
    def nmap_available(self) -> bool:
        return bool(self.nmap_path)

    def retrieve_tcp_banner(self, resolved_ip: str, port: int, timeout_sec: float) -> tuple[PortState, Optional[str], int, Optional[str]]:
        """Perform a single TCP connect probe and passively read any greeting banner.

        Returns ``(state, banner, latency_ms, reason)``.
        Raises ``UnreachableTargetError`` for host/network-level unreachability errors.
        """
        started = time.monotonic()
        family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout_sec)

        try:
            sock.connect((resolved_ip, port))
            connect_latency = int((time.monotonic() - started) * 1000)

            # Passive banner read: wait briefly for server greeting without sending intrusive payloads
            banner: Optional[str] = None
            sock.settimeout(min(0.4, max(0.15, timeout_sec * 0.35)))
            try:
                raw = sock.recv(MAX_BANNER_BYTES)
                banner = sanitize_banner(raw)
            except (socket.timeout, TimeoutError):
                banner = None
            except OSError:
                banner = None

            return "OPEN", banner, connect_latency, "syn-ack"
        except (socket.timeout, TimeoutError):
            latency = int((time.monotonic() - started) * 1000)
            return "FILTERED", None, latency, "no-response"
        except ConnectionRefusedError:
            latency = int((time.monotonic() - started) * 1000)
            return "CLOSED", None, latency, "conn-refused"
        except OSError as exc:
            latency = int((time.monotonic() - started) * 1000)
            if exc.errno in (errno.ECONNREFUSED,):
                return "CLOSED", None, latency, "conn-refused"
            if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EHOSTDOWN, errno.ENETDOWN):
                raise UnreachableTargetError(
                    f"Target {resolved_ip} is unreachable on port {port}: {exc.strerror or exc}"
                ) from exc
            if exc.errno in (errno.ETIMEDOUT,):
                return "FILTERED", None, latency, "timed-out"
            return "FILTERED", None, latency, f"os-error-{exc.errno}"
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _build_nmap_command(
        self,
        resolved_ip: str,
        ports: list[int],
        config: PortScanConfig,
    ) -> list[str]:
        """Construct safe Nmap TCP Connect command outputting XML to stdout."""
        assert self.nmap_path is not None
        port_spec = ",".join(str(p) for p in ports)
        host_timeout_sec = max(5, int(config.scan_timeout_sec))
        rtt_timeout_ms = max(200, min(5000, int(config.timeout_sec * 1000)))

        cmd = [
            self.nmap_path,
            "-sT",  # Unprivileged TCP Connect scan
            "-Pn",  # Treat target as online if ICMP echo is blocked
            "-n",   # Skip reverse DNS inside Nmap since we resolved & validated IP
            "-p",
            port_spec,
            "--max-rtt-timeout",
            f"{rtt_timeout_ms}ms",
            "--host-timeout",
            f"{host_timeout_sec}s",
            "-oX",
            "-",
        ]

        if config.retrieve_banners:
            # Lightweight service/banner probe with bounded intensity
            cmd.extend(["-sV", "--version-intensity", "2"])

        cmd.append(resolved_ip)
        return cmd

    @staticmethod
    def parse_nmap_xml(xml_output: str, requested_ports: Iterable[int]) -> list[PortObservation]:
        """Parse Nmap ``-oX -`` XML output into normalized :class:`PortObservation` records."""
        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError as exc:
            raise PortScanError(f"Failed to parse Nmap XML output: {exc}") from exc

        host_elem = root.find("host")
        if host_elem is None:
            # Host may be marked down/unreachable in XML runstats
            return []

        status_elem = host_elem.find("status")
        if status_elem is not None and status_elem.get("state") == "down":
            reason = status_elem.get("reason", "host-down")
            raise UnreachableTargetError(f"Nmap reported target host down ({reason}).")

        observations_by_port: dict[int, PortObservation] = {}
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                port_id = port_elem.get("portid")
                if not port_id or not port_id.isdigit():
                    continue
                port_num = int(port_id)

                state_elem = port_elem.find("state")
                state_raw = (state_elem.get("state") if state_elem is not None else "filtered") or "filtered"
                reason = state_elem.get("reason") if state_elem is not None else None

                if state_raw == "open":
                    state: PortState = "OPEN"
                elif state_raw == "closed":
                    state = "CLOSED"
                else:
                    state = "FILTERED"

                service_elem = port_elem.find("service")
                svc_name = service_elem.get("name") if service_elem is not None else None
                product = service_elem.get("product") if service_elem is not None else None
                version = service_elem.get("version") if service_elem is not None else None
                extrainfo = service_elem.get("extrainfo") if service_elem is not None else None

                banner_parts = [part for part in (product, version, extrainfo) if part]
                nmap_banner = " ".join(banner_parts) if banner_parts else None
                nmap_version = " ".join(p for p in (product, version) if p) or None

                observations_by_port[port_num] = identify_service(
                    port=port_num,
                    state=state,
                    banner=nmap_banner,
                    latency_ms=0,
                    nmap_service=svc_name,
                    nmap_version=nmap_version,
                    reason=reason,
                )

        # Ensure deterministic output for every requested port
        results: list[PortObservation] = []
        for p in requested_ports:
            if p in observations_by_port:
                results.append(observations_by_port[p])
            else:
                results.append(
                    identify_service(
                        port=p,
                        state="FILTERED",
                        reason="omitted-by-nmap",
                    )
                )
        return results

    def _run_nmap_scan(
        self,
        resolved_ip: str,
        ports: list[int],
        config: PortScanConfig,
    ) -> list[PortObservation]:
        """Execute Nmap TCP Connect scan and enrich open ports with passive banners."""
        cmd = self._build_nmap_command(resolved_ip, ports, config)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=config.scan_timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScanTimeoutError(
                f"Nmap TCP Connect scan exceeded timeout of {config.scan_timeout_sec:.1f}s."
            ) from exc
        except OSError as exc:
            raise PortScanError(f"Failed to launch Nmap binary: {exc}") from exc

        if proc.returncode != 0 and not proc.stdout.strip():
            stderr_msg = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
            if "0 hosts up" in stderr_msg.lower() or "network is unreachable" in stderr_msg.lower():
                raise UnreachableTargetError(f"Target {resolved_ip} unreachable during Nmap scan: {stderr_msg}")
            raise PortScanError(f"Nmap execution failed: {stderr_msg}")

        observations = self.parse_nmap_xml(proc.stdout, ports)
        if not observations:
            raise UnreachableTargetError(f"Nmap produced no host results for {resolved_ip}; target may be unreachable.")

        # If banner retrieval is enabled and Nmap didn't populate a raw banner string,
        # perform a quick passive socket read on OPEN ports.
        if config.retrieve_banners:
            for obs in observations:
                if obs.state == "OPEN" and not obs.banner:
                    try:
                        _, passive_banner, latency_ms, _ = self.retrieve_tcp_banner(
                            resolved_ip, obs.port, config.timeout_sec
                        )
                        obs.latency_ms = latency_ms
                        if passive_banner:
                            enriched = identify_service(
                                port=obs.port,
                                state=obs.state,
                                banner=passive_banner,
                                latency_ms=latency_ms,
                                nmap_service=obs.identified_service
                                if obs.identification_source == "nmap_probe"
                                else None,
                                nmap_version=obs.version,
                                reason=obs.reason,
                            )
                            obs.banner = enriched.banner
                            if obs.identification_source != "nmap_probe":
                                obs.identified_service = enriched.identified_service
                                obs.identification_source = enriched.identification_source
                                obs.confidence = enriched.confidence
                                obs.version = enriched.version
                    except UnreachableTargetError:
                        pass

        return observations

    def _run_socket_scan(
        self,
        resolved_ip: str,
        ports: list[int],
        config: PortScanConfig,
    ) -> list[PortObservation]:
        """Fallback TCP Connect scan using Python sockets with bounded thread pool."""
        observations: list[PortObservation] = []
        workers = max(1, min(config.max_workers, len(ports), 16))
        started = time.monotonic()

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {
                executor.submit(
                    self._probe_port_for_pool,
                    resolved_ip,
                    port,
                    config.timeout_sec,
                    config.retrieve_banners,
                ): port
                for port in ports
            }

            try:
                for future in as_completed(future_map, timeout=config.scan_timeout_sec):
                    obs = future.result()
                    observations.append(obs)
            except TimeoutError as exc:
                elapsed = time.monotonic() - started
                raise ScanTimeoutError(
                    f"TCP Connect socket scan exceeded overall timeout ({elapsed:.1f}s)."
                ) from exc

        observations.sort(key=lambda item: item.port)
        return observations

    def _probe_port_for_pool(
        self,
        resolved_ip: str,
        port: int,
        timeout_sec: float,
        retrieve_banners: bool,
    ) -> PortObservation:
        if retrieve_banners:
            state, banner, latency_ms, reason = self.retrieve_tcp_banner(resolved_ip, port, timeout_sec)
        else:
            started = time.monotonic()
            family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout_sec)
            try:
                sock.connect((resolved_ip, port))
                state, banner, reason = "OPEN", None, "syn-ack"
            except (socket.timeout, TimeoutError):
                state, banner, reason = "FILTERED", None, "no-response"
            except ConnectionRefusedError:
                state, banner, reason = "CLOSED", None, "conn-refused"
            except OSError as exc:
                if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EHOSTDOWN, errno.ENETDOWN):
                    raise UnreachableTargetError(
                        f"Target {resolved_ip} is unreachable: {exc.strerror or exc}"
                    ) from exc
                state, banner, reason = "FILTERED", None, f"os-error-{exc.errno}"
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
            latency_ms = int((time.monotonic() - started) * 1000)

        return identify_service(
            port=port,
            state=state,
            banner=banner,
            latency_ms=latency_ms,
            reason=reason,
        )

    @staticmethod
    def _build_findings(
        host: str,
        resolved_ip: str,
        ports_probed: list[int],
        services: list[PortObservation],
        timeout_sec: float,
    ) -> list[dict[str, Any]]:
        """Translate observed port states into non-fabricated VAPT findings."""
        open_services = [s for s in services if s.state == "OPEN"]
        closed_count = sum(1 for s in services if s.state == "CLOSED")
        filtered_count = sum(1 for s in services if s.state == "FILTERED")
        findings: list[dict[str, Any]] = []

        for svc in open_services:
            is_sensitive_db = svc.port in (445, 3306, 5432, 6379)
            is_cleartext_admin = svc.port in (21, 23)
            if svc.identification_source in ("banner_match", "nmap_probe"):
                id_note = (
                    f"Service identified via {svc.identification_source}: "
                    f"{svc.identified_service}"
                    f"{f' ({svc.version})' if svc.version else ''}."
                )
            else:
                id_note = (
                    f"Port-based heuristic suggests {svc.identified_service} "
                    "(not confirmed by passive banner or service probe)."
                )

            findings.append(
                {
                    "title": f"Open TCP Port {svc.port} ({svc.identified_service})",
                    "category": "Network Exposure & Port Discovery",
                    "scanner_module": "PORT_SCANNER",
                    "severity": "LOW" if (is_sensitive_db or is_cleartext_admin) else "INFO",
                    "confidence": "HIGH" if svc.identification_source in ("banner_match", "nmap_probe") else "MEDIUM",
                    "verification_status": "OBSERVED",
                    "observation_status": "CONFIRMED_OBSERVATION",
                    "cvss_score": None,
                    "cvss_vector": None,
                    "affected_component": f"{host}:{svc.port}",
                    "evidence": (
                        f"TCP connect succeeded in {svc.latency_ms}ms on {host}:{svc.port} "
                        f"(resolved {resolved_ip}). {id_note}"
                        f"{f' Banner: {svc.banner!r}' if svc.banner else ' No passive banner received.'}"
                    ),
                    "impact": (
                        "Database or internal file-sharing port responded to TCP connection. "
                        "Restrict exposure to authorized networks."
                        if is_sensitive_db
                        else "TCP service is listening. An open port alone is not a confirmed vulnerability."
                    ),
                    "remediation": (
                        "Restrict access using host firewall or security group policies."
                        if is_sensitive_db
                        else "Confirm this service is intentionally exposed and properly patched."
                    ),
                    "limitations": (
                        f"TCP connect probe checked {len(ports_probed)} ports with {timeout_sec:.2f}s per-port timeout."
                    ),
                }
            )

        if not open_services:
            findings.append(
                {
                    "title": "No Probed TCP Ports Responded Open",
                    "category": "Network Exposure & Port Discovery",
                    "scanner_module": "PORT_SCANNER",
                    "severity": "INFO",
                    "confidence": "MEDIUM",
                    "verification_status": "OBSERVED",
                    "observation_status": "INFORMATIONAL",
                    "cvss_score": None,
                    "cvss_vector": None,
                    "affected_component": host,
                    "evidence": (
                        f"Probed {len(services)} TCP ports on {host} ({resolved_ip}): "
                        f"0 open, {closed_count} closed, {filtered_count} filtered/timed out."
                    ),
                    "impact": "No probed TCP ports accepted a connection within the timeout.",
                    "remediation": "Verify firewall rules if expected services were filtered.",
                    "limitations": f"Probed ports: {ports_probed}. UDP and unprobed TCP ports were not checked.",
                }
            )

        return findings

    def scan(self, target: str, config: Optional[PortScanConfig] = None) -> PortScanResult:
        """Execute a TCP Connect port scan against an authorized target."""
        cfg = config or PortScanConfig()
        started = time.monotonic()
        timestamp = datetime.now(timezone.utc).isoformat()
        timeout_sec = min(max(cfg.timeout_sec, MIN_TIMEOUT_SEC), MAX_TIMEOUT_SEC)
        bounded_cfg = PortScanConfig(
            ports=cfg.ports,
            port_start=cfg.port_start,
            port_end=cfg.port_end,
            timeout_sec=timeout_sec,
            scan_timeout_sec=max(1.0, cfg.scan_timeout_sec),
            max_workers=cfg.max_workers,
            retrieve_banners=cfg.retrieve_banners,
            prefer_nmap=cfg.prefer_nmap,
            allow_private_targets=cfg.allow_private_targets,
            fallback_on_nmap_timeout=cfg.fallback_on_nmap_timeout,
        )

        host = target
        resolved_ip: Optional[str] = None
        ports_probed: list[int] = []

        try:
            host, target_port = extract_host(target)
            ports_probed = resolve_safe_ports(bounded_cfg, target_port=target_port)
            resolved_ip = resolve_target_ip(host, allow_private=bounded_cfg.allow_private_targets)

            tool_used = "Python TCP Connect Socket Scanner (Nmap unavailable)"
            services: list[PortObservation]

            if bounded_cfg.prefer_nmap and self.nmap_available:
                try:
                    services = self._run_nmap_scan(resolved_ip, ports_probed, bounded_cfg)
                    tool_used = "Nmap (-sT TCP Connect)"
                except ScanTimeoutError:
                    if not bounded_cfg.fallback_on_nmap_timeout:
                        raise
                    services = self._run_socket_scan(resolved_ip, ports_probed, bounded_cfg)
                    tool_used = "Python TCP Connect Socket Scanner (Nmap timeout fallback)"
            else:
                services = self._run_socket_scan(resolved_ip, ports_probed, bounded_cfg)

            open_count = sum(1 for s in services if s.state == "OPEN")
            closed_count = sum(1 for s in services if s.state == "CLOSED")
            filtered_count = sum(1 for s in services if s.state == "FILTERED")
            findings = self._build_findings(host, resolved_ip, ports_probed, services, timeout_sec)

            return PortScanResult(
                target=host,
                resolved_ip=resolved_ip,
                scan_type="TCP_PORT_SCAN",
                timestamp=timestamp,
                status="completed",
                duration_ms=int((time.monotonic() - started) * 1000),
                tool_used=tool_used,
                nmap_available=self.nmap_available,
                ports_probed=ports_probed,
                open_count=open_count,
                closed_count=closed_count,
                filtered_count=filtered_count,
                services=services,
                findings=findings,
            )

        except InvalidTargetError as exc:
            return PortScanResult(
                target=host,
                resolved_ip=resolved_ip,
                scan_type="TCP_PORT_SCAN",
                timestamp=timestamp,
                status="failed",
                duration_ms=int((time.monotonic() - started) * 1000),
                tool_used="Nmap (-sT TCP Connect)" if (bounded_cfg.prefer_nmap and self.nmap_available) else "Python TCP Connect Socket Scanner",
                nmap_available=self.nmap_available,
                ports_probed=ports_probed,
                error=str(exc),
                error_code="INVALID_TARGET",
            )
        except UnreachableTargetError as exc:
            return PortScanResult(
                target=host,
                resolved_ip=resolved_ip,
                scan_type="TCP_PORT_SCAN",
                timestamp=timestamp,
                status="failed",
                duration_ms=int((time.monotonic() - started) * 1000),
                tool_used="Nmap (-sT TCP Connect)" if (bounded_cfg.prefer_nmap and self.nmap_available) else "Python TCP Connect Socket Scanner",
                nmap_available=self.nmap_available,
                ports_probed=ports_probed,
                error=str(exc),
                error_code="TARGET_UNREACHABLE",
            )
        except ScanTimeoutError as exc:
            return PortScanResult(
                target=host,
                resolved_ip=resolved_ip,
                scan_type="TCP_PORT_SCAN",
                timestamp=timestamp,
                status="failed",
                duration_ms=int((time.monotonic() - started) * 1000),
                tool_used="Nmap (-sT TCP Connect)" if (bounded_cfg.prefer_nmap and self.nmap_available) else "Python TCP Connect Socket Scanner",
                nmap_available=self.nmap_available,
                ports_probed=ports_probed,
                error=str(exc),
                error_code="SCAN_TIMEOUT",
            )
        except PortScanError as exc:
            return PortScanResult(
                target=host,
                resolved_ip=resolved_ip,
                scan_type="TCP_PORT_SCAN",
                timestamp=timestamp,
                status="failed",
                duration_ms=int((time.monotonic() - started) * 1000),
                tool_used="Nmap (-sT TCP Connect)" if (bounded_cfg.prefer_nmap and self.nmap_available) else "Python TCP Connect Socket Scanner",
                nmap_available=self.nmap_available,
                ports_probed=ports_probed,
                error=str(exc),
                error_code="PORT_SCAN_ERROR",
            )


def run_port_scan(
    target: str,
    ports: Optional[list[int]] = None,
    port_start: Optional[int] = None,
    port_end: Optional[int] = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
    retrieve_banners: bool = True,
) -> dict[str, Any]:
    """Convenience function returning a JSON-serializable port scan result."""
    scanner = NmapPortScanner()
    config = PortScanConfig(
        ports=ports,
        port_start=port_start,
        port_end=port_end,
        timeout_sec=timeout_sec,
        scan_timeout_sec=scan_timeout_sec,
        retrieve_banners=retrieve_banners,
    )
    return scanner.scan(target, config).to_dict()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="AegisVAPT Nmap TCP Connect Port Scanner")
    parser.add_argument("target", help="Authorized target hostname, IP, or URL")
    parser.add_argument("--ports", help="Comma-separated list of ports (e.g. 22,80,443)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Per-port timeout in seconds")
    parser.add_argument("--scan-timeout", type=float, default=DEFAULT_SCAN_TIMEOUT_SEC, help="Overall scan timeout in seconds")
    parser.add_argument("--no-banners", action="store_true", help="Disable service banner retrieval")
    args = parser.parse_args()

    parsed_ports = None
    if args.ports:
        parsed_ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]

    output = run_port_scan(
        target=args.target,
        ports=parsed_ports,
        timeout_sec=args.timeout,
        scan_timeout_sec=args.scan_timeout,
        retrieve_banners=not args.no_banners,
    )
    print(json.dumps(output, indent=2))
