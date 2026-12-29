import errno
import socket
import subprocess
import threading
import unittest
from unittest.mock import patch

from backend.scanners.port_scanner import (
    NmapPortScanner,
    PortScanConfig,
    UnreachableTargetError,
    identify_service,
    run_port_scan,
)


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn -p 22,80,443 -sV -oX - 127.0.0.1">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.2p1" extrainfo="Debian 2"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="conn-refused"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered" reason="no-response"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNmapPortScanner(unittest.TestCase):
    def test_live_socket_connect_and_banner_retrieval(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        open_port = server.getsockname()[1]

        # Find an unused port expected to be closed
        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = closed_sock.getsockname()[1]
        closed_sock.close()

        stop_event = threading.Event()

        def serve_banner() -> None:
            server.settimeout(0.5)
            while not stop_event.is_set():
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")

        thread = threading.Thread(target=serve_banner, daemon=True)
        thread.start()

        try:
            scanner = NmapPortScanner(nmap_path="")
            result = scanner.scan(
                "127.0.0.1",
                PortScanConfig(
                    ports=[open_port, closed_port],
                    timeout_sec=1.0,
                    retrieve_banners=True,
                    prefer_nmap=False,
                ),
            )
        finally:
            stop_event.set()
            server.close()
            thread.join(timeout=2)

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.open_count, 1)
        self.assertEqual(result.closed_count, 1)
        by_port = {svc.port: svc for svc in result.services}

        self.assertEqual(by_port[open_port].state, "OPEN")
        self.assertEqual(by_port[open_port].identified_service, "SSH")
        self.assertEqual(by_port[open_port].identification_source, "banner_match")
        self.assertEqual(by_port[open_port].confidence, "HIGH")
        self.assertEqual(by_port[open_port].version, "OpenSSH_8.9p1")
        self.assertIn("SSH-2.0-OpenSSH_8.9p1", by_port[open_port].banner or "")

        self.assertEqual(by_port[closed_port].state, "CLOSED")

    def test_nmap_xml_parsing_and_execution(self) -> None:
        scanner = NmapPortScanner(nmap_path="/usr/bin/nmap")
        completed_proc = subprocess.CompletedProcess(
            args=["nmap"],
            returncode=0,
            stdout=SAMPLE_NMAP_XML,
            stderr="",
        )

        with patch("backend.scanners.port_scanner.subprocess.run", return_value=completed_proc):
            result = scanner.scan(
                "127.0.0.1",
                PortScanConfig(ports=[22, 80, 443], prefer_nmap=True, retrieve_banners=True),
            )

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.tool_used, "Nmap (-sT TCP Connect)")
        self.assertEqual(result.open_count, 1)
        self.assertEqual(result.closed_count, 1)
        self.assertEqual(result.filtered_count, 1)

        by_port = {svc.port: svc for svc in result.services}
        self.assertEqual(by_port[22].identified_service, "SSH")
        self.assertEqual(by_port[22].identification_source, "nmap_probe")
        self.assertEqual(by_port[22].version, "OpenSSH 9.2p1")
        self.assertEqual(by_port[80].state, "CLOSED")
        self.assertEqual(by_port[443].state, "FILTERED")

    def test_nmap_timeout_error_handling(self) -> None:
        scanner = NmapPortScanner(nmap_path="/usr/bin/nmap")

        with patch(
            "backend.scanners.port_scanner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["nmap"], timeout=5.0),
        ):
            result = scanner.scan(
                "127.0.0.1",
                PortScanConfig(ports=[80], scan_timeout_sec=5.0, prefer_nmap=True),
            )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.error_code, "SCAN_TIMEOUT")
        self.assertIn("exceeded timeout", result.error or "")

    def test_dns_failure_returns_unreachable_target(self) -> None:
        with patch(
            "backend.scanners.port_scanner.socket.getaddrinfo",
            side_effect=socket.gaierror("Name or service not known"),
        ):
            result = run_port_scan("nonexistent.invalid.lab", ports=[80])

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error_code"], "TARGET_UNREACHABLE")
        self.assertIn("DNS resolution failed", result["error"])

    def test_network_unreachable_oserror(self) -> None:
        scanner = NmapPortScanner(nmap_path="")
        with patch.object(
            scanner,
            "retrieve_tcp_banner",
            side_effect=UnreachableTargetError("Target 192.0.2.10 is unreachable on port 80: No route to host"),
        ):
            result = scanner.scan(
                "192.0.2.10",
                PortScanConfig(ports=[80], prefer_nmap=False, retrieve_banners=True),
            )

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.error_code, "TARGET_UNREACHABLE")

    def test_socket_ehostunreach_raises_unreachable(self) -> None:
        scanner = NmapPortScanner(nmap_path="")
        err = OSError(errno.EHOSTUNREACH, "No route to host")
        with patch("backend.scanners.port_scanner.socket.socket") as mock_sock_cls:
            mock_sock = mock_sock_cls.return_value
            mock_sock.connect.side_effect = err
            with self.assertRaises(UnreachableTargetError):
                scanner.retrieve_tcp_banner("192.0.2.55", 80, 1.0)

    def test_ssrf_and_invalid_targets_blocked(self) -> None:
        for bad_target in ("169.254.169.254", "metadata.google.internal", "file:///etc/passwd", ""):
            res = run_port_scan(bad_target, ports=[80])
            self.assertEqual(res["status"], "failed", f"Expected failure for {bad_target}")
            self.assertEqual(res["error_code"], "INVALID_TARGET", f"Unexpected code for {bad_target}")

    def test_port_heuristic_never_guesses_version(self) -> None:
        obs = identify_service(port=3306, state="OPEN", banner=None, latency_ms=12)
        self.assertEqual(obs.identified_service, "MySQL")
        self.assertEqual(obs.identification_source, "port_heuristic")
        self.assertEqual(obs.confidence, "LOW")
        self.assertIsNone(obs.version)


if __name__ == "__main__":
    unittest.main()
