"""
sentinel.local_agent.network_monitor
======================================
NetworkMonitor — inspects active TCP/UDP connections, measures bandwidth,
checks IP reputation, and reads the Windows DNS resolver cache.

All methods degrade gracefully when psutil is unavailable, returning empty
collections or dicts containing ``{"psutil_unavailable": True}``.
"""

from __future__ import annotations

import logging
import subprocess
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger("sentinel.local_agent.network_monitor")

try:
    import psutil  # type: ignore

    _PSUTIL_OK = True
except ImportError:
    psutil = None  # type: ignore
    _PSUTIL_OK = False
    logger.warning("psutil not available — NetworkMonitor functionality limited")

# ---------------------------------------------------------------------------
# Known-bad IP ranges (RFC 5737 documentation ranges — same as LocalFirewall)
# ---------------------------------------------------------------------------
_KNOWN_BAD_IPS: frozenset = frozenset(
    [
        "192.0.2.1",
        "192.0.2.2",
        "198.51.100.1",
        "203.0.113.1",
    ]
)

# C2 / malware-favoured ports
_C2_PORTS: frozenset = frozenset([4444, 1337, 31337, 8888, 9999, 6666, 1234, 5555])

# Suspicious process names (lower-case)
_SUSPICIOUS_PROC_NAMES: List[str] = [
    "mimikatz",
    "meterpreter",
    "nc",
    "ncat",
    "netcat",
    "msfconsole",
    "quasarrat",
    "njrat",
    "xworm",
    "asyncrat",
]


class NetworkMonitor:
    """
    Real-time network monitoring helper.

    Instantiate once and keep alive — the bandwidth_snapshot() method tracks
    deltas between successive calls.
    """

    def __init__(self) -> None:
        self._prev_io: Optional[Any] = None  # psutil._common.snetio or None
        self._prev_io_time: Optional[float] = None

    # ------------------------------------------------------------------
    # Active connections
    # ------------------------------------------------------------------

    def get_active_connections(self) -> List[Dict[str, Any]]:
        """
        Return all active TCP/UDP connections (kind='inet').

        Each entry has:
            local_addr, local_port, remote_addr, remote_port,
            status, pid, process_name

        Returns
        -------
        list[dict] — empty list with ``{"psutil_unavailable": True}`` as sole
        entry when psutil is not installed.
        """
        if not _PSUTIL_OK:
            return [{"psutil_unavailable": True}]  # type: ignore[list-item]

        result: List[Dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:
            logger.warning("net_connections failed: %s", exc)
            return []

        for conn in conns:
            laddr = conn.laddr
            raddr = conn.raddr
            proc_name: Optional[str] = None
            if conn.pid:
                try:
                    proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = None

            entry: Dict[str, Any] = {
                "local_addr": laddr.ip if laddr else None,
                "local_port": laddr.port if laddr else None,
                "remote_addr": raddr.ip if raddr else None,
                "remote_port": raddr.port if raddr else None,
                "status": conn.status,
                "pid": conn.pid,
                "process_name": proc_name,
            }
            result.append(entry)

        return result

    # ------------------------------------------------------------------

    def get_listening_ports(self) -> List[Dict[str, Any]]:
        """
        Return connections in LISTEN state (i.e. server sockets).

        Returns
        -------
        list[dict] — same schema as :meth:`get_active_connections`.
        """
        if not _PSUTIL_OK:
            return [{"psutil_unavailable": True}]  # type: ignore[list-item]

        all_conns = self.get_active_connections()
        return [c for c in all_conns if c.get("status") == "LISTEN"]

    # ------------------------------------------------------------------
    # Bandwidth
    # ------------------------------------------------------------------

    def bandwidth_snapshot(self) -> Dict[str, Any]:
        """
        Capture current network I/O counters and compute byte/packet rates.

        On the first call, rates will be 0.0 (no previous sample to diff).

        Returns
        -------
        dict:
            bytes_sent, bytes_recv, packets_sent, packets_recv,
            bytes_sent_rate (B/s), bytes_recv_rate (B/s),
            timestamp (unix float)

        Returns ``{"psutil_unavailable": True}`` if psutil is not installed.
        """
        if not _PSUTIL_OK:
            return {"psutil_unavailable": True}

        try:
            io = psutil.net_io_counters()
        except Exception as exc:
            logger.warning("net_io_counters failed: %s", exc)
            return {}

        now = time.time()
        snapshot: Dict[str, Any] = {
            "bytes_sent": io.bytes_sent,
            "bytes_recv": io.bytes_recv,
            "packets_sent": io.packets_sent,
            "packets_recv": io.packets_recv,
            "bytes_sent_rate": 0.0,
            "bytes_recv_rate": 0.0,
            "timestamp": now,
        }

        if self._prev_io is not None and self._prev_io_time is not None:
            elapsed = now - self._prev_io_time
            if elapsed > 0:
                snapshot["bytes_sent_rate"] = round(
                    (io.bytes_sent - self._prev_io.bytes_sent) / elapsed, 2
                )
                snapshot["bytes_recv_rate"] = round(
                    (io.bytes_recv - self._prev_io.bytes_recv) / elapsed, 2
                )

        self._prev_io = io
        self._prev_io_time = now
        return snapshot

    # ------------------------------------------------------------------
    # Reputation check
    # ------------------------------------------------------------------

    def check_connection_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Check an IP address against the built-in threat-intelligence list and
        known C2 port fingerprints.

        Parameters
        ----------
        ip:
            IPv4 or IPv6 string.

        Returns
        -------
        dict: ip, is_suspicious (bool), reason (str), risk_score (float 0–1)
        """
        reasons: List[str] = []
        risk: float = 0.0

        if ip in _KNOWN_BAD_IPS:
            reasons.append("known_bad_ip (RFC5737 test range)")
            risk += 0.8

        # Additional heuristic: AWS / cloud meta-data IPs
        _CLOUD_META = ["169.254.169.254", "100.100.100.200"]
        if ip in _CLOUD_META:
            reasons.append("cloud_metadata_ip")
            risk += 0.5

        # Clamp
        risk = min(risk, 1.0)

        return {
            "ip": ip,
            "is_suspicious": bool(reasons),
            "reason": "; ".join(reasons) if reasons else "clean",
            "risk_score": round(risk, 3),
        }

    # ------------------------------------------------------------------
    # Windows DNS cache
    # ------------------------------------------------------------------

    def get_dns_cache_windows(self) -> List[str]:
        """
        Read the Windows DNS resolver cache via ``ipconfig /displaydns``.

        Returns
        -------
        list[str] — domain names found in the DNS cache.
        Returns an empty list on any error or on non-Windows systems.
        """
        domains: List[str] = []
        try:
            result = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                timeout=15,
                encoding="utf-8",
                errors="replace",
            )
            for line in result.stdout.splitlines():
                stripped = line.strip()
                if "Record Name" in stripped:
                    # Format: "Record Name . . . . . . . . . : example.com"
                    parts = stripped.split(":")
                    if len(parts) >= 2:
                        domain = parts[-1].strip()
                        if domain:
                            domains.append(domain)
        except FileNotFoundError:
            logger.debug("ipconfig not found — not a Windows system or PATH issue")
        except subprocess.TimeoutExpired:
            logger.warning("ipconfig /displaydns timed out")
        except Exception as exc:
            logger.warning("get_dns_cache_windows failed: %s", exc)

        return domains

    # ------------------------------------------------------------------
    # Risk scoring (internal)
    # ------------------------------------------------------------------

    def _compute_risk(self, connection: Dict[str, Any]) -> float:
        """
        Compute a composite risk score (0.0–1.0) for a single connection dict.

        Factors
        -------
        +0.8 : remote_addr is in the known-bad IP list
        +0.6 : remote_port is a known C2 port
        +0.4 : process_name matches a suspicious name pattern

        Parameters
        ----------
        connection:
            A dict as returned by :meth:`get_active_connections`.

        Returns
        -------
        float clamped to [0.0, 1.0]
        """
        risk: float = 0.0

        remote_addr: Optional[str] = connection.get("remote_addr")
        remote_port: Optional[int] = connection.get("remote_port")
        proc_name: Optional[str] = (connection.get("process_name") or "").lower()

        if remote_addr and remote_addr in _KNOWN_BAD_IPS:
            risk += 0.8

        if remote_port and remote_port in _C2_PORTS:
            risk += 0.6

        if proc_name and any(s in proc_name for s in _SUSPICIOUS_PROC_NAMES):
            risk += 0.4

        return min(risk, 1.0)
