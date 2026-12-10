"""
sentinel.local_agent.firewall
==============================
LocalFirewall — in-memory + persisted block-list with optional Windows Firewall
(netsh) enforcement.

Thread-safe: all mutations are protected by threading.Lock so this class can
be called safely from both asyncio callbacks and plain threads.

Default blocked IPs (RFC 5737 documentation ranges, labelled "known_malicious_test"):
    192.0.2.1, 192.0.2.2, 198.51.100.1, 203.0.113.1
"""

from __future__ import annotations

import json
import logging
import os
import platform
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("sentinel.local_agent.firewall")

# ---------------------------------------------------------------------------
# Default bad IPs (RFC 5737 test ranges — no real traffic should come from them)
# ---------------------------------------------------------------------------
_DEFAULT_BAD_IPS: List[str] = [
    "192.0.2.1",
    "192.0.2.2",
    "198.51.100.1",
    "203.0.113.1",
]

_DEFAULT_BAD_IP_REASON = "known_malicious_test"


class LocalFirewall:
    """
    Manages a local security block-list for IPs, domains, and ports.

    Parameters
    ----------
    persist_path:
        Path to the JSON file where the block-list is saved.
        Defaults to ``~/.sentinel/blocklist.json``.
    enforce_os:
        If *True* and the host is Windows, real ``netsh advfirewall`` rules are
        created when an IP or port is blocked.  Requires Administrator rights.
    """

    def __init__(
        self,
        persist_path: Optional[str] = None,
        enforce_os: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self._persist_path = Path(
            persist_path or os.path.expanduser("~/.sentinel/blocklist.json")
        )
        self._enforce_os = enforce_os

        # In-memory store: list of block-entry dicts
        # Each entry: {"type": "ip"|"domain"|"port", "value": ...,
        #               "reason": ..., "blocked_until": ISO str, "added_at": ISO str}
        self._blocklist: List[Dict] = []

        # Seed default bad IPs (they are added with 100-year "permanent" expiry)
        self._init_defaults()

        # Load persisted state (overwrites / merges with defaults)
        self._load()

        logger.info(
            "LocalFirewall initialised | persist_path=%s enforce_os=%s",
            self._persist_path,
            self._enforce_os,
        )

    # ------------------------------------------------------------------
    # Public block methods
    # ------------------------------------------------------------------

    def block_ip(
        self,
        ip: str,
        reason: str = "",
        duration_seconds: int = 3600,
    ) -> Dict:
        """
        Block an IP address.

        Parameters
        ----------
        ip:
            IPv4 or IPv6 address string.
        reason:
            Human-readable reason for the block.
        duration_seconds:
            How long the block is valid (default 1 hour).

        Returns
        -------
        dict with keys: ip, blocked_until (ISO 8601), reason
        """
        expiry = self._expiry_iso(duration_seconds)
        with self._lock:
            self._cleanup_expired()
            # Remove any existing entry for this IP
            self._blocklist = [e for e in self._blocklist if not (e["type"] == "ip" and e["value"] == ip)]
            entry: Dict = {
                "type": "ip",
                "value": ip,
                "reason": reason,
                "blocked_until": expiry,
                "added_at": self._now_iso(),
            }
            self._blocklist.append(entry)
            self._persist()

        if self._enforce_os and platform.system() == "Windows":
            self._netsh_block_ip(ip, reason)

        logger.info("Blocked IP %s until %s | reason=%s", ip, expiry, reason)
        return {"ip": ip, "blocked_until": expiry, "reason": reason}

    def block_domain(
        self,
        domain: str,
        reason: str = "",
        duration_seconds: int = 3600,
    ) -> Dict:
        """
        Block a domain name.

        Returns
        -------
        dict with keys: domain, blocked_until (ISO 8601), reason
        """
        expiry = self._expiry_iso(duration_seconds)
        with self._lock:
            self._cleanup_expired()
            self._blocklist = [
                e for e in self._blocklist if not (e["type"] == "domain" and e["value"] == domain)
            ]
            entry: Dict = {
                "type": "domain",
                "value": domain,
                "reason": reason,
                "blocked_until": expiry,
                "added_at": self._now_iso(),
            }
            self._blocklist.append(entry)
            self._persist()

        logger.info("Blocked domain %s until %s | reason=%s", domain, expiry, reason)
        return {"domain": domain, "blocked_until": expiry, "reason": reason}

    def block_port(
        self,
        port: int,
        reason: str = "",
        duration_seconds: int = 3600,
    ) -> Dict:
        """
        Block a TCP/UDP port number.

        Returns
        -------
        dict with keys: port, blocked_until (ISO 8601), reason
        """
        expiry = self._expiry_iso(duration_seconds)
        with self._lock:
            self._cleanup_expired()
            self._blocklist = [
                e for e in self._blocklist if not (e["type"] == "port" and e["value"] == port)
            ]
            entry: Dict = {
                "type": "port",
                "value": port,
                "reason": reason,
                "blocked_until": expiry,
                "added_at": self._now_iso(),
            }
            self._blocklist.append(entry)
            self._persist()

        if self._enforce_os and platform.system() == "Windows":
            self._netsh_block_port(port, reason)

        logger.info("Blocked port %d until %s | reason=%s", port, expiry, reason)
        return {"port": port, "blocked_until": expiry, "reason": reason}

    # ------------------------------------------------------------------
    # Query methods
    # ------------------------------------------------------------------

    def is_blocked(
        self,
        ip: Optional[str] = None,
        domain: Optional[str] = None,
        port: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """
        Check whether an IP, domain, or port is currently blocked.

        Returns
        -------
        (True, reason_string) if blocked, (False, "") otherwise.
        """
        with self._lock:
            self._cleanup_expired()
            now = datetime.now(timezone.utc)
            for entry in self._blocklist:
                expiry_dt = datetime.fromisoformat(entry["blocked_until"])
                if expiry_dt <= now:
                    continue
                if ip and entry["type"] == "ip" and entry["value"] == ip:
                    return True, entry["reason"]
                if domain and entry["type"] == "domain" and entry["value"] == domain:
                    return True, entry["reason"]
                if port is not None and entry["type"] == "port" and entry["value"] == port:
                    return True, entry["reason"]
        return False, ""

    def get_blocklist(self) -> List[Dict]:
        """
        Return all currently active (non-expired) block entries.

        Returns
        -------
        list of dicts: type, value, reason, blocked_until, added_at
        """
        with self._lock:
            self._cleanup_expired()
            now = datetime.now(timezone.utc)
            return [
                e
                for e in self._blocklist
                if datetime.fromisoformat(e["blocked_until"]) > now
            ]

    def unblock(
        self,
        ip: Optional[str] = None,
        domain: Optional[str] = None,
        port: Optional[int] = None,
    ) -> bool:
        """
        Remove a block entry.

        Returns
        -------
        True if an entry was removed, False if nothing matched.
        """
        removed = False
        with self._lock:
            before = len(self._blocklist)
            if ip:
                self._blocklist = [e for e in self._blocklist if not (e["type"] == "ip" and e["value"] == ip)]
            if domain:
                self._blocklist = [e for e in self._blocklist if not (e["type"] == "domain" and e["value"] == domain)]
            if port is not None:
                self._blocklist = [e for e in self._blocklist if not (e["type"] == "port" and e["value"] == port)]
            removed = len(self._blocklist) < before
            if removed:
                self._persist()

        if removed:
            logger.info("Unblocked: ip=%s domain=%s port=%s", ip, domain, port)
        return removed

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _cleanup_expired(self) -> None:
        """Remove expired entries from the in-memory list (must be called under lock)."""
        now = datetime.now(timezone.utc)
        self._blocklist = [
            e
            for e in self._blocklist
            if datetime.fromisoformat(e["blocked_until"]) > now
        ]

    def _persist(self) -> None:
        """Persist the current block-list to JSON (must be called under lock)."""
        try:
            self._persist_path.parent.mkdir(parents=True, exist_ok=True)
            with self._persist_path.open("w", encoding="utf-8") as fh:
                json.dump(self._blocklist, fh, indent=2)
        except OSError as exc:
            logger.error("Failed to persist blocklist to %s: %s", self._persist_path, exc)

    def _load(self) -> None:
        """Load persisted block-list from JSON, skipping expired entries."""
        if not self._persist_path.exists():
            logger.debug("No persisted blocklist found at %s", self._persist_path)
            return

        try:
            with self._persist_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, list):
                raise ValueError("Unexpected format in blocklist JSON")

            now = datetime.now(timezone.utc)
            loaded: List[Dict] = []
            for entry in data:
                try:
                    expiry = datetime.fromisoformat(entry["blocked_until"])
                    if expiry > now:
                        loaded.append(entry)
                except (KeyError, ValueError):
                    logger.debug("Skipping malformed blocklist entry: %s", entry)

            # Merge loaded with defaults already in self._blocklist
            # (defaults take lower precedence — existing entry for same value wins)
            existing_keys = {(e["type"], str(e["value"])) for e in loaded}
            for e in self._blocklist:
                key = (e["type"], str(e["value"]))
                if key not in existing_keys:
                    loaded.append(e)
                    existing_keys.add(key)

            self._blocklist = loaded
            logger.info("Loaded %d active block entries from %s", len(loaded), self._persist_path)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.error("Failed to load blocklist from %s: %s", self._persist_path, exc)

    def _init_defaults(self) -> None:
        """Pre-populate in-memory list with built-in bad IPs."""
        # 100 years — effectively permanent
        far_future = self._expiry_iso(100 * 365 * 24 * 3600)
        now_iso = self._now_iso()
        for ip in _DEFAULT_BAD_IPS:
            self._blocklist.append(
                {
                    "type": "ip",
                    "value": ip,
                    "reason": _DEFAULT_BAD_IP_REASON,
                    "blocked_until": far_future,
                    "added_at": now_iso,
                }
            )

    # ------------------------------------------------------------------
    # Windows Firewall enforcement
    # ------------------------------------------------------------------

    def _netsh_block_ip(self, ip: str, reason: str) -> None:
        """Add a Windows Firewall rule to drop traffic from *ip*."""
        rule_name = f"SENTINEL_BLOCK_IP_{ip}"
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
            f"description=SENTINEL: {reason}",
            "enable=yes",
        ]
        self._run_netsh(cmd, f"block IP {ip}")

    def _netsh_block_port(self, port: int, reason: str) -> None:
        """Add a Windows Firewall rule to block *port* (in + out)."""
        for direction in ("in", "out"):
            rule_name = f"SENTINEL_BLOCK_PORT_{port}_{direction}"
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                f"dir={direction}",
                "action=block",
                "protocol=TCP",
                f"localport={port}",
                f"description=SENTINEL: {reason}",
                "enable=yes",
            ]
            self._run_netsh(cmd, f"block port {port} {direction}")

    @staticmethod
    def _run_netsh(cmd: List[str], description: str) -> None:
        """Execute a netsh command, logging errors but never raising."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                logger.info("netsh OK: %s", description)
            else:
                logger.warning(
                    "netsh FAILED for '%s': %s", description, result.stderr.strip()
                )
        except FileNotFoundError:
            logger.warning("netsh not found — OS firewall enforcement unavailable")
        except subprocess.TimeoutExpired:
            logger.warning("netsh timed out for: %s", description)
        except OSError as exc:
            logger.error("netsh OSError for '%s': %s", description, exc)

    # ------------------------------------------------------------------
    # Static utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _expiry_iso(duration_seconds: int) -> str:
        from datetime import timedelta
        expiry = datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)
        return expiry.isoformat()
