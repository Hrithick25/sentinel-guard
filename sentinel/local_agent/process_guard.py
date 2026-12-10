"""
sentinel.local_agent.process_guard
====================================
ProcessGuard — runtime process risk-scoring, whitelisting, and optional
safe kill-with-confirmation.

Risk scoring (additive, clamped to 1.0):
    +1.0 (veto) — name matches known-malicious list (mimikatz, meterpreter …)
    +0.5         — cmdline contains -EncodedCommand or downloadstring
    +0.5         — open connection to C2 ports 4444, 1337, 31337
    +0.4         — exe lives in %TEMP% or /tmp
    +0.2         — no exe path resolvable

Whitelist (auto risk_score=0.0):
    System, svchost.exe, explorer.exe, lsass.exe, csrss.exe, wininit.exe,
    services.exe, smss.exe, dwm.exe, winlogon.exe
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

logger = logging.getLogger("sentinel.local_agent.process_guard")

try:
    import psutil  # type: ignore

    _PSUTIL_OK = True
except ImportError:
    psutil = None  # type: ignore
    _PSUTIL_OK = False
    logger.warning("psutil not available — ProcessGuard functionality limited")

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

WHITELIST: List[str] = [
    "System",
    "svchost.exe",
    "explorer.exe",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "dwm.exe",
    "winlogon.exe",
]

# Names that are an instant veto (risk_score = 1.0, reason = veto)
_VETO_NAMES: List[str] = [
    "mimikatz",
    "meterpreter",
    "msfconsole",
    "msfvenom",
    "nc.exe",          # netcat (Windows)
    "ncat.exe",
    "psexec.exe",
    "pwdump",
    "fgdump",
    "wce.exe",         # Windows Credential Editor
    "lazagne",
    "quasarrat",
    "njrat",
    "darkcomet",
    "nanocore",
    "remcos",
    "xworm",
    "asyncrat",
]

# Ports frequently used by C2 frameworks
_C2_PORTS: frozenset = frozenset([4444, 1337, 31337, 8888, 9999, 6666])

# Encoded-command / download indicators in cmdline (case-insensitive substrings)
_CMDLINE_SUSPICIOUS: List[str] = [
    "-EncodedCommand",
    "-enc ",
    "downloadstring",
    "downloadfile",
    "iex(",
    "invoke-expression",
    "invoke-mimikatz",
    "net.webclient",
    "frombase64string",
    "bitstransfer",
    "certutil -decode",
    "certutil -urlcache",
]


class ProcessGuard:
    """
    Scans running processes for malicious indicators and allows safe
    termination of suspicious processes.
    """

    def scan_running_processes(self) -> List[Dict[str, Any]]:
        """
        Iterate all running processes and compute a risk score for each.

        Returns
        -------
        List of dicts with keys:
            pid, name, exe, username, cmdline_str, risk_score (0.0–1.0),
            reason (str), connections_count (int)

        Returns an empty list (with a warning key) if psutil is unavailable.
        """
        if not _PSUTIL_OK:
            logger.warning("psutil unavailable — scan_running_processes returning empty")
            return [{"psutil_unavailable": True}]  # type: ignore[list-item]

        results: List[Dict[str, Any]] = []
        attrs = ["pid", "name", "cmdline", "exe", "username"]

        for proc in psutil.process_iter(attrs, ad_value=None):
            info: Dict[str, Any] = proc.info  # type: ignore[attr-defined]
            pid: Optional[int] = info.get("pid")
            name: str = info.get("name") or ""
            exe: Optional[str] = info.get("exe")
            username: Optional[str] = info.get("username")
            cmdline_parts: Optional[List[str]] = info.get("cmdline")
            cmdline_str: str = " ".join(cmdline_parts) if cmdline_parts else ""

            # Whitelist check — skip risk computation entirely
            if name in WHITELIST:
                results.append(
                    {
                        "pid": pid,
                        "name": name,
                        "exe": exe,
                        "username": username,
                        "cmdline_str": cmdline_str,
                        "risk_score": 0.0,
                        "reason": "whitelisted",
                        "connections_count": 0,
                    }
                )
                continue

            risk: float = 0.0
            reasons: List[str] = []

            # --- Veto: known malicious name -------
            name_lower = name.lower()
            if any(v in name_lower for v in _VETO_NAMES):
                results.append(
                    {
                        "pid": pid,
                        "name": name,
                        "exe": exe,
                        "username": username,
                        "cmdline_str": cmdline_str,
                        "risk_score": 1.0,
                        "reason": "VETO: known malicious process name",
                        "connections_count": 0,
                    }
                )
                logger.warning("VETO process detected: %s (pid=%s)", name, pid)
                continue

            # --- Cmdline indicators ---------------
            cmdline_lower = cmdline_str.lower()
            for indicator in _CMDLINE_SUSPICIOUS:
                if indicator.lower() in cmdline_lower:
                    risk += 0.5
                    reasons.append(f"cmdline:{indicator}")
                    break  # one hit is enough for the +0.5

            # --- No exe path ---------------------
            if not exe:
                risk += 0.2
                reasons.append("no_exe_path")

            # --- Temp directory ------------------
            temp_dirs = [os.environ.get("TEMP", ""), os.environ.get("TMP", ""), "/tmp"]
            if exe and any(td and exe.lower().startswith(td.lower()) for td in temp_dirs if td):
                risk += 0.4
                reasons.append("exe_in_temp")

            # --- C2 port connections --------------
            conn_count = 0
            try:
                proc_obj = psutil.Process(pid)
                conns = proc_obj.connections(kind="inet")
                conn_count = len(conns)
                for c in conns:
                    raddr = c.raddr
                    if raddr and raddr.port in _C2_PORTS:
                        risk += 0.5
                        reasons.append(f"c2_port:{raddr.port}")
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            risk = min(risk, 1.0)

            results.append(
                {
                    "pid": pid,
                    "name": name,
                    "exe": exe,
                    "username": username,
                    "cmdline_str": cmdline_str,
                    "risk_score": round(risk, 3),
                    "reason": ", ".join(reasons) if reasons else "clean",
                    "connections_count": conn_count,
                }
            )

        logger.debug("scan_running_processes: scanned %d processes", len(results))
        return results

    # ------------------------------------------------------------------

    def kill_process(self, pid: int, reason: str, confirm: bool = False) -> Dict[str, Any]:
        """
        Terminate a process by PID.

        Parameters
        ----------
        pid:
            Target process ID.
        reason:
            Human-readable reason (logged).
        confirm:
            Safety gate — must be explicitly set to *True* to execute the kill.

        Returns
        -------
        dict: success (bool), pid, reason, [error] on failure
        """
        if not confirm:
            return {
                "success": False,
                "pid": pid,
                "reason": reason,
                "error": "confirm=True required",
            }

        if not _PSUTIL_OK:
            return {
                "success": False,
                "pid": pid,
                "reason": reason,
                "error": "psutil not available",
            }

        try:
            proc = psutil.Process(pid)
            proc.terminate()
            logger.warning("Terminated process pid=%d | reason=%s", pid, reason)
            return {"success": True, "pid": pid, "reason": reason}
        except psutil.NoSuchProcess:
            return {
                "success": False,
                "pid": pid,
                "reason": reason,
                "error": "no such process",
            }
        except psutil.AccessDenied:
            return {
                "success": False,
                "pid": pid,
                "reason": reason,
                "error": "access denied",
            }
        except Exception as exc:  # pragma: no cover
            logger.exception("Unexpected error killing pid=%d: %s", pid, exc)
            return {
                "success": False,
                "pid": pid,
                "reason": reason,
                "error": str(exc),
            }

    # ------------------------------------------------------------------

    def get_process_tree(self, pid: int) -> Dict[str, Any]:
        """
        Return a recursive process tree rooted at *pid*.

        Returns
        -------
        dict: {pid, name, children: [<recursive>]}

        Returns {"pid": pid, "name": "unknown", "children": [], "error": ...}
        on any failure.
        """
        if not _PSUTIL_OK:
            return {
                "pid": pid,
                "name": "unknown",
                "children": [],
                "error": "psutil not available",
            }

        def _build(p: "psutil.Process") -> Dict[str, Any]:  # type: ignore[name-defined]
            try:
                name = p.name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "unknown"
            children: List[Dict] = []
            try:
                for child in p.children(recursive=False):
                    children.append(_build(child))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            return {"pid": p.pid, "name": name, "children": children}

        try:
            root = psutil.Process(pid)
            return _build(root)
        except psutil.NoSuchProcess:
            return {
                "pid": pid,
                "name": "unknown",
                "children": [],
                "error": f"no process with pid {pid}",
            }
        except psutil.AccessDenied:
            return {
                "pid": pid,
                "name": "unknown",
                "children": [],
                "error": "access denied",
            }
        except Exception as exc:  # pragma: no cover
            return {
                "pid": pid,
                "name": "unknown",
                "children": [],
                "error": str(exc),
            }
