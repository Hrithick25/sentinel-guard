"""
SENTINEL Core — Per-OS data locations
======================================
No extra dependency (no ``platformdirs``). ``SENTINEL_HOME`` overrides everything.

                user mode                          system / service mode
  Windows       %LOCALAPPDATA%\\Sentinel            %PROGRAMDATA%\\Sentinel
  macOS         ~/Library/Application Support/Sentinel   /Library/Application Support/Sentinel
  Linux         $XDG_DATA_HOME|~/.local/share/sentinel   /var/lib/sentinel
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def data_dir(system: bool = False) -> Path:
    override = os.environ.get("SENTINEL_HOME")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("PROGRAMDATA" if system else "LOCALAPPDATA")
        return Path(base or Path.home() / "AppData" / "Local") / "Sentinel"
    if sys.platform == "darwin":
        root = Path("/Library") if system else Path.home() / "Library"
        return root / "Application Support" / "Sentinel"
    if system:
        return Path("/var/lib/sentinel")
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "sentinel"


def ensure_private_dir(path: Path) -> Path:
    """Create a directory readable only by the current user (POSIX). On Windows the
    per-user/ProgramData default ACLs apply; harden them in the installer."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:  # pragma: no cover
            pass
    return path


def db_path(system: bool = False) -> Path:
    return ensure_private_dir(data_dir(system)) / "sentinel.db"


def quarantine_dir(system: bool = False) -> Path:
    return ensure_private_dir(data_dir(system) / "quarantine")
