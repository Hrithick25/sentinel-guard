"""
sentinel.jarvis_config
======================
Pydantic configuration model for SENTINEL JARVIS.

Usage::
    from sentinel.jarvis_config import JarvisConfig
    cfg = JarvisConfig.load()
    cfg.dashboard_port = 9999
    cfg.save()
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

try:
    from pydantic import BaseModel, Field
    _PYDANTIC = True
except ImportError:  # pragma: no cover
    _PYDANTIC = False

DEFAULT_CONFIG_DIR = Path.home() / ".sentinel"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.json"

_DEFAULTS = {
    "dashboard_port": 8888,
    "proxy_port": 8080,
    "proxy_enabled": False,
    "voice_enabled": False,
    "os_firewall_enabled": False,
    "shadow_mode": False,
    "upper_threshold": 0.70,
    "lower_threshold": 0.35,
    "monitor_paths": ["~"],
    "log_level": "INFO",
    "auto_block_above": 0.90,
    "require_approval_above": 0.70,
}

if _PYDANTIC:
    class JarvisConfig(BaseModel):
        """Full SENTINEL JARVIS configuration, backed by ~/.sentinel/config.json."""

        dashboard_port: int = Field(default=8888, description="Port for the monitoring dashboard")
        proxy_port: int = Field(default=8080, description="Port for the transparent proxy firewall")
        proxy_enabled: bool = Field(default=False, description="Enable the HTTP proxy firewall")
        voice_enabled: bool = Field(default=False, description="Enable Jarvis voice announcements")
        os_firewall_enabled: bool = Field(default=False, description="Enforce blocks via OS firewall rules")
        shadow_mode: bool = Field(default=False, description="Monitor-only: never actually block")
        upper_threshold: float = Field(default=0.70, description="Score above which events are blocked")
        lower_threshold: float = Field(default=0.35, description="Score below which events are allowed silently")
        monitor_paths: List[str] = Field(default_factory=lambda: ["~"], description="Filesystem paths to monitor")
        log_level: str = Field(default="INFO", description="Python logging level")
        auto_block_above: float = Field(default=0.90, description="Auto-block threshold (no approval needed)")
        require_approval_above: float = Field(default=0.70, description="Score above which manual approval is requested")

        # ── persistence ───────────────────────────────────────────────────────

        @classmethod
        def load(cls, path: Optional[str] = None) -> "JarvisConfig":
            """Load config from *path* (default ~/.sentinel/config.json).

            Creates the file with defaults if it does not exist.
            """
            cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
            if not cfg_path.exists():
                cfg_path.parent.mkdir(parents=True, exist_ok=True)
                instance = cls()
                instance.save(str(cfg_path))
                return instance
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return cls(**data)
            except Exception:
                return cls()

        def save(self, path: Optional[str] = None) -> None:
            """Persist this config to *path* (default ~/.sentinel/config.json)."""
            cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(self.model_dump(), f, indent=2)

else:
    # Lightweight fallback when pydantic is not installed
    class JarvisConfig:  # type: ignore[no-redef]
        """Fallback JarvisConfig (no pydantic)."""

        def __init__(self, **kwargs):
            for k, v in _DEFAULTS.items():
                setattr(self, k, kwargs.get(k, v))

        @classmethod
        def load(cls, path: Optional[str] = None) -> "JarvisConfig":
            cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
            if not cfg_path.exists():
                cfg_path.parent.mkdir(parents=True, exist_ok=True)
                instance = cls()
                instance.save(str(cfg_path))
                return instance
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return cls(**data)
            except Exception:
                return cls()

        def save(self, path: Optional[str] = None) -> None:
            cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(self.__dict__, f, indent=2)

        def model_dump(self) -> dict:
            return {k: getattr(self, k) for k in _DEFAULTS}


__all__ = ["JarvisConfig", "DEFAULT_CONFIG_PATH", "DEFAULT_CONFIG_DIR"]
