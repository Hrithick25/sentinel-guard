"""
sentinel.local_agent
====================
Local background security monitoring package for SENTINEL JARVIS.

Exports the four primary classes:
- LocalSecurityMonitor  : main orchestrator (async)
- LocalFirewall         : in-memory + persisted block-list with optional OS enforcement
- ProcessGuard          : process risk-scoring and kill guard
- NetworkMonitor        : active connections, bandwidth, DNS cache, reputation
"""

from sentinel.local_agent.monitor import LocalSecurityMonitor
from sentinel.local_agent.firewall import LocalFirewall
from sentinel.local_agent.process_guard import ProcessGuard
from sentinel.local_agent.network_monitor import NetworkMonitor

__all__ = ["LocalSecurityMonitor", "LocalFirewall", "ProcessGuard", "NetworkMonitor"]
