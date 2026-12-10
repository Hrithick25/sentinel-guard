"""
sentinel.local_agent.monitor
============================
LocalSecurityMonitor — main async orchestrator for the SENTINEL JARVIS local agent.

Responsibilities:
- Spawns asyncio background tasks for process scanning (every 5 s) and
  network-connection scanning (every 3 s).
- Optionally starts a watchdog filesystem observer on configured watch paths.
- Enqueues every discovery as a SecurityEvent on an asyncio.Queue for
  downstream consumers (dashboard, action engine, etc.).
- Exposes get_status() for health / metrics.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("sentinel.local_agent.monitor")

# ---------------------------------------------------------------------------
# Optional heavy dependencies — fail gracefully
# ---------------------------------------------------------------------------
try:
    import psutil  # type: ignore

    _PSUTIL_OK = True
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore
    _PSUTIL_OK = False
    logger.warning("psutil not available, process/network monitoring disabled")

try:
    from watchdog.observers import Observer  # type: ignore
    from watchdog.events import FileSystemEventHandler  # type: ignore

    _WATCHDOG_OK = True
except ImportError:  # pragma: no cover
    _WATCHDOG_OK = False
    logger.warning("watchdog not available, filesystem monitoring disabled")

# ---------------------------------------------------------------------------
# Local imports — imported lazily to avoid circular deps at package load time
# ---------------------------------------------------------------------------
try:
    from sentinel.core.events import EventKind, SecurityEvent  # type: ignore
except ImportError:
    # Minimal stand-ins so the module works in isolation
    from enum import Enum, auto

    class EventKind(Enum):  # type: ignore
        PROCESS = auto()
        NETWORK_FLOW = auto()
        FILE = auto()

    class SecurityEvent:  # type: ignore
        """Minimal stand-in SecurityEvent."""

        def __init__(self, kind: "EventKind", payload: Dict[str, Any]) -> None:
            self.kind = kind
            self.payload = payload
            self.timestamp = time.time()

        def __repr__(self) -> str:  # pragma: no cover
            return f"SecurityEvent(kind={self.kind}, payload={self.payload})"


# ---------------------------------------------------------------------------
# Watchdog → SecurityEvent bridge
# ---------------------------------------------------------------------------
if _WATCHDOG_OK:

    class _SentinelFSEventHandler(FileSystemEventHandler):
        """Converts watchdog filesystem events into SecurityEvent objects."""

        def __init__(self, queue: asyncio.Queue, loop: asyncio.AbstractEventLoop) -> None:
            super().__init__()
            self._queue = queue
            self._loop = loop

        def _enqueue(self, action: str, src_path: str) -> None:
            event = SecurityEvent(
                kind=EventKind.FILE,
                payload={"path": src_path, "action": action},
            )
            # Thread-safe put from watchdog's worker thread into the asyncio queue
            self._loop.call_soon_threadsafe(self._queue.put_nowait, event)

        def on_created(self, event) -> None:  # type: ignore[override]
            if not event.is_directory:
                self._enqueue("created", event.src_path)

        def on_modified(self, event) -> None:  # type: ignore[override]
            if not event.is_directory:
                self._enqueue("modified", event.src_path)

        def on_deleted(self, event) -> None:  # type: ignore[override]
            if not event.is_directory:
                self._enqueue("deleted", event.src_path)

        def on_moved(self, event) -> None:  # type: ignore[override]
            # Treat a move as a delete + create pair
            self._enqueue("deleted", event.src_path)
            self._enqueue("created", event.dest_path)


# ---------------------------------------------------------------------------
# LocalSecurityMonitor
# ---------------------------------------------------------------------------


class LocalSecurityMonitor:
    """
    Main orchestrator for local real-time security monitoring.

    Usage::

        monitor = LocalSecurityMonitor(config={"watch_paths": ["/home/user"]})
        await monitor.start()
        queue = monitor.get_event_queue()
        event = await queue.get()
        ...
        await monitor.stop()
    """

    # Intervals (seconds)
    _PROCESS_INTERVAL: float = 5.0
    _NETWORK_INTERVAL: float = 3.0

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialise the monitor.

        Parameters
        ----------
        config:
            Optional configuration dict.  Supported keys:

            * ``watch_paths`` (list[str]): directories to watch for filesystem
              changes.  Defaults to the user's home directory.
            * ``scan_interval`` (float): process scan interval in seconds.
              Defaults to 5.
            * ``network_interval`` (float): network scan interval in seconds.
              Defaults to 3.
        """
        cfg = config or {}
        self._watch_paths: List[str] = cfg.get(
            "watch_paths", [str(Path.home())]
        )
        self._scan_interval: float = float(cfg.get("scan_interval", self._PROCESS_INTERVAL))
        self._network_interval: float = float(
            cfg.get("network_interval", self._NETWORK_INTERVAL)
        )

        self._event_queue: asyncio.Queue = asyncio.Queue()
        self._tasks: List[asyncio.Task] = []
        self._observer: Optional[Any] = None  # watchdog Observer
        self._running: bool = False
        self._start_time: Optional[float] = None

        # Metrics
        self._processes_scanned: int = 0
        self._events_generated: int = 0

        logger.debug(
            "LocalSecurityMonitor initialised | watch_paths=%s scan_interval=%.1fs "
            "network_interval=%.1fs",
            self._watch_paths,
            self._scan_interval,
            self._network_interval,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def start(self) -> None:
        """
        Start all background monitoring tasks.

        * Process scanner loop (every ``scan_interval`` seconds).
        * Network connection loop (every ``network_interval`` seconds).
        * Filesystem watcher (watchdog, if available).
        """
        if self._running:
            logger.warning("LocalSecurityMonitor is already running; ignoring start()")
            return

        self._running = True
        self._start_time = time.monotonic()
        logger.info("LocalSecurityMonitor starting …")

        if _PSUTIL_OK:
            self._tasks.append(
                asyncio.create_task(self._process_scan_loop(), name="process-scanner")
            )
            self._tasks.append(
                asyncio.create_task(self._network_scan_loop(), name="network-scanner")
            )
        else:
            logger.warning("psutil not available, process/network monitoring disabled")

        if _WATCHDOG_OK:
            self._start_filesystem_watcher()
        else:
            logger.warning("watchdog not available, filesystem monitoring disabled")

        logger.info("LocalSecurityMonitor started — %d async tasks active", len(self._tasks))

    async def stop(self) -> None:
        """Gracefully cancel all background tasks and stop the filesystem observer."""
        if not self._running:
            return

        self._running = False
        logger.info("LocalSecurityMonitor stopping …")

        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

        if self._observer is not None:
            self._observer.stop()
            self._observer.join()
            self._observer = None

        logger.info("LocalSecurityMonitor stopped")

    def get_event_queue(self) -> asyncio.Queue:
        """Return the shared SecurityEvent queue for downstream consumers."""
        return self._event_queue

    def get_status(self) -> Dict[str, Any]:
        """
        Return a snapshot of the monitor's current state.

        Returns
        -------
        dict with keys:
            running, processes_scanned, events_generated, uptime_seconds
        """
        uptime = (
            time.monotonic() - self._start_time if self._start_time is not None else 0.0
        )
        return {
            "running": self._running,
            "processes_scanned": self._processes_scanned,
            "events_generated": self._events_generated,
            "uptime_seconds": round(uptime, 2),
        }

    # ------------------------------------------------------------------
    # Internal — background loops
    # ------------------------------------------------------------------

    async def _process_scan_loop(self) -> None:
        """Periodically iterate running processes and enqueue PROCESS events."""
        logger.debug("Process scan loop started (interval=%.1fs)", self._scan_interval)
        while self._running:
            try:
                await self._scan_processes()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover
                logger.exception("Unexpected error in process scan loop: %s", exc)
            await asyncio.sleep(self._scan_interval)

    async def _network_scan_loop(self) -> None:
        """Periodically inspect network connections and enqueue NETWORK_FLOW events."""
        logger.debug("Network scan loop started (interval=%.1fs)", self._network_interval)
        while self._running:
            try:
                await self._scan_network()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover
                logger.exception("Unexpected error in network scan loop: %s", exc)
            await asyncio.sleep(self._network_interval)

    async def _scan_processes(self) -> None:
        """Scan running processes and push SecurityEvent(PROCESS) for each."""
        assert psutil is not None  # guarded by _PSUTIL_OK before entering loop

        attrs = ["pid", "name", "cmdline", "exe", "username"]
        try:
            proc_list = list(psutil.process_iter(attrs, ad_value=None))
        except Exception as exc:  # pragma: no cover
            logger.warning("process_iter failed: %s", exc)
            return

        for proc in proc_list:
            info = proc.info  # type: ignore[attr-defined]
            self._processes_scanned += 1
            try:
                cmdline = info.get("cmdline") or []
                payload: Dict[str, Any] = {
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "exe": info.get("exe"),
                    "username": info.get("username"),
                    "cmdline": " ".join(cmdline) if cmdline else "",
                }
                event = SecurityEvent(kind=EventKind.PROCESS, payload=payload)
                await self._event_queue.put(event)
                self._events_generated += 1
            except Exception as exc:  # pragma: no cover
                logger.debug("Error building PROCESS event for pid=%s: %s", info.get("pid"), exc)

    async def _scan_network(self) -> None:
        """Scan active network connections and push SecurityEvent(NETWORK_FLOW) for each."""
        assert psutil is not None

        try:
            connections = psutil.net_connections(kind="inet")
        except Exception as exc:  # pragma: no cover
            logger.warning("net_connections failed: %s", exc)
            return

        for conn in connections:
            try:
                laddr = conn.laddr
                raddr = conn.raddr
                payload: Dict[str, Any] = {
                    "laddr": f"{laddr.ip}:{laddr.port}" if laddr else None,
                    "raddr": f"{raddr.ip}:{raddr.port}" if raddr else None,
                    "status": conn.status,
                    "pid": conn.pid,
                }
                event = SecurityEvent(kind=EventKind.NETWORK_FLOW, payload=payload)
                await self._event_queue.put(event)
                self._events_generated += 1
            except Exception as exc:  # pragma: no cover
                logger.debug("Error building NETWORK_FLOW event: %s", exc)

    # ------------------------------------------------------------------
    # Internal — filesystem watcher
    # ------------------------------------------------------------------

    def _start_filesystem_watcher(self) -> None:
        """Spin up the watchdog Observer on all configured watch paths."""
        loop = asyncio.get_event_loop()
        handler = _SentinelFSEventHandler(queue=self._event_queue, loop=loop)
        observer = Observer()
        for path in self._watch_paths:
            if os.path.isdir(path):
                observer.schedule(handler, path, recursive=True)
                logger.debug("Filesystem watcher scheduled for: %s", path)
            else:
                logger.warning("Watch path does not exist, skipping: %s", path)
        observer.start()
        self._observer = observer
        logger.info("Filesystem observer started on %d path(s)", len(self._watch_paths))

    # ------------------------------------------------------------------
    # Helper — SHA-256 (used by filesystem event handler for small files)
    # ------------------------------------------------------------------

    @staticmethod
    def _sha256(path: str) -> Optional[str]:
        """Return hex SHA-256 of *path* if it is a small readable file, else None."""
        try:
            size = os.path.getsize(path)
            if size > 10 * 1024 * 1024:  # skip files > 10 MB
                return None
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None
