"""NOC: real reachability checks of configured targets, plus this host's own metrics.

* Each MonitoredTarget is a host:port. A check opens a TCP connection and measures how long
  the handshake takes. Results are cached on the row for CHECK_TTL so page polls don't
  hammer the network.
* Host metrics (CPU, memory, disk, network throughput) come from psutil on the machine the
  API runs on. Throughput is derived from samples of the NIC byte counters taken by a
  background sampler (and on demand), so the chart fills in as the server keeps running.
"""
import os
import platform
import socket
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Optional
from urllib.parse import urlparse

import psutil
from sqlalchemy.orm import Session

from backend import models
from backend.services.timeutil import as_utc, iso, utcnow

CHECK_TTL = timedelta(seconds=15)
CONNECT_TIMEOUT_S = 2.0
DEGRADED_LATENCY_MS = 300.0
ZONES = ("local", "internet", "saas")
KINDS = ("service", "web", "database", "dns", "api")

SAMPLE_INTERVAL_S = 10
_samples: deque = deque(maxlen=181)  # (unix_ts, bytes_sent, bytes_recv): 30 minutes at 10s
_samples_lock = threading.Lock()
_sampler_stop = threading.Event()
_sampler_thread: Optional[threading.Thread] = None

psutil.cpu_percent(interval=None)  # prime: the first call always returns 0.0
_clock = time.perf_counter  # replaceable in tests


# --------------------------------------------------------------------------- targets

def _database_target() -> Optional[tuple]:
    url = os.getenv("DATABASE_URL", "")
    if not url or url.startswith("sqlite"):
        return None
    parsed = urlparse(url)
    if not parsed.hostname:
        return None
    return ("Database", parsed.hostname, parsed.port or 5432, "local", "database")


def default_targets() -> list[tuple]:
    api_port = int(os.getenv("API_PORT", "8000"))
    targets = [
        # "localhost", not 127.0.0.1: dev servers such as Vite may listen on IPv6 (::1) only,
        # and create_connection tries every address the name resolves to.
        ("AegisAI API", "localhost", api_port, "local", "service"),
        ("Dashboard dev server", "localhost", 5173, "local", "web"),
    ]
    db_target = _database_target()
    if db_target:
        targets.append(db_target)
    targets += [
        ("Cloudflare DNS", "1.1.1.1", 53, "internet", "dns"),
        ("Google DNS", "8.8.8.8", 53, "internet", "dns"),
        ("GitHub", "github.com", 443, "internet", "web"),
        ("OSV.dev API", "api.osv.dev", 443, "saas", "api"),
        ("Anthropic API", "api.anthropic.com", 443, "saas", "api"),
    ]
    return targets


def ensure_default_targets(db: Session) -> None:
    if db.query(models.MonitoredTarget).count():
        return
    for name, host, port, zone, kind in default_targets():
        db.add(models.MonitoredTarget(name=name, host=host, port=port, zone=zone, kind=kind))
    db.commit()


def _connect_first(host: str, port: int, timeout: float) -> None:
    """Connect to every address `host` resolves to at once and return when one succeeds.

    Trying them one after another (as socket.create_connection does) makes a name like
    "localhost" look slow on Windows: a refused ::1 attempt costs about a second before
    127.0.0.1 is tried. Raises the first error if no address accepts.
    """
    addresses = list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    if len(addresses) == 1:
        socket.create_connection((addresses[0], port), timeout=timeout).close()
        return
    done = threading.Event()
    lock = threading.Lock()
    errors: list[OSError] = []
    connected: list[str] = []

    def attempt(address: str) -> None:
        try:
            socket.create_connection((address, port), timeout=timeout).close()
        except OSError as exc:
            with lock:
                errors.append(exc)
                if len(errors) == len(addresses):
                    done.set()
            return
        with lock:
            connected.append(address)
        done.set()

    for address in addresses:
        threading.Thread(target=attempt, args=(address,), daemon=True).start()
    done.wait(timeout + 0.5)
    with lock:
        if connected:
            return
        raise errors[0] if errors else socket.timeout(f"timed out after {timeout:g}s")


def tcp_check(host: str, port: int, timeout: float = CONNECT_TIMEOUT_S) -> tuple[str, Optional[float], Optional[str]]:
    """Return (status, latency_ms, error). Status is up, degraded (slow) or down."""
    start = _clock()
    try:
        _connect_first(host, port, timeout)
        latency = (_clock() - start) * 1000
    except socket.timeout:
        return "down", None, f"timed out after {timeout:g}s"
    except OSError as exc:
        return "down", None, (exc.strerror or exc.__class__.__name__)[:200]
    latency = round(latency, 1)
    return ("degraded" if latency > DEGRADED_LATENCY_MS else "up"), latency, None


def refresh_checks(db: Session, force: bool = False) -> None:
    now = utcnow()
    targets = db.query(models.MonitoredTarget).all()
    stale = [t for t in targets if force or t.last_checked_at is None or now - as_utc(t.last_checked_at) >= CHECK_TTL]
    if not stale:
        return
    with ThreadPoolExecutor(max_workers=min(8, len(stale))) as pool:
        results = list(pool.map(lambda t: tcp_check(t.host, t.port), stale))
    for target, (status, latency, error) in zip(stale, results):
        target.last_status, target.last_latency_ms, target.last_error = status, latency, error
        target.last_checked_at = now
    db.commit()


def target_out(t: models.MonitoredTarget) -> dict:
    return {
        "id": t.id, "name": t.name, "host": t.host, "port": t.port, "zone": t.zone, "kind": t.kind,
        "status": t.last_status or "unknown", "latency_ms": t.last_latency_ms, "error": t.last_error,
        "checked_at": iso(t.last_checked_at),
    }


# --------------------------------------------------------------------------- host metrics

def sample_network() -> None:
    counters = psutil.net_io_counters()
    now = time.time()
    with _samples_lock:
        if _samples and now - _samples[-1][0] < SAMPLE_INTERVAL_S / 2:
            return
        _samples.append((now, counters.bytes_sent, counters.bytes_recv))


def throughput_series() -> list[dict]:
    """Kilobits per second between consecutive samples."""
    with _samples_lock:
        samples = list(_samples)
    series = []
    for (t0, s0, r0), (t1, s1, r1) in zip(samples, samples[1:]):
        dt = t1 - t0
        if dt <= 0 or s1 < s0 or r1 < r0:  # counter reset (e.g. NIC restarted)
            continue
        series.append({
            "time": time.strftime("%H:%M:%S", time.localtime(t1)),
            "inbound_kbps": round((r1 - r0) * 8 / 1000 / dt, 1),
            "outbound_kbps": round((s1 - s0) * 8 / 1000 / dt, 1),
        })
    return series


def _sampler_loop() -> None:
    while not _sampler_stop.wait(SAMPLE_INTERVAL_S):
        try:
            sample_network()
        except Exception:  # a sampler hiccup must never take the API down
            pass


def start_sampler() -> None:
    global _sampler_thread
    if _sampler_thread and _sampler_thread.is_alive():
        return
    _sampler_stop.clear()
    sample_network()
    _sampler_thread = threading.Thread(target=_sampler_loop, name="noc-net-sampler", daemon=True)
    _sampler_thread.start()


def stop_sampler() -> None:
    _sampler_stop.set()


def host_metrics() -> dict:
    disk_root = os.path.abspath(os.sep)
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu": round(psutil.cpu_percent(interval=None), 1),
        "cpu_count": psutil.cpu_count(),
        "memory": round(psutil.virtual_memory().percent, 1),
        "disk": round(psutil.disk_usage(disk_root).percent, 1),
        "uptime_s": int(time.time() - psutil.boot_time()),
    }


# --------------------------------------------------------------------------- views

def noc_overview(db: Session) -> dict:
    ensure_default_targets(db)
    refresh_checks(db)
    sample_network()
    targets = [target_out(t) for t in db.query(models.MonitoredTarget).order_by(models.MonitoredTarget.zone, models.MonitoredTarget.name)]
    up = sum(1 for t in targets if t["status"] == "up")
    degraded = sum(1 for t in targets if t["status"] == "degraded")
    down = sum(1 for t in targets if t["status"] == "down")
    latencies = [t["latency_ms"] for t in targets if t["latency_ms"] is not None]
    return {
        "stats": {
            "targets_total": len(targets),
            "targets_up": up,
            "targets_degraded": degraded,
            "targets_down": down,
            "reachable_pct": round(100 * (up + degraded) / len(targets), 1) if targets else None,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        },
        "host": host_metrics(),
        "targets": targets,
        "bandwidth": throughput_series(),
    }


TWIN_ZONES = ["host", "local", "internet", "saas"]


def twin_topology(db: Session) -> dict:
    """The NOC's view drawn as a map: this host in the middle, every checked target linked to it."""
    overview = noc_overview(db)
    host = overview["host"]
    nodes = [{"id": "host", "label": host["hostname"][:18], "type": "server", "zone": "host", "status": "up",
              "cpu": host["cpu"], "latency_ms": None, "address": "this machine"}]
    edges = []
    for t in overview["targets"]:
        node_id = f"t{t['id']}"
        nodes.append({"id": node_id, "label": t["name"][:18], "type": t["kind"], "zone": t["zone"], "status": t["status"],
                      "cpu": None, "latency_ms": t["latency_ms"], "address": f"{t['host']}:{t['port']}"})
        edge_status = {"up": "ok", "degraded": "congested"}.get(t["status"], "down")
        edges.append({"source": "host", "target": node_id, "latency_ms": t["latency_ms"], "status": edge_status})
    return {"zones": TWIN_ZONES, "nodes": nodes, "edges": edges}
