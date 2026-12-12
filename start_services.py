#!/usr/bin/env python3
"""Start / stop / status for every CSPM service.

  python3 start_services.py start      # backend :8000 + MCP server :8765
  python3 start_services.py status
  python3 start_services.py stop
  python3 start_services.py restart

start is idempotent: an already-healthy service is left alone. Logs append to
/tmp/opencode/{backend,mcp}.log. After start, connect opencode to the MCP
server with an API key (web app -> "API keys", or POST /api/keys) - the MCP
accepts API keys only:

  CSPM_API_KEY=csk_... opencode
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUN = Path("/tmp/opencode")
BACKEND_LOG = RUN / "backend.log"
MCP_LOG = RUN / "mcp.log"
VENV_PY = ROOT / "mcp" / "venv" / "bin" / "python"
API_HOST, API_PORT = "0.0.0.0", 8000
MCP_HOST, MCP_PORT = "0.0.0.0", 8765

SERVICES = {
    "backend": {
        "log": BACKEND_LOG,
        "pid": RUN / "backend.pid",
        "health": f"http://{API_HOST}:{API_PORT}/api/health",
        "port": API_PORT,
    },
    "mcp": {
        "log": MCP_LOG,
        "pid": RUN / "mcp.pid",
        "port": MCP_PORT,
    },
}


def py() -> str:
    return str(VENV_PY) if VENV_PY.exists() else sys.executable


def port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex((host, port)) == 0


def url_ok(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return 200 <= r.status < 300
    except (urllib.error.URLError, OSError):
        return False


def pid_of(svc: str) -> int | None:
    f = SERVICES[svc]["pid"]
    try:
        pid = int(f.read_text().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return None
    return pid


def healthy(svc: str) -> bool:
    if svc == "backend":
        return url_ok(SERVICES[svc]["health"])
    return port_open(MCP_HOST, MCP_PORT)


def spawn(svc: str, cmd: list[str], cwd: Path, env: dict | None = None) -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    log = open(SERVICES[svc]["log"], "ab", buffering=0)
    log.write(f"\n===== [{time.strftime('%Y-%m-%d %H:%M:%S')}] start {svc}: "
              f"{' '.join(cmd)} =====\n".encode())
    e = {**os.environ, **(env or {})}
    p = subprocess.Popen(
        cmd, cwd=str(cwd), env=e, stdout=log, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, start_new_session=True,
    )
    SERVICES[svc]["pid"].write_text(str(p.pid))
    return p.pid


def start_backend() -> str:
    if healthy("backend"):
        return f"already running (pid {pid_of('backend')}, :{API_PORT})"
    cmd = [py(), "-m", "uvicorn", "main:app", "--host", API_HOST,
           "--port", str(API_PORT), "--log-level", "warning"]
    pid = spawn("backend", cmd, ROOT / "Backend")
    for _ in range(60):
        if healthy("backend"):
            return f"started pid {pid} -> http://{API_HOST}:{API_PORT} (health ok)"
        if pid_of("backend") is None:
            return f"FAILED - see {BACKEND_LOG}"
        time.sleep(0.5)
    return f"started pid {pid} but /api/health not answering yet - see {BACKEND_LOG}"


def start_mcp() -> str:
    if healthy("mcp"):
        return f"already running (pid {pid_of('mcp')}, :{MCP_PORT})"
    cmd = [py(), "server.py", "--host", MCP_HOST, "--port", str(MCP_PORT),
           "--api-url", f"http://{API_HOST}:{API_PORT}"]
    env = {"CSPM_API_URL": f"http://{API_HOST}:{API_PORT}"}
    pid = spawn("mcp", cmd, ROOT / "mcp", env)
    for _ in range(60):
        if healthy("mcp"):
            return (f"started pid {pid} -> http://{MCP_HOST}:{MCP_PORT}/mcp "
                    f"(streamable HTTP, API key via request headers)")
        if pid_of("mcp") is None:
            return f"FAILED - see {MCP_LOG}"
        time.sleep(0.5)
    return f"started pid {pid} but :{MCP_PORT} not listening yet - see {MCP_LOG}"


def stop(svc: str) -> str:
    pid = pid_of(svc)
    if pid is None and not healthy(svc):
        return "not running"
    if pid:
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
    for _ in range(40):
        if pid_of(svc) is None and not healthy(svc):
            break
        time.sleep(0.25)
    else:
        if pid:
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.5)
    SERVICES[svc]["pid"].unlink(missing_ok=True)
    return "stopped"


def status() -> None:
    for name in SERVICES:
        ok = healthy(name)
        detail = f"pid {pid_of(name)}" if pid_of(name) else "no pid"
        print(f"  {name:8} {'UP  ' if ok else 'DOWN'}  :{SERVICES[name]['port']:<5} {detail}")
    if healthy("backend") and healthy("mcp"):
        print(f"\n  MCP:      http://{MCP_HOST}:{MCP_PORT}/mcp")
        print(f"  API:      http://{API_HOST}:{API_PORT}  (docs: /docs)")
        print("  Next:     web app -> 'API keys' (or POST /api/keys) for an MCP "
              "API key, then: opencode")


def main() -> int:
    ap = argparse.ArgumentParser(description="Start/stop all CSPM services")
    ap.add_argument("action", nargs="?", default="start",
                    choices=["start", "stop", "status", "restart"])
    args = ap.parse_args()

    if args.action == "status":
        status()
        return 0

    if args.action in ("stop", "restart"):
        for name in SERVICES:
            print(f"  stop {name:8}: {stop(name)}")
        if args.action == "stop":
            return 0

    print(f"  start backend: {start_backend()}")
    print(f"  start mcp:     {start_mcp()}")
    status()
    return 0 if all(healthy(n) for n in SERVICES) else 1


if __name__ == "__main__":
    sys.exit(main())
