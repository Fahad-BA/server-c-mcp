"""Server C MCP server.

Exposes server management tools over SSE (and streamable HTTP) behind a bearer token.
Run with: python server.py
"""

import asyncio
import hmac
import json
import os
import shutil
import time
from datetime import datetime, timezone

import psutil
import uvicorn
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

AUTH_TOKEN = os.getenv("AUTH_TOKEN", "").strip()
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))
COMMAND_TIMEOUT = int(os.getenv("COMMAND_TIMEOUT", "60"))
MAX_OUTPUT_CHARS = int(os.getenv("MAX_OUTPUT_CHARS", "20000"))
MAX_FILE_BYTES = int(os.getenv("MAX_FILE_BYTES", str(5 * 1024 * 1024)))

# Simple guardrail against obviously destructive commands. This is NOT a sandbox:
# anyone with the AUTH_TOKEN can run arbitrary commands as the service user.
BLOCKED_PATTERNS = [
    "rm -rf /",
    "rm -rf /*",
    "mkfs",
    "dd if=",
    ":(){",
    "shutdown",
    "reboot",
    "> /dev/sda",
]

mcp = FastMCP("server-c")


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n...[truncated {len(text) - MAX_OUTPUT_CHARS} chars]"


@mcp.tool()
async def run_command(command: str) -> str:
    """Run a bash command on Server C. Returns JSON with stdout, stderr, and exit_code."""
    lowered = command.lower()
    for pattern in BLOCKED_PATTERNS:
        if pattern in lowered:
            return json.dumps({"error": f"Blocked pattern: {pattern!r}"})

    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        executable="/bin/bash",
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=COMMAND_TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return json.dumps({"error": f"Command timed out after {COMMAND_TIMEOUT}s", "exit_code": None})

    return json.dumps(
        {
            "stdout": _truncate(stdout.decode(errors="replace")),
            "stderr": _truncate(stderr.decode(errors="replace")),
            "exit_code": proc.returncode,
        }
    )


@mcp.tool()
def read_file(path: str) -> str:
    """Read a text file on Server C and return its contents."""
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        return json.dumps({"error": f"Not a file: {path}"})
    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        return json.dumps({"error": f"File is {size} bytes, limit is {MAX_FILE_BYTES}"})
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """Create or overwrite a text file on Server C. Parent directories are created."""
    path = os.path.expanduser(path)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        return json.dumps({"error": f"Content exceeds limit of {MAX_FILE_BYTES} bytes"})
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return json.dumps({"ok": True, "path": os.path.abspath(path), "bytes": len(content.encode("utf-8"))})


@mcp.tool()
async def docker_status() -> str:
    """List all Docker containers (running and stopped) with their status."""
    if not shutil.which("docker"):
        return json.dumps({"error": "docker CLI not found on PATH"})
    proc = await asyncio.create_subprocess_exec(
        "docker",
        "ps",
        "-a",
        "--format",
        "{{json .}}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    if proc.returncode != 0:
        return json.dumps({"error": stderr.decode(errors="replace").strip(), "exit_code": proc.returncode})
    containers = [json.loads(line) for line in stdout.decode().splitlines() if line.strip()]
    return json.dumps({"count": len(containers), "containers": containers})


@mcp.tool()
def system_metrics() -> str:
    """Return CPU, memory, disk, load, and uptime metrics for Server C."""
    cpu_percent = psutil.cpu_percent(interval=1)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    boot_ts = psutil.boot_time()
    uptime_seconds = int(time.time() - boot_ts)
    try:
        load_1, load_5, load_15 = os.getloadavg()
    except OSError:
        load_1 = load_5 = load_15 = None
    return json.dumps(
        {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "cpu_percent": cpu_percent,
            "cpu_count": psutil.cpu_count(),
            "load_average": {"1m": load_1, "5m": load_5, "15m": load_15},
            "memory": {
                "total_gb": round(mem.total / 1e9, 2),
                "used_gb": round(mem.used / 1e9, 2),
                "percent": mem.percent,
            },
            "disk_root": {
                "total_gb": round(disk.total / 1e9, 2),
                "used_gb": round(disk.used / 1e9, 2),
                "percent": disk.percent,
            },
            "uptime_seconds": uptime_seconds,
        }
    )


class BearerAuthMiddleware:
    """Pure ASGI middleware that requires 'Authorization: Bearer <AUTH_TOKEN>'."""

    def __init__(self, app, token: str):
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        auth = headers.get(b"authorization", b"").decode(errors="replace")
        supplied = auth[7:].encode() if auth.lower().startswith("bearer ") else b""
        if not supplied or not hmac.compare_digest(supplied, self.token):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            body = b'{"error":"unauthorized"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                        (b"www-authenticate", b"Bearer"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def build_app():
    if not AUTH_TOKEN:
        raise SystemExit("AUTH_TOKEN is not set. Copy .env.example to .env and set a long random token.")
    # Expose both the SSE endpoint (/sse) and the streamable HTTP endpoint (/mcp).
    sse_app = mcp.sse_app()
    http_app = mcp.streamable_http_app()
    from starlette.applications import Starlette
    from starlette.routing import Mount

    combined = Starlette(
        routes=[
            Mount("/", app=sse_app),
        ]
    )
    return BearerAuthMiddleware(combined, AUTH_TOKEN), http_app


if __name__ == "__main__":
    app, _ = build_app()
    uvicorn.run(app, host=HOST, port=PORT, log_level="info")
