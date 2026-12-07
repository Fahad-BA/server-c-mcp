"""Server C MCP server.

Exposes server management tools over SSE behind an API key.
The key may be supplied as:
  - Authorization: Bearer <key>
  - x-api-key: <key>
  - query parameter token, api_key, or apiKey
Run with: python server.py
"""

import asyncio
import hmac
import json
import os
import shutil
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs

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

QUERY_KEY_NAMES = ("token", "api_key", "apiKey")

mcp = FastMCP("server-c", host=HOST, port=PORT)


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

    proc = await asyncio.create_subprocess_exec(
        "/bin/bash",
        "-lc",
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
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
    size = len(content.encode("utf-8"))
    if size > MAX_FILE_BYTES:
        return json.dumps({"error": f"Content exceeds limit of {MAX_FILE_BYTES} bytes"})
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return json.dumps({"ok": True, "path": os.path.abspath(path), "bytes": size})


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
    uptime_seconds = int(time.time() - psutil.boot_time())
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


def _extract_key(scope) -> str:
    """Return the API key supplied in the request, or empty string."""
    headers = {k.lower(): v for k, v in (scope.get("headers") or [])}

    auth = headers.get(b"authorization", b"").decode(errors="replace").strip()
    if auth.lower().startswith("bearer "):
        key = auth[7:].strip()
        if key:
            return key

    api_key_header = headers.get(b"x-api-key", b"").decode(errors="replace").strip()
    if api_key_header:
        return api_key_header

    query = parse_qs(scope.get("query_string", b"").decode(errors="replace"))
    for name in QUERY_KEY_NAMES:
        values = query.get(name)
        if values and values[0].strip():
            return values[0].strip()

    return ""


class ApiKeyAuthMiddleware:
    """Pure ASGI middleware requiring a valid API key via Bearer header,
    x-api-key header, or token/api_key/apiKey query parameter.
    An unauthenticated GET /health returns a small JSON status for discovery.
    """

    def __init__(self, app, token: str):
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        if scope["type"] == "http" and scope.get("path", "").rstrip("/") == "/health":
            body = b'{"status":"ok","server":"server-c","auth":"api_key"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        supplied = _extract_key(scope).encode()
        if not supplied or not hmac.compare_digest(supplied, self.token):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            body = b'{"error":"unauthorized","message":"Provide the API key via Authorization Bearer, x-api-key header, or token/api_key/apiKey query parameter"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                        (b"www-authenticate", b'Bearer realm="server-c"'),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def build_app():
    if not AUTH_TOKEN:
        raise SystemExit("AUTH_TOKEN is not set. Copy .env.example to .env and set a long random key.")
    return ApiKeyAuthMiddleware(mcp.sse_app(), AUTH_TOKEN)


if __name__ == "__main__":
    uvicorn.run(build_app(), host=HOST, port=PORT, log_level="info")
