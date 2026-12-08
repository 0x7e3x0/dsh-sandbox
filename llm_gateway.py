#!/usr/bin/env python3
"""
llm_gateway.py - Dedicated Docker-bridge reverse proxy for sandbox LLM traffic.

Listens ONLY on the internal Docker bridge gateway (e.g. 172.30.200.1:18090).
Features:
1. Reads upstream URL and real API key exclusively from an anonymous pipe FD
   (DSH_LLM_GW_FD) and immediately closes/unsets it (never touches disk).
2. Enforces strict API path whitelist (/v1/chat/completions, /v1/responses,
   /v1/models, /v1/embeddings, /v1/completions, /v1/messages) -> blocks admin/UI paths.
3. Replaces `sk-sandbox-<task_id>` placeholder in auth headers with the real key
   in memory, and redacts any accidental key echo in responses.
4. Streams SSE responses chunk-by-chunk with zero buffering delay.
5. Keeps LLM traffic completely out of mitmproxy/Caido and hides the real LAN IP.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import signal
import ssl
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PLACEHOLDER_RE = re.compile(r"sk-sandbox-([A-Za-z0-9._-]+)")
REDACTED_BYTES = b"[REDACTED_BY_SANDBOX_PROXY]"

ALLOWED_PATH_PREFIXES = (
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/models",
    "/v1/embeddings",
    "/v1/completions",
    "/v1/messages",
)

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class GatewayConfig:
    def __init__(self, upstream_base: str, api_key: str, audit_log: Path) -> None:
        parsed = urlsplit(upstream_base.rstrip("/"))
        self.scheme = parsed.scheme.lower() or "http"
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        # Strip trailing /v1 if present so incoming /v1/... maps cleanly
        base_path = (parsed.path or "").rstrip("/")
        if base_path.endswith("/v1"):
            base_path = base_path[:-3]
        self.base_path = base_path
        self.api_key = api_key
        self.api_key_bytes = api_key.encode("utf-8") if api_key else b""
        self.audit_log = audit_log

    def write_audit(self, level: str, event: str, task_id: str, method: str, path: str, detail: str) -> None:
        rec = {
            "ts": _utc_now(),
            "level": level,
            "event": event,
            "task_id": task_id,
            "host": "llm-gateway",
            "method": method,
            "path": path,
            "location": "llm_gateway",
            "detail": detail,
        }
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _make_handler(cfg: GatewayConfig) -> type[BaseHTTPRequestHandler]:
    class LLMProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet stdout/stderr
            pass

        def _is_path_allowed(self, raw_path: str) -> bool:
            clean = raw_path.split("?", 1)[0]
            for prefix in ALLOWED_PATH_PREFIXES:
                if clean == prefix or clean.startswith(prefix + "/"):
                    return True
            return False

        def _send_error_json(self, code: int, msg: str) -> None:
            body = json.dumps({"error": {"message": msg, "type": "sandbox_gateway_error"}}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self) -> None:
            clean_path = self.path.split("?", 1)[0]
            if not self._is_path_allowed(self.path):
                cfg.write_audit("ALERT", "BLOCKED", "sandbox", self.command, clean_path, f"blocked disallowed LLM gateway path: {clean_path}")
                self._send_error_json(403, f"Path '{clean_path}' is not allowed on sandbox LLM gateway")
                return

            if not cfg.host:
                self._send_error_json(502, "Upstream LLM host not configured")
                return

            # Read request body
            content_len = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""

            # Build forwarded headers & inject real API key in memory
            fwd_headers: dict[str, str] = {}
            task_id = "sandbox"
            has_auth = False
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in HOP_BY_HOP or kl == "content-length":
                    continue
                m = PLACEHOLDER_RE.search(v)
                if m:
                    task_id = m.group(1)
                    if cfg.api_key:
                        v = PLACEHOLDER_RE.sub(lambda _m: cfg.api_key, v)
                    has_auth = True
                elif kl in ("authorization", "x-api-key") and cfg.api_key:
                    has_auth = True
                fwd_headers[k] = v

            if not has_auth and cfg.api_key:
                fwd_headers["Authorization"] = f"Bearer {cfg.api_key}"
            fwd_headers["Host"] = f"{cfg.host}:{cfg.port}" if cfg.port not in (80, 443) else cfg.host
            if body:
                fwd_headers["Content-Length"] = str(len(body))
            # Avoid compressed responses so streaming redaction works cleanly
            fwd_headers["Accept-Encoding"] = "identity"

            upstream_path = f"{cfg.base_path}{self.path}"
            conn: http.client.HTTPConnection | None = None
            try:
                if cfg.scheme == "https":
                    conn = http.client.HTTPSConnection(cfg.host, cfg.port, timeout=300, context=ssl.create_default_context())
                else:
                    conn = http.client.HTTPConnection(cfg.host, cfg.port, timeout=300)
                conn.request(self.command, upstream_path, body=body if body else None, headers=fwd_headers)
                resp = conn.getresponse()

                self.send_response(resp.status, resp.reason)
                resp_is_chunked = False
                for rk, rv in resp.getheaders():
                    rkl = rk.lower()
                    if rkl in HOP_BY_HOP:
                        continue
                    if cfg.api_key and cfg.api_key in rv:
                        rv = rv.replace(cfg.api_key, "[REDACTED_BY_SANDBOX_PROXY]")
                    if rkl == "content-length":
                        # If we might redact or stream, use chunked transfer
                        continue
                    self.send_header(rk, rv)
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                resp_is_chunked = True

                # Stream response immediately (SSE-friendly)
                while True:
                    chunk = resp.read1(8192) if hasattr(resp, "read1") else resp.read(4096)
                    if not chunk:
                        break
                    if cfg.api_key_bytes and cfg.api_key_bytes in chunk:
                        chunk = chunk.replace(cfg.api_key_bytes, REDACTED_BYTES)
                    if resp_is_chunked:
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        self.wfile.flush()
                if resp_is_chunked:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:
                try:
                    self._send_error_json(502, f"Upstream LLM gateway error: {exc}")
                except Exception:
                    pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

    return LLMProxyHandler


def main() -> None:
    listen_host = os.environ.get("DSH_LLM_GW_HOST", "172.30.200.1")
    listen_port = int(os.environ.get("DSH_LLM_GW_PORT", "18090"))
    audit_log = Path(
        os.environ.get(
            "DSH_MITM_AUDIT_LOG",
            str(Path.home() / ".dsh-sandbox" / "logs" / "mitm-audit.jsonl"),
        )
    )

    raw_payload = ""
    fd_str = os.environ.pop("DSH_LLM_GW_FD", "")
    if hasattr(os, "unsetenv"):
        try:
            os.unsetenv("DSH_LLM_GW_FD")
        except OSError:
            pass
    if fd_str:
        with os.fdopen(int(fd_str), "r", encoding="utf-8", closefd=True) as fh:
            raw_payload = fh.read()

    data = json.loads(raw_payload) if raw_payload.strip() else {}
    raw_payload = ""

    upstream_base = str(data.get("upstream_base") or "").strip()
    api_key = str(data.get("api_key") or "").strip()

    cfg = GatewayConfig(upstream_base=upstream_base, api_key=api_key, audit_log=audit_log)
    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer((listen_host, listen_port), _make_handler(cfg))

    def _shutdown(_signum: int, _frame: Any) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    sys.stderr.write(f"[dsh-llm-gw] Listening on http://{listen_host}:{listen_port}/v1 (key_loaded={bool(api_key)})\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    except SystemExit:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
