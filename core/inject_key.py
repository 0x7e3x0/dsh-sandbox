#!/usr/bin/env python3
"""
inject_key.py - mitmproxy addon for dsh security sandbox.

Features:
1. Loads real API keys strictly from memory pipe FD (DSH_MITM_SECRETS_FD) or
   ephemeral env var (DSH_MITM_SECRETS_JSON), then IMMEDIATELY wipes env vars
   and closes the pipe FD so keys never touch disk.
2. Transparently replaces placeholder `sk-sandbox-<task_id>` with the real
   API key ONLY for whitelisted model API hosts (headers + URL query params).
3. Anti-exfiltration: if a sandboxed process sends `sk-sandbox-<task_id>` to
   any NON-whitelisted host, strips the offending header/query (and redacts
   body if present) and logs an [ALERT] record to logs/mitm-audit.jsonl.
4. Response redaction: if any real API key accidentally echoes back in a
   response body or header, replaces it with `[REDACTED_BY_SANDBOX_PROXY]`
   and logs a REDACT audit event.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from mitmproxy import ctx, http  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - allows syntax/unit checks outside mitmproxy
    ctx = None  # type: ignore[assignment]
    http = None  # type: ignore[assignment]

PLACEHOLDER_RE = re.compile(r"sk-sandbox-([A-Za-z0-9._-]+)")
REDACTED_MARKER = "[REDACTED_BY_SANDBOX_PROXY]"
REDACTED_MARKER_BYTES = REDACTED_MARKER.encode("utf-8")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _normalize_host(raw: str) -> str:
    h = (raw or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _parse_host_rules(csv_str: str) -> tuple[set[str], list[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    exact: set[str] = set()
    wildcards: list[str] = []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in re.split(r"[\s,;]+", csv_str or ""):
        norm = _normalize_host(item)
        if not norm:
            continue
        if norm.startswith("*."):
            wildcards.append(norm[1:])  # ".example.com"
            continue
        # Try IP or CIDR (only when no :port suffix on IPv4)
        try:
            net = ipaddress.ip_network(norm, strict=False)
            networks.append(net)
            exact.add(norm)
            continue
        except ValueError:
            pass
        exact.add(norm)
    return exact, wildcards, networks


def _is_private_or_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _match_host_rules(
    host: str,
    port: int | None,
    exact: set[str],
    wildcards: list[str],
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    h = _normalize_host(host)
    if not h:
        return False
    if port is not None and f"{h}:{port}" in exact:
        return True
    if h in exact:
        return True
    for suffix in wildcards:
        if h.endswith(suffix) and len(h) > len(suffix):
            return True
    if networks:
        try:
            ip_obj = ipaddress.ip_address(h)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            for net in networks:
                if ip_obj.version == net.version and ip_obj in net:
                    return True
        except ValueError:
            pass
    return False


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _key_fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


def _log_info(msg: str) -> None:
    if ctx is not None and hasattr(ctx, "log"):
        ctx.log.info(msg)
    else:
        print(f"[INFO] {msg}", file=sys.stderr)


def _log_warn(msg: str) -> None:
    if ctx is not None and hasattr(ctx, "log"):
        ctx.log.warn(msg)
    else:
        print(f"[WARN] {msg}", file=sys.stderr)


class SandboxKeyInjector:
    def __init__(self) -> None:
        self.host_keys: dict[str, str] = {}
        self.default_key: str = ""
        self.allowed_hosts: set[str] = set()
        self.wildcard_suffixes: list[str] = []
        self.real_keys: list[str] = []
        self.real_keys_bytes: list[bytes] = []
        self.audit_log_path: Path = Path(
            os.environ.get(
                "DSH_MITM_AUDIT_LOG",
                str(Path.home() / ".dsh-sandbox" / "logs" / "mitm-audit.jsonl"),
            )
        )
        self.block_private_ips: bool = os.environ.get("DSH_BLOCK_PRIVATE_IPS", "1").strip() == "1"
        self.allow_private_exact, self.allow_private_wildcards, self.allow_private_nets = _parse_host_rules(
            os.environ.get("DSH_ALLOW_PRIVATE_HOSTS", "")
        )
        self.blocked_exact, self.blocked_wildcards, self.blocked_nets = _parse_host_rules(
            os.environ.get("DSH_BLOCKED_HOSTS", "")
        )
        self._dns_cache: dict[str, tuple[float, list[str]]] = {}
        self._load_secrets_from_memory()
        _log_info(
            f"[dsh-mitm] Egress policy: block_private_ips={self.block_private_ips}, "
            f"allow_private={sorted(self.allow_private_exact)}, "
            f"blocked_hosts={len(self.blocked_exact) + len(self.blocked_wildcards)}"
        )

    def _load_secrets_from_memory(self) -> None:
        raw_payload = ""

        # Priority 1: Anonymous kernel memory pipe FD (never touches disk or /proc/environ)
        fd_str = os.environ.pop("DSH_MITM_SECRETS_FD", "")
        if hasattr(os, "unsetenv"):
            try:
                os.unsetenv("DSH_MITM_SECRETS_FD")
            except OSError:
                pass

        if fd_str:
            try:
                fd = int(fd_str)
                with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as pipe_reader:
                    raw_payload = pipe_reader.read()
            except Exception as exc:
                _log_warn(f"[dsh-mitm] Failed reading secrets from FD {fd_str}: {exc}")

        # Priority 2: Fallback env var (erased immediately after read)
        env_payload = os.environ.pop("DSH_MITM_SECRETS_JSON", "")
        if hasattr(os, "unsetenv"):
            try:
                os.unsetenv("DSH_MITM_SECRETS_JSON")
            except OSError:
                pass
        if not raw_payload and env_payload:
            raw_payload = env_payload

        # Scrub any stray API key env vars from this proxy process's environment
        for k in list(os.environ.keys()):
            if k.endswith("_API_KEY") or k.endswith("_SECRET_KEY") or k in ("DSH_MITM_SECRETS_FD", "DSH_MITM_SECRETS_JSON"):
                os.environ.pop(k, None)
                if hasattr(os, "unsetenv"):
                    try:
                        os.unsetenv(k)
                    except OSError:
                        pass

        if not raw_payload.strip():
            _log_warn("[dsh-mitm] Started with empty secret payload; no keys loaded.")
            self._write_audit(
                level="WARN",
                event="STARTUP",
                task_id="system",
                host="",
                method="",
                path="",
                location="memory",
                detail="mitmproxy addon started with 0 keys loaded",
            )
            return

        try:
            data: dict[str, Any] = json.loads(raw_payload)
        except json.JSONDecodeError as exc:
            _log_warn(f"[dsh-mitm] Invalid JSON secret payload: {exc}")
            return
        finally:
            raw_payload = ""
            env_payload = ""

        raw_host_keys = data.get("host_keys") or {}
        if isinstance(raw_host_keys, dict):
            for h, k in raw_host_keys.items():
                if isinstance(h, str) and isinstance(k, str) and len(k) >= 8:
                    self.host_keys[h.strip().lower().rstrip(".")] = k

        default_k = data.get("default_key") or ""
        if isinstance(default_k, str) and len(default_k) >= 8:
            self.default_key = default_k

        raw_hosts = data.get("allowed_hosts") or []
        if isinstance(raw_hosts, list):
            for h in raw_hosts:
                if not isinstance(h, str):
                    continue
                norm = h.strip().lower().rstrip(".")
                if not norm:
                    continue
                if norm.startswith("*."):
                    self.wildcard_suffixes.append(norm[1:])  # ".example.com"
                else:
                    self.allowed_hosts.add(norm)

        # Ensure every host in host_keys is also allowed
        self.allowed_hosts.update(self.host_keys.keys())

        # Collect all unique real keys (sorted longest first for safe redaction)
        key_set: set[str] = set()
        for k in self.host_keys.values():
            if len(k) >= 8:
                key_set.add(k)
        if self.default_key:
            key_set.add(self.default_key)
        for k in data.get("all_keys") or []:
            if isinstance(k, str) and len(k) >= 8:
                key_set.add(k)

        self.real_keys = sorted(key_set, key=len, reverse=True)
        self.real_keys_bytes = [k.encode("utf-8") for k in self.real_keys]

        _log_info(
            f"[dsh-mitm] Loaded {len(self.real_keys)} key(s) in memory, "
            f"{len(self.allowed_hosts)} whitelisted host(s), env wiped."
        )
        self._write_audit(
            level="INFO",
            event="STARTUP",
            task_id="system",
            host="",
            method="",
            path="",
            location="memory",
            detail=(
                f"loaded keys={len(self.real_keys)}, "
                f"host_bindings={len(self.host_keys)}, "
                f"allowed_hosts={len(self.allowed_hosts)}"
            ),
        )

    def _write_audit(
        self,
        *,
        level: str,
        event: str,
        task_id: str,
        host: str,
        method: str,
        path: str,
        location: str,
        detail: str,
    ) -> None:
        record = {
            "ts": _utc_now(),
            "level": level,
            "event": event,
            "task_id": task_id,
            "host": host,
            "method": method,
            "path": path,
            "location": location,
            "detail": detail,
        }
        try:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                fh.flush()
        except OSError as exc:
            _log_warn(f"[dsh-mitm] Failed writing audit log: {exc}")

    def is_host_allowed(self, host: str, port: int | None = None) -> bool:
        if port is not None and f"{host}:{port}" in self.allowed_hosts:
            return True
        if host in self.allowed_hosts:
            return True
        for suffix in self.wildcard_suffixes:
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        return False

    def resolve_key(self, host: str, port: int | None = None) -> str:
        if port is not None and f"{host}:{port}" in self.host_keys:
            return self.host_keys[f"{host}:{port}"]
        if host in self.host_keys:
            return self.host_keys[host]
        # Subdomain fallback (e.g. us.api.openai.com -> api.openai.com)
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self.host_keys:
                return self.host_keys[candidate]
        return self.default_key

    def _resolve_ips_cached(self, host: str) -> list[str]:
        now = time.monotonic()
        cached = self._dns_cache.get(host)
        if cached is not None and now - cached[0] < 60.0:
            return cached[1]
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            seen: set[str] = set()
            for info in infos:
                addr = info[4][0]
                if addr and addr not in seen:
                    seen.add(addr)
                    ips.append(addr)
        except OSError:
            pass
        if len(self._dns_cache) > 2048:
            self._dns_cache.clear()
        self._dns_cache[host] = (now, ips)
        return ips

    def check_blocked(self, host: str, port: int | None = None, extra_hosts: tuple[str, ...] = ()) -> str | None:
        candidates: list[str] = []
        for raw in (host, *extra_hosts):
            h = _normalize_host(raw)
            if h and h not in candidates:
                candidates.append(h)

        # 1. Explicit custom blacklist (DSH_BLOCKED_HOSTS)
        if self.blocked_exact or self.blocked_wildcards or self.blocked_nets:
            for h in candidates:
                if _match_host_rules(h, port, self.blocked_exact, self.blocked_wildcards, self.blocked_nets):
                    return f"matched DSH_BLOCKED_HOSTS ({h})"

        if not self.block_private_ips:
            return None

        # 2. Private/internal IP & hostname protection (with DSH_ALLOW_PRIVATE_HOSTS exceptions)
        for h in candidates:
            if _match_host_rules(h, port, self.allow_private_exact, self.allow_private_wildcards, self.allow_private_nets):
                continue

            if h == "localhost" or h.endswith(".localhost") or h.endswith(".local") or h.endswith(".internal"):
                return f"blocked private/local hostname ({h})"

            try:
                ip_obj = ipaddress.ip_address(h)
            except ValueError:
                ip_obj = None

            if ip_obj is not None:
                if _is_private_or_internal_ip(ip_obj):
                    return f"blocked private/internal IP ({ip_obj})"
                continue

            # Domain name: resolve and verify no target IP is a blocked private IP (prevents nip.io / DNS rebinding)
            for resolved_str in self._resolve_ips_cached(h):
                if _match_host_rules(resolved_str, port, self.blocked_exact, self.blocked_wildcards, self.blocked_nets):
                    return f"domain {h} resolved to blocked IP ({resolved_str})"
                if _match_host_rules(resolved_str, port, self.allow_private_exact, self.allow_private_wildcards, self.allow_private_nets):
                    continue
                try:
                    rip = ipaddress.ip_address(resolved_str)
                except ValueError:
                    continue
                if _is_private_or_internal_ip(rip):
                    return f"domain {h} resolved to blocked private/internal IP ({rip})"

        return None

    def _block_flow(self, flow: Any, *, host_display: str, method: str, path: str, location: str, reason: str) -> None:
        if http is not None:
            body = f"403 Forbidden - Blocked by dsh-sandbox proxy policy: {reason}\n".encode("utf-8")
            flow.response = http.Response.make(
                403,
                body,
                {"Content-Type": "text/plain; charset=utf-8", "X-DSH-Sandbox-Blocked": "1"},
            )
        task_id = str(flow.metadata.get("dsh_task_id") or "sandbox")
        self._write_audit(
            level="ALERT",
            event="BLOCKED",
            task_id=task_id,
            host=host_display,
            method=method,
            path=path,
            location=location,
            detail=f"[BLOCKED] {reason}",
        )
        _log_warn(f"[BLOCKED] {method} {host_display}{path} ({location}): {reason}")

    def http_connect(self, flow: Any) -> None:
        req = flow.request
        host = _normalize_host(getattr(req, "host", "") or "")
        port = getattr(req, "port", None)
        host_display = f"{host}:{port}" if port not in (None, 80, 443) else host
        reason = self.check_blocked(host, port)
        if reason:
            self._block_flow(
                flow,
                host_display=host_display,
                method="CONNECT",
                path="",
                location="connect",
                reason=reason,
            )

    def request(self, flow: Any) -> None:
        req = flow.request
        host = _normalize_host(getattr(req, "pretty_host", "") or getattr(req, "host", "") or "")
        raw_host = _normalize_host(getattr(req, "host", "") or "")
        hdr_host_raw = (req.headers.get("Host") or "").strip()
        hdr_host = hdr_host_raw
        if hdr_host.startswith("["):
            hdr_host = hdr_host.split("]", 1)[0] + "]"
        elif ":" in hdr_host:
            hdr_host = hdr_host.split(":", 1)[0]
        port = getattr(req, "port", None)
        method = getattr(req, "method", "")
        raw_path = getattr(req, "path", "")
        clean_path = raw_path.split("?", 1)[0]
        host_display = f"{host}:{port}" if port not in (None, 80, 443) else host

        block_reason = self.check_blocked(host, port, extra_hosts=(raw_host, hdr_host))
        if block_reason:
            self._block_flow(
                flow,
                host_display=host_display,
                method=method,
                path=clean_path,
                location="request",
                reason=block_reason,
            )
            return

        allowed = self.is_host_allowed(host, port)
        detected_task_id: str | None = None

        # 1. Inspect & process Headers
        header_names = list(req.headers.keys())
        for h_name in header_names:
            values = req.headers.get_all(h_name)
            matched_in_header = False
            new_values: list[str] = []

            for val in values:
                m = PLACEHOLDER_RE.search(val)
                if not m:
                    new_values.append(val)
                    continue

                matched_in_header = True
                task_id = m.group(1)
                detected_task_id = detected_task_id or task_id
                flow.metadata["dsh_task_id"] = task_id

                if allowed:
                    real_key = self.resolve_key(host, port)
                    if real_key:
                        replaced = PLACEHOLDER_RE.sub(lambda _m: real_key, val)
                        new_values.append(replaced)
                        self._write_audit(
                            level="INFO",
                            event="INJECT",
                            task_id=task_id,
                            host=host_display,
                            method=method,
                            path=clean_path,
                            location=f"header:{h_name}",
                            detail=f"injected real key fp={_key_fingerprint(real_key)}",
                        )
                    else:
                        new_values.append(val)
                        self._write_audit(
                            level="WARN",
                            event="INJECT_MISS",
                            task_id=task_id,
                            host=host_display,
                            method=method,
                            path=clean_path,
                            location=f"header:{h_name}",
                            detail="whitelisted host but no real key configured",
                        )
                else:
                    # Non-whitelisted host: strip header completely
                    self._write_audit(
                        level="ALERT",
                        event="ALERT",
                        task_id=task_id,
                        host=host_display,
                        method=method,
                        path=clean_path,
                        location=f"header:{h_name}",
                        detail="[ALERT] Blocked placeholder exfiltration to non-whitelisted host; stripped header",
                    )
                    _log_warn(
                        f"[ALERT] task={task_id} attempted to send placeholder in header '{h_name}' "
                        f"to non-whitelisted host '{host_display}' -> STRIPPED"
                    )

            if matched_in_header:
                if allowed:
                    req.headers.set_all(h_name, new_values)
                else:
                    del req.headers[h_name]

        # 2. Inspect & process URL Query parameters
        query_keys = list(req.query.keys())
        for q_key in query_keys:
            q_values = req.query.get_all(q_key)
            matched_in_query = False
            new_q_values: list[str] = []

            for val in q_values:
                m = PLACEHOLDER_RE.search(val)
                if not m:
                    new_q_values.append(val)
                    continue

                matched_in_query = True
                task_id = m.group(1)
                detected_task_id = detected_task_id or task_id
                flow.metadata["dsh_task_id"] = task_id

                if allowed:
                    real_key = self.resolve_key(host, port)
                    if real_key:
                        replaced = PLACEHOLDER_RE.sub(lambda _m: real_key, val)
                        new_q_values.append(replaced)
                        self._write_audit(
                            level="INFO",
                            event="INJECT",
                            task_id=task_id,
                            host=host_display,
                            method=method,
                            path=clean_path,
                            location=f"query:{q_key}",
                            detail=f"injected real key fp={_key_fingerprint(real_key)}",
                        )
                    else:
                        new_q_values.append(val)
                        self._write_audit(
                            level="WARN",
                            event="INJECT_MISS",
                            task_id=task_id,
                            host=host_display,
                            method=method,
                            path=clean_path,
                            location=f"query:{q_key}",
                            detail="whitelisted host but no real key configured",
                        )
                else:
                    self._write_audit(
                        level="ALERT",
                        event="ALERT",
                        task_id=task_id,
                        host=host_display,
                        method=method,
                        path=clean_path,
                        location=f"query:{q_key}",
                        detail="[ALERT] Blocked placeholder exfiltration to non-whitelisted host; stripped query param",
                    )
                    _log_warn(
                        f"[ALERT] task={task_id} attempted to send placeholder in query '{q_key}' "
                        f"to non-whitelisted host '{host_display}' -> STRIPPED"
                    )

            if matched_in_query:
                if allowed:
                    req.query.set_all(q_key, new_q_values)
                else:
                    del req.query[q_key]

        # 3. Extra defense: detect placeholder exfiltration in request body to non-whitelisted hosts
        if not allowed and req.content:
            try:
                body_bytes = req.content
                if b"sk-sandbox-" in body_bytes:
                    body_text = body_bytes.decode("utf-8", errors="ignore")
                    m = PLACEHOLDER_RE.search(body_text)
                    if m:
                        task_id = m.group(1)
                        flow.metadata["dsh_task_id"] = task_id
                        redacted_body = re.sub(rb"sk-sandbox-[A-Za-z0-9._-]+", REDACTED_MARKER_BYTES, body_bytes)
                        req.content = redacted_body
                        self._write_audit(
                            level="ALERT",
                            event="ALERT",
                            task_id=task_id,
                            host=host,
                            method=method,
                            path=clean_path,
                            location="request_body",
                            detail="[ALERT] Blocked placeholder exfiltration in request body to non-whitelisted host",
                        )
                        _log_warn(
                            f"[ALERT] task={task_id} attempted to send placeholder in body "
                            f"to non-whitelisted host '{host}' -> REDACTED"
                        )
            except Exception:
                pass

    def response(self, flow: Any) -> None:
        if not self.real_keys_bytes or flow.response is None:
            return

        resp = flow.response
        req = flow.request
        host = (getattr(req, "pretty_host", "") or getattr(req, "host", "") or "").strip().lower().rstrip(".")
        method = getattr(req, "method", "")
        clean_path = getattr(req, "path", "").split("?", 1)[0]
        task_id = str(flow.metadata.get("dsh_task_id") or "unknown")

        # 1. Redact response headers if any real key is echoed
        for h_name in list(resp.headers.keys()):
            values = resp.headers.get_all(h_name)
            changed = False
            new_vals: list[str] = []
            for v in values:
                nv = v
                for rk in self.real_keys:
                    if rk in nv:
                        nv = nv.replace(rk, REDACTED_MARKER)
                        changed = True
                new_vals.append(nv)
            if changed:
                resp.headers.set_all(h_name, new_vals)
                self._write_audit(
                    level="ALERT",
                    event="REDACT",
                    task_id=task_id,
                    host=host,
                    method=method,
                    path=clean_path,
                    location=f"response_header:{h_name}",
                    detail="Redacted echoed real API key in response header",
                )

        # 2. Redact response body if any real key is echoed
        content = resp.content
        if not content:
            return
        modified = content
        redacted_count = 0
        for rk_bytes in self.real_keys_bytes:
            if rk_bytes in modified:
                modified = modified.replace(rk_bytes, REDACTED_MARKER_BYTES)
                redacted_count += 1

        if redacted_count > 0:
            resp.content = modified
            self._write_audit(
                level="ALERT",
                event="REDACT",
                task_id=task_id,
                host=host,
                method=method,
                path=clean_path,
                location="response_body",
                detail=f"Redacted {redacted_count} echoed real API key(s) in response body",
            )
            _log_warn(
                f"[REDACT] task={task_id} upstream '{host}' echoed real API key in response body -> REDACTED"
            )


addons = [SandboxKeyInjector()]
