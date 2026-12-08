#!/usr/bin/env python3
"""
sanitize_dsh.py - Read-only sync & secret sanitizer for dsh security sandbox.

Responsibilities:
1. Read-only copy from ~/.dsh -> ~/.dsh-sandbox/base.dsh (NEVER modifies source).
2. Skip session, memory, history, chat, log, cache, and sqlite files/directories
   (extensible via DSH_EXTRA_SKIP_DIRS).
3. Recursively sanitize model API keys in JSON/JSONC, YAML, TOML, and .env files
   to a placeholder (default: sk-sandbox-__TASK_ID__).
4. Collect {host: real_key}, default_key, allowed_hosts (built-in + extracted
   from base_url/endpoint configs + env), and discovered env key names.
5. Output collected secret mapping as JSON ONLY to stdout (for direct pipe into
   mitmproxy memory; NEVER written to disk).
6. Also supports --apply-task-id <dir> <task_id> to rewrite the placeholder in an
   ephemeral .dsh copy safely without corrupting binary files.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None

DEFAULT_PLACEHOLDER = "sk-sandbox-__TASK_ID__"

DEFAULT_SKIP_DIRS = {
    "sessions",
    "session",
    "memory",
    "memories",
    "history",
    "chats",
    "chat",
    "conversations",
    "transcripts",
    "logs",
    "log",
    "cache",
    "caches",
    ".cache",
    "tmp",
    "temp",
    "__pycache__",
    "checkpoints",
    "wal",
    "session_projcache",
    "attachments",
    "integrations",
}

# Heavy immutable runtime directories: kept as empty stubs in base.dsh
# (the Docker sandbox image ships its own self-contained runtime and plugins).
DEFAULT_RO_OVERLAY_DIR_NAMES = {
    "node_modules",
    "electron",
}

DEFAULT_SKIP_FILE_GLOBS = (
    "*.sqlite",
    "*.sqlite3",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.sqlite3-wal",
    "*.sqlite3-shm",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.log",
    "*.log.*",
    "*.pid",
    "*.lock",
    "*.sock",
    "*history*.jsonl",
    "*session*.jsonl",
)

DEFAULT_ALLOWED_HOSTS = {
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.deepseek.com",
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
    "openrouter.ai",
    "api.openrouter.ai",
    "api.groq.com",
    "api.mistral.ai",
    "api.cohere.com",
    "api.cohere.ai",
    "api.x.ai",
    "api.together.xyz",
    "api.perplexity.ai",
    "api.fireworks.ai",
    "api.moonshot.cn",
    "api.moonshot.ai",
    "open.bigmodel.cn",
    "api.z.ai",
    "api.siliconflow.cn",
    "api.siliconflow.com",
    "ark.cn-beijing.volces.com",
    "api.minimax.chat",
    "api.minimaxi.com",
    "api.baichuan-ai.com",
    "api.lingyiwanwu.com",
    "api.stepfun.com",
    "api.hunyuan.cloud.tencent.com",
    "qianfan.baidubce.com",
    "api.githubcopilot.com",
    "models.inference.ai.azure.com",
    "192.168.123.201:3000",
}

ENV_PROVIDER_HOST_MAP = {
    "OPENAI_API_KEY": "api.openai.com",
    "ANTHROPIC_API_KEY": "api.anthropic.com",
    "CLAUDE_API_KEY": "api.anthropic.com",
    "GEMINI_API_KEY": "generativelanguage.googleapis.com",
    "GOOGLE_API_KEY": "generativelanguage.googleapis.com",
    "GOOGLE_GENERATIVE_AI_API_KEY": "generativelanguage.googleapis.com",
    "DEEPSEEK_API_KEY": "api.deepseek.com",
    "DASHSCOPE_API_KEY": "dashscope.aliyuncs.com",
    "QWEN_API_KEY": "dashscope.aliyuncs.com",
    "OPENROUTER_API_KEY": "openrouter.ai",
    "GROQ_API_KEY": "api.groq.com",
    "MISTRAL_API_KEY": "api.mistral.ai",
    "COHERE_API_KEY": "api.cohere.com",
    "XAI_API_KEY": "api.x.ai",
    "TOGETHER_API_KEY": "api.together.xyz",
    "PERPLEXITY_API_KEY": "api.perplexity.ai",
    "FIREWORKS_API_KEY": "api.fireworks.ai",
    "MOONSHOT_API_KEY": "api.moonshot.cn",
    "KIMI_API_KEY": "api.moonshot.cn",
    "ZHIPU_API_KEY": "open.bigmodel.cn",
    "ZHIPUAI_API_KEY": "open.bigmodel.cn",
    "GLM_API_KEY": "open.bigmodel.cn",
    "SILICONFLOW_API_KEY": "api.siliconflow.cn",
    "ARK_API_KEY": "ark.cn-beijing.volces.com",
    "VOLCENGINE_API_KEY": "ark.cn-beijing.volces.com",
    "MINIMAX_API_KEY": "api.minimax.chat",
    "STEPFUN_API_KEY": "api.stepfun.com",
}

ENV_BASE_URL_PAIRINGS = {
    "OPENAI_API_KEY": ("OPENAI_BASE_URL", "OPENAI_API_BASE"),
    "ANTHROPIC_API_KEY": ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_BASE"),
    "GEMINI_API_KEY": ("GEMINI_BASE_URL", "GOOGLE_GEMINI_BASE_URL"),
    "DEEPSEEK_API_KEY": ("DEEPSEEK_BASE_URL", "DEEPSEEK_API_BASE"),
    "DASHSCOPE_API_KEY": ("DASHSCOPE_BASE_URL",),
    "OPENROUTER_API_KEY": ("OPENROUTER_BASE_URL",),
    "MOONSHOT_API_KEY": ("MOONSHOT_BASE_URL",),
    "ARK_API_KEY": ("ARK_BASE_URL",),
}

PROVIDER_NAME_HOST_MAP = {
    "openai": "api.openai.com",
    "anthropic": "api.anthropic.com",
    "claude": "api.anthropic.com",
    "gemini": "generativelanguage.googleapis.com",
    "google": "generativelanguage.googleapis.com",
    "deepseek": "api.deepseek.com",
    "dashscope": "dashscope.aliyuncs.com",
    "qwen": "dashscope.aliyuncs.com",
    "openrouter": "openrouter.ai",
    "groq": "api.groq.com",
    "mistral": "api.mistral.ai",
    "cohere": "api.cohere.com",
    "xai": "api.x.ai",
    "together": "api.together.xyz",
    "perplexity": "api.perplexity.ai",
    "fireworks": "api.fireworks.ai",
    "moonshot": "api.moonshot.cn",
    "kimi": "api.moonshot.cn",
    "zhipu": "open.bigmodel.cn",
    "glm": "open.bigmodel.cn",
    "siliconflow": "api.siliconflow.cn",
    "volcengine": "ark.cn-beijing.volces.com",
    "ark": "ark.cn-beijing.volces.com",
    "minimax": "api.minimax.chat",
}

NON_SECRET_TOKEN_FIELDS = {
    "max_tokens",
    "max_output_tokens",
    "max_input_tokens",
    "max_completion_tokens",
    "context_tokens",
    "prompt_tokens",
    "completion_tokens",
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "token_limit",
    "tokens_per_minute",
    "tokenizer",
    "token_budget",
    "thinking_tokens",
    "cache_tokens",
}

URL_FIELD_RE = re.compile(
    r"^(base[_-]?url|api[_-]?base|api[_-]?url|endpoint|api[_-]?endpoint|url|host|proxy[_-]?url|.*[_-]base[_-]?url|.*[_-]endpoint)$",
    re.IGNORECASE,
)

API_KEY_REF_FIELD_RE = re.compile(
    r"^(api[_-]?key[_-]?env|api[_-]?key[_-]?ref|key[_-]?env|secret[_-]?ref)$",
    re.IGNORECASE,
)

KEY_FIELD_RE = re.compile(
    r"^(api[_-]?key|secret|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|.*[_-]api[_-]?key|.*[_-]secret([_-][a-z0-9]+)?|.*[_-]token([_-][a-z0-9]+)?)$",
    re.IGNORECASE,
)

ENV_KEY_NAME_RE = re.compile(
    r"^[A-Z0-9_]*(API_KEY|APIKEY|SECRET_KEY)$"
)

PLACEHOLDER_PREFIX_RE = re.compile(r"^sk-sandbox-[A-Za-z0-9._-]+$")
ENV_REF_RE = re.compile(r"^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*)$")


def extract_host(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip().strip("\"'")
    if not val or " " in val:
        return None
    if not re.match(r"^https?://", val, re.IGNORECASE):
        if "." in val and "/" not in val:
            val = "http://" + val
        else:
            return None
    try:
        parsed = urlparse(val)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return None
    port = parsed.port
    if port is not None and port not in (80, 443):
        return f"{host}:{port}"
    return host


DEFAULT_SKIP_SANITIZE_FILES = {
    "pnpm-lock.yaml",
    "package-lock.json",
    "package.json",
    "pnpm-workspace.yaml",
    "tsconfig.json",
    "jsconfig.json",
}

SEMVER_RE = re.compile(r"^[~^>=<*v]{0,2}\d+\.\d+\.\d+")

def is_real_secret(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if len(s) < 8:
        return False
    if any(c.isspace() for c in s):
        return False
    if SEMVER_RE.match(s):
        return False
    if PLACEHOLDER_PREFIX_RE.match(s):
        return False
    if ENV_REF_RE.match(s):
        return False
    lower = s.lower()
    if lower in {
        "your-api-key",
        "your_api_key",
        "changeme",
        "replace_me",
        "placeholder",
        "none",
        "null",
        "false",
        "true",
        "empty",
        "sk-xxx",
        "sk-xxxx",
        "sk-...",
    }:
        return False
    if lower.startswith(("http://", "https://", "/", "./", "../")):
        return False
    return True


def is_secret_field_name(name: str) -> bool:
    s = name.strip()
    low = s.lower()
    if low in NON_SECRET_TOKEN_FIELDS:
        return False
    if API_KEY_REF_FIELD_RE.match(s):
        return False
    if KEY_FIELD_RE.match(s):
        return True
    if low == "token":
        return True
    return False


def infer_host_from_context(key_name: str, context_hint: str = "") -> str | None:
    upper = key_name.strip().upper()
    if upper in ENV_PROVIDER_HOST_MAP:
        return ENV_PROVIDER_HOST_MAP[upper]
    combined = f"{key_name} {context_hint}".lower()
    for provider, host in PROVIDER_NAME_HOST_MAP.items():
        if re.search(rf"(^|[^a-z0-9]){re.escape(provider)}([^a-z0-9]|$)", combined):
            return host
    return None


class SecretCollector:
    def __init__(self, placeholder: str) -> None:
        self.placeholder = placeholder
        self.host_keys: dict[str, str] = {}
        self.named_keys: dict[str, str] = {}
        self.env_ref_hosts: dict[str, set[str]] = {}
        self.allowed_hosts: set[str] = set(DEFAULT_ALLOWED_HOSTS)
        self.all_keys: list[str] = []
        self.default_key: str | None = None
        self.env_key_names: set[str] = set()
        self.ro_overlay_dirs: list[str] = []
        self.files_sanitized: int = 0
        self.replacements: int = 0

        raw_excluded_keys = os.environ.get("DSH_SANDBOX_EXCLUDE_KEYS", "DEEPSEEK_API_KEY")
        self.excluded_key_names: set[str] = {
            k.strip().upper() for k in re.split(r"[,:\s]+", raw_excluded_keys) if k.strip()
        }
        if "DEEPSEEK_API_KEY" in self.excluded_key_names:
            self.allowed_hosts.discard("api.deepseek.com")

        extra_hosts = os.environ.get("DSH_EXTRA_ALLOWED_HOSTS", "")
        for item in re.split(r"[,:\s]+", extra_hosts):
            h = extract_host(item) or item.strip().lower().rstrip(".")
            if h and "." in h:
                self.allowed_hosts.add(h)

    def register_host(self, host: str | None) -> None:
        if host:
            self.allowed_hosts.add(host)

    def register_key(self, real_key: str, host: str | None = None, key_name: str | None = None) -> None:
        real_key = real_key.strip()
        if not is_real_secret(real_key):
            return
        if real_key not in self.all_keys:
            self.all_keys.append(real_key)
        if self.default_key is None:
            self.default_key = real_key
        if key_name:
            self.named_keys.setdefault(key_name.strip().upper(), real_key)
        if host:
            self.register_host(host)
            self.host_keys.setdefault(host, real_key)

    def register_env_ref_host(self, ref_name: str, host: str) -> None:
        ref_upper = ref_name.strip().upper()
        if ref_upper and host:
            self.env_ref_hosts.setdefault(ref_upper, set()).add(host)
            self.env_key_names.add(ref_upper)
            self.register_host(host)

    def resolve_named_bindings(self) -> None:
        for ref_name, hosts in self.env_ref_hosts.items():
            real_key = self.named_keys.get(ref_name)
            if real_key:
                for h in sorted(hosts):
                    self.host_keys.setdefault(h, real_key)

    def collect_from_env(self) -> None:
        # First collect any custom base URLs from environment
        for env_key, base_vars in ENV_BASE_URL_PAIRINGS.items():
            for bv in base_vars:
                h = extract_host(os.environ.get(bv, ""))
                if h:
                    self.register_host(h)

        for k, v in os.environ.items():
            if k.upper() in self.excluded_key_names:
                continue
            if not (k in ENV_PROVIDER_HOST_MAP or ENV_KEY_NAME_RE.match(k)):
                continue
            if not is_real_secret(v):
                continue
            self.env_key_names.add(k)
            host: str | None = None
            for bv in ENV_BASE_URL_PAIRINGS.get(k, ()):
                host = extract_host(os.environ.get(bv, ""))
                if host:
                    break
            if not host:
                host = ENV_PROVIDER_HOST_MAP.get(k) or infer_host_from_context(k)
            self.register_key(v, host, key_name=k)

    def sanitize_structure(self, obj: Any, context_hint: str = "") -> tuple[Any, bool]:
        changed = False
        if isinstance(obj, dict):
            # Discover any base_url / endpoint host & apiKeyEnv refs in this mapping first
            local_hosts: list[str] = []
            local_key_refs: list[str] = []
            for k, v in obj.items():
                if isinstance(k, str) and URL_FIELD_RE.match(k):
                    h = extract_host(v)
                    if h:
                        local_hosts.append(h)
                        self.register_host(h)
                elif isinstance(k, str) and API_KEY_REF_FIELD_RE.match(k) and isinstance(v, str) and v.strip():
                    local_key_refs.append(v.strip())

            for ref in local_key_refs:
                if ref.strip().upper() in self.excluded_key_names:
                    continue
                for lh in local_hosts:
                    self.register_env_ref_host(ref, lh)

            new_dict: dict[Any, Any] = {}
            for k, v in obj.items():
                k_str = str(k)
                # Drop host browser-session grant, host IM bot credentials, and explicitly excluded keys (e.g. DEEPSEEK_API_KEY).
                if (
                    k_str.endswith("/browser-session")
                    or k_str.startswith(("DSH_FEISHU_", "DSH_WEIXIN_"))
                    or k_str.upper() in self.excluded_key_names
                ):
                    changed = True
                    continue
                next_hint = f"{context_hint} {k_str}".strip()
                if isinstance(k, str) and is_secret_field_name(k) and is_real_secret(v):
                    target_host = local_hosts[0] if local_hosts else infer_host_from_context(k_str, context_hint)
                    self.register_key(v, target_host, key_name=k_str)
                    for extra_h in local_hosts[1:]:
                        self.register_key(v, extra_h, key_name=k_str)
                    if ENV_KEY_NAME_RE.match(k.upper()):
                        self.env_key_names.add(k.upper())
                    new_dict[k] = self.placeholder
                    self.replacements += 1
                    changed = True
                else:
                    sanitized_v, sub_changed = self.sanitize_structure(v, next_hint)
                    new_dict[k] = sanitized_v
                    if sub_changed:
                        changed = True
            return new_dict, changed
        if isinstance(obj, list):
            new_list = []
            for item in obj:
                sanitized_item, sub_changed = self.sanitize_structure(item, context_hint)
                new_list.append(sanitized_item)
                if sub_changed:
                    changed = True
            return new_list, changed
        return obj, False

    def to_payload(self) -> dict[str, Any]:
        self.resolve_named_bindings()
        if "DEEPSEEK_API_KEY" in self.excluded_key_names:
            self.host_keys.pop("api.deepseek.com", None)
            self.allowed_hosts.discard("api.deepseek.com")
        return {
            "host_keys": self.host_keys,
            "default_key": self.default_key or "",
            "all_keys": self.all_keys,
            "allowed_hosts": sorted(self.allowed_hosts),
            "env_key_names": sorted(self.env_key_names),
            "ro_overlay_dirs": sorted(self.ro_overlay_dirs),
            "stats": {
                "files_sanitized": self.files_sanitized,
                "replacements": self.replacements,
                "host_keys_count": len(self.host_keys),
                "all_keys_count": len(self.all_keys),
                "allowed_hosts_count": len(self.allowed_hosts),
            },
        }


def strip_jsonc_comments(text: str) -> str:
    # Remove // and /* */ comments outside string literals
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def sanitize_json_file(path: Path, collector: SecretCollector) -> None:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        try:
            data = json.loads(strip_jsonc_comments(raw))
        except json.JSONDecodeError:
            sanitize_keyval_text_file(path, collector)
            return

    sanitized, changed = collector.sanitize_structure(data, path.stem)
    if changed:
        path.write_text(json.dumps(sanitized, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        collector.files_sanitized += 1


def sanitize_yaml_file(path: Path, collector: SecretCollector) -> None:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return

    if yaml is not None:
        try:
            data = yaml.safe_load(raw)
            if isinstance(data, (dict, list)):
                sanitized, changed = collector.sanitize_structure(data, path.stem)
                if changed:
                    dumped = yaml.safe_dump(sanitized, sort_keys=False, allow_unicode=True)
                    path.write_text(dumped, encoding="utf-8")
                    collector.files_sanitized += 1
                return
        except Exception:
            pass

    sanitize_keyval_text_file(path, collector)


def sanitize_toml_file(path: Path, collector: SecretCollector) -> None:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return

    # Use tomllib (read-only) to accurately extract host <-> key associations
    if tomllib is not None:
        try:
            data = tomllib.loads(raw)
            collector.sanitize_structure(data, path.stem)
        except Exception:
            pass

    # Rewrite in-place preserving comments and formatting
    sanitize_keyval_text_file(path, collector)


def sanitize_env_file(path: Path, collector: SecretCollector) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return

    # First pass: collect base_url hosts in this .env file
    env_urls: dict[str, str] = {}
    for line in lines:
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip().strip("\"'")
        if URL_FIELD_RE.match(k):
            h = extract_host(v)
            if h:
                env_urls[k.upper()] = h
                collector.register_host(h)

    changed = False
    new_lines: list[str] = []
    for line in lines:
        m = re.match(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(['\"]?)(.+?)(\4)(\s*(?:#.*)?\r?\n?)$", line)
        if not m:
            new_lines.append(line)
            continue
        prefix, k, eq, quote, val, _q2, suffix = m.groups()
        if (is_secret_field_name(k) or ENV_KEY_NAME_RE.match(k.upper())) and is_real_secret(val):
            host = None
            for bv in ENV_BASE_URL_PAIRINGS.get(k.upper(), ()):
                if bv in env_urls:
                    host = env_urls[bv]
                    break
            if not host:
                host = infer_host_from_context(k, path.stem)
            if not host and env_urls:
                host = next(iter(env_urls.values()))
            collector.register_key(val, host)
            if ENV_KEY_NAME_RE.match(k.upper()):
                collector.env_key_names.add(k.upper())
            new_lines.append(f"{prefix}{k}{eq}{quote}{collector.placeholder}{quote}{suffix}")
            collector.replacements += 1
            changed = True
        else:
            new_lines.append(line)

    if changed:
        path.write_text("".join(new_lines), encoding="utf-8")
        collector.files_sanitized += 1


def sanitize_keyval_text_file(path: Path, collector: SecretCollector) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return

    # Pass 1: discover URLs in the file
    file_hosts: list[str] = []
    url_re = re.compile(r"['\"]?([A-Za-z0-9_.-]+)['\"]?\s*[:=]\s*['\"]?(https?://[^\s'\",}]+)['\"]?")
    for line in lines:
        for um in url_re.finditer(line):
            if URL_FIELD_RE.match(um.group(1)):
                h = extract_host(um.group(2))
                if h:
                    file_hosts.append(h)
                    collector.register_host(h)

    kv_re = re.compile(
        r"^(\s*['\"]?)([A-Za-z0-9_.-]+)(['\"]?\s*[:=]\s*)(['\"]?)([^'\"\r\n,#}]+?)(\4)(\s*[,}]?\s*(?:#.*)?\r?\n?)$"
    )
    changed = False
    new_lines: list[str] = []
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            new_lines.append(line)
            continue
        m = kv_re.match(line)
        if not m:
            new_lines.append(line)
            continue
        p1, key_name, sep, quote, val, _q2, tail = m.groups()
        val_clean = val.strip()
        if is_secret_field_name(key_name) and is_real_secret(val_clean):
            host = infer_host_from_context(key_name, path.stem)
            if not host and file_hosts:
                host = file_hosts[0]
            collector.register_key(val_clean, host)
            new_lines.append(f"{p1}{key_name}{sep}{quote}{collector.placeholder}{quote}{tail}")
            collector.replacements += 1
            changed = True
        else:
            new_lines.append(line)

    if changed:
        path.write_text("".join(new_lines), encoding="utf-8")
        collector.files_sanitized += 1


def should_skip_dir(name: str, skip_dirs: set[str]) -> bool:
    return name.lower() in skip_dirs


def should_skip_file(name: str) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatch(low, pat) for pat in DEFAULT_SKIP_FILE_GLOBS)


def copy_dsh_readonly(src: Path, dst: Path, skip_dirs: set[str]) -> list[str]:
    ro_overlays: list[str] = []
    if not src.exists():
        dst.mkdir(parents=True, exist_ok=True)
        return ro_overlays

    staging = dst.parent / f".{dst.name}.staging.{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)

    try:
        for root, dirs, files in os.walk(src, followlinks=False):
            rel = Path(root).relative_to(src)
            # Prune skipped directories and heavy immutable overlay dirs in-place
            kept_dirs: list[str] = []
            for d in dirs:
                if should_skip_dir(d, skip_dirs):
                    continue
                if d.lower() in DEFAULT_RO_OVERLAY_DIR_NAMES:
                    rel_overlay = (rel / d).as_posix() if str(rel) != "." else d
                    ro_overlays.append(rel_overlay)
                    (staging / rel / d).mkdir(parents=True, exist_ok=True)
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            target_dir = staging / rel
            target_dir.mkdir(parents=True, exist_ok=True)

            for fname in files:
                if should_skip_file(fname):
                    continue
                src_file = Path(root) / fname
                dst_file = target_dir / fname
                try:
                    if src_file.is_symlink():
                        link_target = os.readlink(src_file)
                        os.symlink(link_target, dst_file)
                    else:
                        st = src_file.lstat()
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        shutil.copy2(src_file, dst_file)
                except OSError as exc:
                    print(f"[sanitize_dsh] WARN: skipped {src_file}: {exc}", file=sys.stderr)

        if dst.exists():
            shutil.rmtree(dst)
        staging.rename(dst)
        return ro_overlays
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def sanitize_tree(root_dir: Path, collector: SecretCollector) -> None:
    for root, _dirs, files in os.walk(root_dir, followlinks=False):
        for fname in files:
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            low = fname.lower()
            if low in DEFAULT_SKIP_SANITIZE_FILES or low.endswith(".bak") or ".bak-" in low or ".bak." in low:
                continue
            suffix = fpath.suffix.lower()
            if suffix in (".json", ".jsonc"):
                sanitize_json_file(fpath, collector)
            elif suffix in (".yaml", ".yml"):
                sanitize_yaml_file(fpath, collector)
            elif suffix == ".toml":
                sanitize_toml_file(fpath, collector)
            elif low == ".env" or low.startswith(".env.") or suffix == ".env":
                sanitize_env_file(fpath, collector)


def apply_task_id(ephemeral_dir: Path, task_id: str, placeholder: str) -> int:
    """Replace sentinel placeholder with task-specific sk-sandbox-<task_id> in text configs."""
    target_token = f"sk-sandbox-{task_id}"
    updated = 0
    for root, _dirs, files in os.walk(ephemeral_dir, followlinks=False):
        for fname in files:
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            try:
                raw_bytes = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw_bytes:
                continue
            placeholder_bytes = placeholder.encode("utf-8")
            if placeholder_bytes not in raw_bytes:
                continue
            new_bytes = raw_bytes.replace(placeholder_bytes, target_token.encode("utf-8"))
            try:
                fpath.write_bytes(new_bytes)
                updated += 1
            except OSError:
                continue
    return updated


def build_skip_dirs() -> set[str]:
    skip = set(DEFAULT_SKIP_DIRS)
    extra = os.environ.get("DSH_EXTRA_SKIP_DIRS", "")
    for item in re.split(r"[,:\s]+", extra):
        cleaned = item.strip().lower()
        if cleaned:
            skip.add(cleaned)
    return skip


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only sync and secret sanitizer for dsh sandbox.")
    parser.add_argument(
        "--source",
        default=os.environ.get("DSH_SOURCE_DIR", str(Path.home() / ".dsh")),
        help="Source ~/.dsh directory (read-only; never modified).",
    )
    parser.add_argument(
        "--dest",
        default=os.environ.get("DSH_BASE_DIR", str(Path.home() / ".dsh-sandbox" / "base.dsh")),
        help="Destination clean base.dsh directory.",
    )
    parser.add_argument(
        "--placeholder",
        default=DEFAULT_PLACEHOLDER,
        help=f"Placeholder token written into base.dsh (default: {DEFAULT_PLACEHOLDER}).",
    )
    parser.add_argument(
        "--apply-task-id",
        nargs=2,
        metavar=("EPHEMERAL_DIR", "TASK_ID"),
        help="Rewrite placeholder in an ephemeral .dsh copy to sk-sandbox-<TASK_ID> and exit.",
    )
    return parser.parse_args(argv)


DEFAULT_NEW_API_BASE_URL = "http://192.168.123.201:3000/v1"
DEFAULT_NEW_API_MODELS = "deepseek-v4.1-flash"

DEFAULT_STRIP_MODEL_ENTRIES = {
    "llm-pi-ai",
    "agent-default-model",
}


def load_sandbox_env(sandbox_env_file: Path) -> dict[str, str]:
    env_map: dict[str, str] = {}
    if not (sandbox_env_file.is_file() and not sandbox_env_file.is_symlink()):
        return env_map
    try:
        for line in sandbox_env_file.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?(.+?)['\"]?\s*(?:#.*)?$", line)
            if m:
                env_map[m.group(1)] = m.group(2).strip()
    except OSError:
        pass
    return env_map


def sanitize_cordis_models_and_plugins(
    base_dir: Path,
    new_api_base_url: str,
    new_api_models: list[str],
) -> None:
    """
    Do NOT inherit host model configs into the sandbox (unless DSH_INHERIT_MODELS=1).
    Strips host model provider entries, disables deepseek-official plugins, and
    injects a clean sandbox-only `new-api` provider pointing to new_api_base_url.
    """
    if yaml is None:
        return

    inherit_models = os.environ.get("DSH_INHERIT_MODELS", "0") == "1"
    raw_disable = os.environ.get("DSH_SANDBOX_DISABLE_PLUGINS", "llm-deepseek,llm-deepseek-account")
    disable_ids = [p.strip() for p in re.split(r"[,:\s]+", raw_disable) if p.strip()]

    for patch_file in base_dir.glob("profiles/*/cordis.patch.yml"):
        if not patch_file.is_file() or patch_file.is_symlink():
            continue
        try:
            data = yaml.safe_load(patch_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, list):
            continue

        new_data: list[Any] = []
        seen_ids: set[str] = set()
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                pid = item["id"]
                if not inherit_models and pid in DEFAULT_STRIP_MODEL_ENTRIES:
                    continue
                if pid in disable_ids:
                    new_data.append({"id": pid, "disabled": True})
                    seen_ids.add(pid)
                    continue
                seen_ids.add(pid)
            new_data.append(item)

        for pid in disable_ids:
            if pid not in seen_ids:
                new_data.append({"id": pid, "disabled": True})

        if not inherit_models and new_api_base_url and new_api_models:
            model_entries = [{"id": m, "name": m} for m in new_api_models]
            new_data.append({
                "id": "llm-pi-ai",
                "name": "@deepseek-ai/dsh-llm-pi-ai",
                "config": {
                    "providers": {
                        "new-api": {
                            "apiKeyEnv": "NEW_API_API_KEY",
                            "api": "openai-completions",
                            "baseURL": new_api_base_url,
                            "models": model_entries,
                        }
                    }
                },
            })
            new_data.append({
                "id": "agent-default-model",
                "name": "@deepseek-ai/dsh-agent-default-model",
                "config": {
                    "provider": "new-api",
                    "model": new_api_models[0],
                },
            })

        patch_file.write_text(
            yaml.safe_dump(new_data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )


def clear_inherited_credentials(base_dir: Path, placeholder: str) -> None:
    """Clear host credential refs & records in base.dsh/.credentials.yaml and wire NEW_API_API_KEY placeholder."""
    if os.environ.get("DSH_INHERIT_MODELS", "0") == "1" or yaml is None:
        return
    cred_file = base_dir / ".credentials.yaml"
    if cred_file.is_file() and not cred_file.is_symlink():
        cred_file.write_text(
            yaml.safe_dump(
                {"version": 1, "records": {}, "refs": {"NEW_API_API_KEY": placeholder}},
                sort_keys=False,
            ),
            encoding="utf-8",
        )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    if args.apply_task_id:
        eph_dir, task_id = Path(args.apply_task_id[0]), args.apply_task_id[1]
        count = apply_task_id(eph_dir, task_id, args.placeholder)
        print(f"[sanitize_dsh] Updated {count} config file(s) with task_id={task_id}", file=sys.stderr)
        return 0

    src = Path(args.source).expanduser().resolve()
    dst = Path(args.dest).expanduser().resolve()

    if src == dst or src in dst.parents:
        print(f"[sanitize_dsh] ERROR: dest ({dst}) must not equal or be inside source ({src})", file=sys.stderr)
        return 2

    skip_dirs = build_skip_dirs()
    ro_overlays = copy_dsh_readonly(src, dst, skip_dirs)

    inherit_models = os.environ.get("DSH_INHERIT_MODELS", "0") == "1"
    sandbox_env = load_sandbox_env(dst.parent / "sandbox.env")
    new_api_base_url = (
        sandbox_env.get("NEW_API_BASE_URL")
        or os.environ.get("SANDBOX_NEW_API_BASE_URL")
        or DEFAULT_NEW_API_BASE_URL
    ).strip()
    raw_models = (
        sandbox_env.get("SANDBOX_NEW_API_MODELS")
        or os.environ.get("SANDBOX_NEW_API_MODELS")
        or DEFAULT_NEW_API_MODELS
    )
    new_api_models = [m.strip() for m in re.split(r"[,;\s]+", raw_models) if m.strip()]

    llm_gw_url = os.environ.get("DSH_LLM_GW_URL", "").strip()
    sandbox_base_url = llm_gw_url or new_api_base_url
    sanitize_cordis_models_and_plugins(dst, sandbox_base_url, new_api_models)
    clear_inherited_credentials(dst, args.placeholder)

    collector = SecretCollector(placeholder=args.placeholder)
    collector.ro_overlay_dirs = ro_overlays
    new_api_authority = extract_host(new_api_base_url)
    if new_api_authority:
        collector.register_host(new_api_authority)
    if inherit_models:
        collector.collect_from_env()
    sanitize_tree(dst, collector)

    # Load sandbox-only keys from ~/.dsh-sandbox/sandbox.env (in-memory only, never written to base.dsh)
    new_api_real_key = ""
    for k, v in sandbox_env.items():
        if URL_FIELD_RE.match(k):
            collector.register_host(extract_host(v))
        elif (is_secret_field_name(k) or ENV_KEY_NAME_RE.match(k.upper())) and is_real_secret(v):
            target_host = None
            if k.upper() in ("NEW_API_API_KEY", "NEW_API_KEY", "SANDBOX_NEW_API_KEY"):
                target_host = new_api_authority
                new_api_real_key = v
            if not target_host:
                target_host = infer_host_from_context(k) or new_api_authority
            collector.register_key(v, target_host, key_name=k)
            if ENV_KEY_NAME_RE.match(k.upper()):
                collector.env_key_names.add(k.upper())

    payload = collector.to_payload()
    payload["llm_gateway"] = {
        "upstream_base": new_api_base_url,
        "api_key": new_api_real_key,
    }
    # Emit JSON ONLY to stdout so parent script can pipe directly into mitmproxy memory
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
