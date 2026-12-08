# CHANGELOG

## [Unreleased]

### Added
- Initial release of `dsh-sandbox` (`bubblewrap` + `mitmproxy`) security testing sandbox toolset for Debian (4C8G).
- `sanitize_dsh.py`: read-only `~/.dsh` -> `base.dsh` sync skipping session/memory/cache/sqlite files, recursive JSON/YAML/TOML/`.env` API key sanitization, cross-file `apiKeyEnv` <-> `baseURL` key binding, read-only overlay tracking for heavy immutable dirs (`node_modules`, `electron`), and stdout-only JSON secret output for in-memory piping.
- `inject_key.py`: `mitmproxy` addon loading real keys strictly from kernel memory pipe FD (`DSH_MITM_SECRETS_FD`) with immediate env erasure, domain-whitelisted header/query placeholder injection, non-whitelisted exfiltration stripping with `[ALERT]` JSONL audit logs, and response body/header real-key redaction (`[REDACTED_BY_SANDBOX_PROXY]`).
- `dsh-sandbox.sh`: controller with `menu`, `start [task_id] [--port N]`, `sync`, `status`, `stop-mitm`, and `shell-hook`; ephemeral per-run `.dsh` clone with `trap` cleanup; persistent `/workspace`; fixed per-task pinned port range `19100-19199`; combined CA bundle; user toolchain & `node` symlink read-only mounts; and `systemd-run --user --scope` 4C8G resource limits with graceful fallback.
- `README.md`: Debian 12/13 installation (`apt` / `pipx`), shell startup hook integration, multi-instance & fixed-port usage, and optional `iptables -m owner --uid-owner` proxy enforcement hardening.
