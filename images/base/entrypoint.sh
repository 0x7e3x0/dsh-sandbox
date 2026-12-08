#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${HOME}/.pki/nssdb"
if [[ ! -e "${HOME}/workspace" ]]; then
  ln -s /workspace "${HOME}/workspace" 2>/dev/null || true
fi

# Trust mitmproxy CA inside Chromium NSS database (~/.pki/nssdb)
if [[ -r /etc/dsh-sandbox/mitm-ca.pem ]] && command -v certutil >/dev/null 2>&1; then
  if [[ ! -f "${HOME}/.pki/nssdb/cert9.db" ]]; then
    certutil -d "sql:${HOME}/.pki/nssdb" -N --empty-password >/dev/null 2>&1 || true
  fi
  certutil -d "sql:${HOME}/.pki/nssdb" -D -n "dsh-sandbox-mitmproxy" >/dev/null 2>&1 || true
  certutil -d "sql:${HOME}/.pki/nssdb" -A -t "CT,C,C" -n "dsh-sandbox-mitmproxy" -i /etc/dsh-sandbox/mitm-ca.pem >/dev/null 2>&1 || true
fi

# Default command if no profile hook overrides it
SANDBOX_DEFAULT_CMD=("/bin/bash" "-i")

# Run pluggable profile hooks (dsh, codex, unsafe, custom...)
if [[ -d /etc/sandbox-profile.d ]]; then
  for _hook in /etc/sandbox-profile.d/*.sh; do
    [[ -r "$_hook" ]] || continue
    # shellcheck disable=SC1090
    source "$_hook"
  done
  unset _hook
fi

if [[ $# -gt 0 ]]; then
  exec "$@"
fi

exec "${SANDBOX_DEFAULT_CMD[@]}"
