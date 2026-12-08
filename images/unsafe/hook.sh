# Pluggable profile hook for general-purpose unsafe/untrusted sandbox shell
if [[ -n "${DSH_LLM_GW_URL:-}" ]]; then
  export OPENAI_BASE_URL="${OPENAI_BASE_URL:-${DSH_LLM_GW_URL}}"
  export OPENAI_API_BASE="${OPENAI_API_BASE:-${DSH_LLM_GW_URL}}"
fi
SANDBOX_DEFAULT_CMD=("/bin/bash" "-i")
