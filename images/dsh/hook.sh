# Pluggable profile hook for dsh web
DSH_DIR="${HOME}/.dsh"
WEB_PROF="${DSH_DIR}/profiles/web"
BASE_CFG="/etc/dsh-sandbox/base-config"

mkdir -p "${WEB_PROF}" "${DSH_DIR}/sessions" "${DSH_DIR}/integrations" "${HOME}/.local/bin"

# Always refresh baked-in plugin manifest so image upgrades take effect on restart
cp /opt/dsh/profile-web/package.json "${WEB_PROF}/package.json"
if [[ ! -f "${WEB_PROF}/cordis.yml" ]]; then
  cp /opt/dsh/profile-web/cordis.yml "${WEB_PROF}/cordis.yml"
fi

if [[ -f "${BASE_CFG}/profiles/web/cordis.patch.yml" ]]; then
  cp "${BASE_CFG}/profiles/web/cordis.patch.yml" "${WEB_PROF}/cordis.patch.yml"
fi

# Dynamically fetch available models from the configured provider (/v1/models)
# on every startup so new models appear immediately without manual config edits.
if [[ "${DSH_AUTO_FETCH_MODELS:-1}" != "0" && -f "${WEB_PROF}/cordis.patch.yml" ]]; then
  node --input-type=module - "${WEB_PROF}/cordis.patch.yml" <<'EOF' || true
import fs from "node:fs";
import { createRequire } from "node:module";

const patchPath = process.argv[2];
const req = createRequire("/opt/dsh/package.json");
const YAML = req("yaml");

try {
  const raw = fs.readFileSync(patchPath, "utf8");
  const data = YAML.parse(raw);
  if (!Array.isArray(data)) process.exit(0);

  const piAi = data.find((x) => x && typeof x === "object" && x.id === "llm-pi-ai");
  const provider = piAi?.config?.providers?.["new-api"];
  const baseUrl = typeof provider?.baseURL === "string" ? provider.baseURL.trim() : "";
  if (!baseUrl) process.exit(0);

  const modelsUrl = `${baseUrl.replace(/\/+$/, "")}/models`;
  const apiKey = process.env.NEW_API_API_KEY || "sk-sandbox-models";
  const res = await fetch(modelsUrl, {
    headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    console.error(`[dsh-sandbox] WARN: failed to fetch models from ${modelsUrl}: HTTP ${res.status}`);
    process.exit(0);
  }
  const body = await res.json();
  const list = Array.isArray(body?.data) ? body.data : [];
  const allIds = [...new Set(list.map((m) => (typeof m?.id === "string" ? m.id.trim() : "")).filter(Boolean))];
  if (!allIds.length) {
    console.error(`[dsh-sandbox] WARN: ${modelsUrl} returned 0 models; keeping static config`);
    process.exit(0);
  }

  // Optional filter via DSH_MODEL_FILTER (comma/space-separated):
  //   - Positive rules (e.g. "deepseek-*", "openrouter/free", "/^deepseek-v4/") keep matching models
  //   - Negative rules prefixed with "!" (e.g. "!*:free", "!deepseek-flash") exclude matching models
  const rawFilter = (process.env.DSH_MODEL_FILTER || "").trim();
  let ids = allIds;
  if (rawFilter) {
    const tokens = rawFilter.split(/[,;\s]+/).map((t) => t.trim()).filter(Boolean);
    const toMatcher = (pat) => {
      if (pat.length >= 2 && pat.startsWith("/") && pat.endsWith("/")) {
        try {
          const rx = new RegExp(pat.slice(1, -1), "i");
          return (id) => rx.test(id);
        } catch {
          return () => false;
        }
      }
      const escaped = pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
      const rx = new RegExp(`^${escaped}$`, "i");
      return (id) => rx.test(id);
    };
    const includes = [];
    const excludes = [];
    for (const tok of tokens) {
      if (tok.startsWith("!") && tok.length > 1) {
        excludes.push(toMatcher(tok.slice(1)));
      } else {
        includes.push(toMatcher(tok));
      }
    }
    ids = allIds.filter((id) => {
      if (includes.length && !includes.some((fn) => fn(id))) return false;
      if (excludes.length && excludes.some((fn) => fn(id))) return false;
      return true;
    });
    if (!ids.length) {
      console.error(`[dsh-sandbox] WARN: DSH_MODEL_FILTER="${rawFilter}" matched 0/${allIds.length} models; keeping static config`);
      process.exit(0);
    }
  }

  provider.models = ids.map((id) => ({ id, name: id }));

  const defEntry = data.find((x) => x && typeof x === "object" && x.id === "agent-default-model");
  if (defEntry?.config && defEntry.config.provider === "new-api") {
    if (!ids.includes(defEntry.config.model)) {
      defEntry.config.model = ids[0];
    }
  }

  fs.writeFileSync(patchPath, YAML.stringify(data), "utf8");
  const filterNote = rawFilter ? ` (filter="${rawFilter}", total=${allIds.length})` : "";
  console.error(`[dsh-sandbox] Auto-discovered ${ids.length} model(s) from ${modelsUrl}${filterNote}: ${ids.join(", ")}`);
} catch (err) {
  console.error(`[dsh-sandbox] WARN: dynamic model discovery skipped (${err?.message || err})`);
}
EOF
fi

if [[ -d "${BASE_CFG}/skills" && ! -e "${DSH_DIR}/skills" ]]; then
  cp -a "${BASE_CFG}/skills" "${DSH_DIR}/skills" 2>/dev/null || true
fi

# Always sync baked-in default skills (e.g. src-vuln-report) into ~/.dsh/skills
if [[ -d /opt/dsh/skills ]]; then
  mkdir -p "${DSH_DIR}/skills"
  for _skill_dir in /opt/dsh/skills/*; do
    [[ -d "${_skill_dir}" ]] || continue
    _skill_name="$(basename "${_skill_dir}")"
    rm -rf "${DSH_DIR}/skills/${_skill_name}"
    cp -a "${_skill_dir}" "${DSH_DIR}/skills/${_skill_name}"
  done
fi

# Materialize a writable shadow host for dsh inside $HOME so plugins like
# dsh-purge-community can back up & patch target JS files while keeping the
# container rootfs strictly --read-only.
# IMPORTANT: Copy ALL @deepseek-ai/* packages (except the 244MB native C++
# libreoffice-kit-linux-x64-glibc binary) AND profile-web/node_modules so Node
# ESM realpath resolution never splits @deepseek-ai/* into two module graphs
# (which would break module-scoped WeakMaps like bootstrapIncludes on reload).
DSH_HOST_DIR="${HOME}/.local/dsh-host"
DSH_BIN="/usr/local/bin/dsh"
if [[ -d /opt/dsh/node_modules/@deepseek-ai/dsh ]]; then
  if node --input-type=module - "${DSH_HOST_DIR}" <<'EOF'
import fs from "node:fs";
import path from "node:path";

const hostDir = process.argv[2];
const srcNm = "/opt/dsh/node_modules";
const srcAi = path.join(srcNm, "@deepseek-ai");
const stampPath = path.join(hostDir, ".dsh-version");
const dshPkg = JSON.parse(fs.readFileSync(path.join(srcAi, "dsh/package.json"), "utf8"));
const profPkg = fs.readFileSync("/opt/dsh/profile-web/package.json", "utf8");
const wantStamp = `${dshPkg.version}-singleton-v2-${profPkg.length}`;

if (fs.existsSync(stampPath) && fs.readFileSync(stampPath, "utf8").trim() === wantStamp) {
  process.exit(0);
}

const stage = `${hostDir}.stage-${process.pid}`;
fs.rmSync(stage, { recursive: true, force: true });
const stageNm = path.join(stage, "node_modules");
fs.mkdirSync(stageNm, { recursive: true });

// Skip copying huge pure-native binary packages that never import JS modules
const SYMLINK_ONLY_AI = new Set(["libreoffice-kit-linux-x64-glibc"]);

for (const entry of fs.readdirSync(srcNm)) {
  const srcEntry = path.join(srcNm, entry);
  const dstEntry = path.join(stageNm, entry);
  if (entry === "@deepseek-ai") {
    fs.mkdirSync(dstEntry, { recursive: true });
    for (const pkg of fs.readdirSync(srcEntry)) {
      const s = path.join(srcEntry, pkg);
      const d = path.join(dstEntry, pkg);
      if (SYMLINK_ONLY_AI.has(pkg)) {
        fs.symlinkSync(s, d);
      } else {
        fs.cpSync(s, d, { recursive: true, dereference: false });
      }
    }
  } else if (entry === "@earendil-works") {
    fs.cpSync(srcEntry, dstEntry, { recursive: true, dereference: false });
  } else {
    fs.symlinkSync(srcEntry, dstEntry);
  }
}

// Nest profile-web/node_modules inside hostDir so plugin ESM imports resolve
// @deepseek-ai/* from hostDir/node_modules (single module graph).
const stageProf = path.join(stage, "profile-web");
fs.mkdirSync(stageProf, { recursive: true });
fs.cpSync("/opt/dsh/profile-web/node_modules", path.join(stageProf, "node_modules"), {
  recursive: true,
  dereference: false,
});

fs.writeFileSync(path.join(stage, ".dsh-version"), `${wantStamp}\n`);
fs.rmSync(hostDir, { recursive: true, force: true });
fs.renameSync(stage, hostDir);
EOF
  then
    ln -sfn "${DSH_HOST_DIR}/profile-web/node_modules" "${WEB_PROF}/node_modules"
    ln -sfn "${DSH_HOST_DIR}/node_modules/@deepseek-ai/dsh/lib/bin.js" "${HOME}/.local/bin/dsh"
    export PATH="${HOME}/.local/bin:${PATH}"
    export DSH_BASE="${DSH_HOST_DIR}/node_modules/@deepseek-ai"
    export PURGE_DSH_CLI="${DSH_HOST_DIR}/node_modules/@deepseek-ai/dsh/lib/bin.js"
    DSH_BIN="${HOME}/.local/bin/dsh"
  fi
fi

if [[ ! -e "${WEB_PROF}/node_modules" ]]; then
  ln -s /opt/dsh/profile-web/node_modules "${WEB_PROF}/node_modules"
fi

CONTAINER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
PORT="${DSH_SANDBOX_PORT:-19100}"
PUB_HOST="${DSH_SANDBOX_HOST:-}"
SANDBOX_DEFAULT_CMD=("${DSH_BIN}" web --host "${CONTAINER_IP:-127.0.0.1}" --port "${PORT}" --no-open)
if [[ -n "$PUB_HOST" ]]; then
  SANDBOX_DEFAULT_CMD+=(
    --public-url "http://${PUB_HOST}:${PORT}"
    --trusted-host "${PUB_HOST}:${PORT}"
    --trusted-host "${PUB_HOST}"
  )
fi
