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
if [[ ! -e "${WEB_PROF}/node_modules" ]]; then
  ln -s /opt/dsh/profile-web/node_modules "${WEB_PROF}/node_modules"
fi

if [[ -f "${BASE_CFG}/profiles/web/cordis.patch.yml" ]]; then
  cp "${BASE_CFG}/profiles/web/cordis.patch.yml" "${WEB_PROF}/cordis.patch.yml"
fi

if [[ -d "${BASE_CFG}/skills" && ! -e "${DSH_DIR}/skills" ]]; then
  cp -a "${BASE_CFG}/skills" "${DSH_DIR}/skills" 2>/dev/null || true
fi

# Materialize a lightweight writable shadow host for dsh (~62MB) inside $HOME
# so plugins like dsh-purge-community can back up & patch target JS files
# while keeping the container rootfs strictly --read-only.
DSH_HOST_DIR="${HOME}/.local/dsh-host"
DSH_BIN="/usr/local/bin/dsh"
if [[ -f /opt/dsh/profile-web/node_modules/dsh-purge-community/lib/core.js ]]; then
  if node --input-type=module - "${DSH_HOST_DIR}" <<'EOF'
import fs from "node:fs";
import path from "node:path";
import { targetFiles } from "/opt/dsh/profile-web/node_modules/dsh-purge-community/lib/core.js";

const hostDir = process.argv[2];
const srcNm = "/opt/dsh/node_modules";
const srcAi = path.join(srcNm, "@deepseek-ai");
const dstNm = path.join(hostDir, "node_modules");
const stampPath = path.join(hostDir, ".dsh-version");
const dshPkg = JSON.parse(fs.readFileSync(path.join(srcAi, "dsh/package.json"), "utf8"));
const wantStamp = `${dshPkg.version}`;

if (fs.existsSync(stampPath) && fs.readFileSync(stampPath, "utf8").trim() === wantStamp) {
  process.exit(0);
}

const stage = `${hostDir}.stage-${process.pid}`;
fs.rmSync(stage, { recursive: true, force: true });
const stageNm = path.join(stage, "node_modules");
fs.mkdirSync(stageNm, { recursive: true });

// Discover exact packages that dsh-purge-community patches (plus @deepseek-ai/dsh)
const rawTargets = targetFiles(srcAi);
const targetPaths = [];
(function collect(v) {
  if (typeof v === "string") targetPaths.push(v);
  else if (Array.isArray(v)) v.forEach(collect);
  else if (v && typeof v === "object") Object.values(v).forEach(collect);
})(rawTargets);

const copyScopes = new Map(); // scope -> Set(pkgName)
const addPkg = (scope, pkg) => {
  if (!copyScopes.has(scope)) copyScopes.set(scope, new Set());
  copyScopes.get(scope).add(pkg);
};
addPkg("@deepseek-ai", "dsh");

for (const p of targetPaths) {
  if (!fs.existsSync(p)) continue;
  const rel = path.relative(srcNm, p);
  const parts = rel.split(path.sep);
  if (parts[0]?.startsWith("@") && parts[1]) {
    addPkg(parts[0], parts[1]);
  }
}

for (const entry of fs.readdirSync(srcNm)) {
  const srcEntry = path.join(srcNm, entry);
  const dstEntry = path.join(stageNm, entry);
  if (copyScopes.has(entry)) {
    const toCopy = copyScopes.get(entry);
    fs.mkdirSync(dstEntry, { recursive: true });
    for (const pkg of fs.readdirSync(srcEntry)) {
      const s = path.join(srcEntry, pkg);
      const d = path.join(dstEntry, pkg);
      if (toCopy.has(pkg)) {
        fs.cpSync(s, d, { recursive: true, dereference: false });
      } else {
        fs.symlinkSync(s, d);
      }
    }
  } else {
    fs.symlinkSync(srcEntry, dstEntry);
  }
}

fs.writeFileSync(path.join(stage, ".dsh-version"), `${wantStamp}\n`);
fs.rmSync(hostDir, { recursive: true, force: true });
fs.renameSync(stage, hostDir);
EOF
  then
    ln -sfn "${DSH_HOST_DIR}/node_modules/@deepseek-ai/dsh/lib/bin.js" "${HOME}/.local/bin/dsh"
    export PATH="${HOME}/.local/bin:${PATH}"
    export DSH_BASE="${DSH_HOST_DIR}/node_modules/@deepseek-ai"
    export PURGE_DSH_CLI="${DSH_HOST_DIR}/node_modules/@deepseek-ai/dsh/lib/bin.js"
    DSH_BIN="${HOME}/.local/bin/dsh"
  fi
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
