# dsh-sandbox (Docker + gVisor runsc + mitmproxy + LLM Gateway)

面向 Debian（4C4G / 4C8G）环境的 `dsh` 安全测试强隔离沙箱方案，结合 **gVisor (`runsc`) 用户态内核**、**Docker `--internal` 无外网隔离网桥**、**宿主机专用 LLM 反代网关** 与 **`mitmproxy` 零例外全内网封禁 + 内存级 Key 注入**。

## 架构总览

```text
[沙箱容器 (Docker + gVisor runsc + --read-only + --cap-drop=ALL)]
  ├─ 目标站业务流量 ──▶ 172.30.200.1:18080 (mitmproxy: 100% 封死所有内网 IP，0 例外) ──▶ [可选 Caido] ──▶ 公网
  └─ LLM 模型流量  ──▶ 172.30.200.1:18090 (llm_gateway.py: 仅放行 /v1/*，内存注入真实 Key) ──▶ new-api / 模型上游
```

## 核心安全特性

1. **用户态内核防逃逸（gVisor `runsc`）+ 只读根文件系统**
   - 容器默认运行在 **gVisor `runsc`** 用户态模拟内核（`4.19.0-gvisor`）下，拦截并隔离 Linux syscall，大幅阻断共享内核提权逃逸。
   - 自包含镜像 `dsh-sandbox:latest`（[Dockerfile](./Dockerfile)）：内置 `Node 22`、`Chromium`（`--no-sandbox` 封装 + [entrypoint.sh](./docker/entrypoint.sh) 自动导入 mitmproxy CA 到 Chromium NSS DB）、`@deepseek-ai/dsh@0.2.3-alpha.4` 及核心 Web 插件（`dsh-ego-browser`、`dsh-context`、`dsh-cost-meter`、`dshmarket`、`dsh-skills-manager`）。
   - 容器以非 root 用户 `node`（UID 1000）+ `--read-only` + `--cap-drop=ALL` + `--security-opt no-new-privileges:true` 运行；宿主机 `/home/<user>`、`~/.dsh`、`~/.local`、`~/.ssh` 物理上完全不可见。
2. **内核级网络隔离（Fail-Closed）**
   - 专用 Docker 网桥 `dsh-sandbox-internal`（`br-dshbox`，`172.30.200.0/24`，`--internal` + `enable_icc=false`）：无默认路由，容器**无法直连外网、局域网或其他沙箱容器**。
   - 宿主机 `DSH_DOCKER_IN` + `DSH_DOCKER_IN6` 防火墙链（持久化于 `dsh-sandbox-firewall.service`）：从 `br-dshbox` 到宿主机**仅放行 `172.30.200.1:18080`（`mitmproxy`）与 `172.30.200.1:18090`（`llm_gateway`）**，其余宿主机 IPv4/IPv6 端口全部 `DROP`。
   - 宿主机 [docker/tcp_forwarder.py](./docker/tcp_forwarder.py) 将局域网固定端口（`19100-19199`）转发到容器内 `dsh web`（自动通过 `--public-url` 与 `--trusted-host` 放行局域网访问）。
3. **Docker 网桥专用 LLM 反代网关（隐藏内网拓扑 + 抓包纯净）**
   - [llm_gateway.py](./llm_gateway.py) 监听 `172.30.200.1:18090`，通过匿名管道 FD 3 从内存加载真实上游地址与 `NEW_API_API_KEY`（不落盘）。
   - 沙箱内 `cordis.patch.yml` 仅看到 `http://172.30.200.1:18090/v1`，完全不暴露内网真实 IP；仅放行 `/v1/chat/completions`、`/v1/responses`、`/v1/models`、`/v1/embeddings`、`/v1/completions`、`/v1/messages`，非 `/v1/*` 管理路径直接 `403`。
   - 容器 `NO_PROXY` 包含 `172.30.200.1`，模型对话流量不经过 `mitmproxy`/Caido，Caido 抓包历史保持纯净。
4. **`mitmproxy` 零例外全内网封禁 & 防外泄审计**
   - [inject_key.py](./inject_key.py) 在 `CONNECT` 和 `request` 两阶段同时拦截所有私有/内网/环回/链路本地/CGNAT IP（`10/8`、`172.16/12`、`192.168/16`、`127/8`、`169.254/16`、`100.64/10`、`::1`、`fc00::/7`、`fe80::/10`）、`localhost`/`*.local`/`*.internal` 以及 DNS 解析到内网 IP 的域名（防 `nip.io` / DNS Rebinding），默认 `DSH_ALLOW_PRIVATE_HOSTS=""`（零例外），支持 `DSH_BLOCKED_HOSTS` 自定义黑名单。
   - 占位符 `sk-sandbox-<task_id>` 外发到非白名单域名直接剥离并记录 `[ALERT]`；响应体回显真实 Key 自动 `[REDACTED]`。
5. **按任务完全隔离的持久化与一键销毁**
   - 每个任务独立拥有固定端口（`runs/<task_id>/port`）、`/workspace`（`runs/<task_id>/workspace`）、容器 `$HOME` / `storages/workspace.json`（`runs/<task_id>/home`）、`sessions`（`runs/<task_id>/sessions`）和 `integrations`（`runs/<task_id>/integrations`）。
   - `stop` / `restart` 保留固定端口、工作区列表、对话历史和浏览器状态；`delete` 彻底销毁容器、释放端口并清空所有任务目录。

---

## 目录结构（核心底座 + 可插拔应用 Profile）

```text
dsh-sandbox/
├── install.sh                       # 一键安装脚本（依赖 + 最新 gVisor runsc + 镜像构建 + 防火墙）
├── dsh-sandbox.sh                   # 主控脚本（支持 --profile dsh|codex|unsafe|base）
├── core/                            # 应用无关的强隔离底座
│   ├── inject_key.py                # mitmproxy 插件：全内网封禁、自定义黑名单、Key 注入与防外泄
│   ├── llm_gateway.py               # Docker 网桥专用 LLM 反代网关（172.30.200.1:18090，仅放行 /v1/*）
│   ├── tcp_forwarder.py             # 零依赖 asyncio TCP 转发器（LAN -> --internal 容器）
│   └── socks5_bridge.py             # 零依赖 HTTP-to-SOCKS5 出站代理桥接器
├── images/                          # 分层镜像（共享 base / browser 底座 + 5 种标准应用镜像）
│   ├── base/                        # 公共基础层：Node 22 + Python 3 + ttyd + tmux（无浏览器）
│   ├── browser/                     # 独立浏览器层（纯浏览器 noVNC，无桌面/WM）：FROM base + Chromium + Xvfb + x11vnc + noVNC
│   ├── dsh/                         # 轻量 dsh Web 层（无浏览器）：FROM base + @deepseek-ai/dsh
│   ├── dsh-browser/                 # 默认全功能 dsh + Agent 浏览器（维持现状）：FROM browser + dsh + dsh-ego-browser
│   ├── codex/                       # 轻量 Codex CLI（ttyd Web 终端）：FROM base + @openai/codex
│   └── codex-browser/               # Codex（ttyd Web 终端）+ Chromium（noVNC 桌面）：FROM browser + @openai/codex
└── README.md
```

### 5 种可插拔镜像与用法

| Profile | 镜像名 | 界面与能力 |
| :--- | :--- | :--- |
| **`dsh-browser`**（默认） | `dsh-sandbox:latest` | `dsh web` + Agent 浏览器（维持现状） |
| **`dsh`** | `dsh-sandbox-dsh:latest` | 轻量 `dsh web`（不含浏览器，省内存） |
| **`codex`** | `dsh-sandbox-codex:latest` | `codex` CLI + `ttyd`/`tmux` Web 终端（自动对接 `18090` LLM 网关） |
| **`codex-browser`** | `dsh-sandbox-codex-browser:latest` | `codex` Web 终端（`<port>`）+ Chromium noVNC 桌面（`<port+100>`） |
| **`browser`** | `dsh-sandbox-browser:latest` | 纯隔离 Chromium 浏览器（noVNC 桌面访问，流量全走 `mitmproxy`/Caido） |

```bash
# 按需构建（自动复用 base / browser 缓存层）
dsh-sandbox build dsh-browser      # 默认：构建 base -> browser -> dsh-browser
dsh-sandbox build dsh              # 构建轻量 dsh
dsh-sandbox build codex            # 构建轻量 codex
dsh-sandbox build codex-browser    # 构建 codex + noVNC 浏览器
dsh-sandbox build browser          # 构建纯 noVNC 隔离浏览器
dsh-sandbox build all              # 一次性构建全部 5 种镜像

# 启动不同 Profile（全部默认后台常驻，自动输出认证访问链接）
dsh-sandbox start ucloud                                # 默认 dsh-browser（http://<IP>:19100/?token=...）
dsh-sandbox start lite --profile dsh                    # 轻量 dsh
dsh-sandbox start dev --profile codex                   # Codex Web 终端（http://<IP>:191xx/t/<token>/）
dsh-sandbox start dev2 --profile codex-browser          # Codex Web 终端 + noVNC 浏览器双链接
dsh-sandbox start web --profile browser                 # 纯隔离浏览器 noVNC（http://<IP>:191xx/vnc.html?...）
```

> 扩展新工具（如 `claude-code`、`opencode` 等）：只需新建 `images/<name>/Dockerfile`（`FROM dsh-sandbox-base:latest`）和 `images/<name>/hook.sh`，然后 `dsh-sandbox build <name>` + `dsh-sandbox start <task> --profile <name>` 即可。

---

## 一键部署（新机器开箱即用）

```bash
git clone git@github.com:0x7e3x0/dsh-sandbox.git
cd dsh-sandbox

# 1. 一键安装依赖、最新官方 gVisor runsc、构建镜像并配置宿主机防火墙
#    （如宿主机需要走代理拉取镜像/runsc，可前置 HTTP_PROXY=... HTTPS_PROXY=...）
./install.sh

# 2. 编辑统一配置 ~/.dsh-sandbox/sandbox.env（填入 NEW_API_BASE_URL 与 NEW_API_API_KEY；可选配置 DSH_MITM_UPSTREAM 串联 Caido）
dsh-sandbox config edit

# 3. 同步配置并启动 mitmproxy (172.30.200.1:18080) + LLM 网关 (172.30.200.1:18090)
dsh-sandbox sync

# 4. 启动常驻沙箱（或执行 dsh-box 打开交互菜单）
dsh-sandbox start demo
```

### 串联 Caido 抓包与公网 SOCKS5 翻墙出站
- **一键安装并启用 Caido**：
  ```bash
  dsh-sandbox caido install   # 下载 caido-cli 并配置 systemd 常驻服务 (Proxy 18082 / UI 18083)
  dsh-sandbox caido enable    # 自动串联 mitmproxy -> Caido 并重载
  dsh-sandbox caido status    # 查看 Caido 状态、Web UI 地址与 SOCKS5 配置指引
  ```
- **加 SOCKS5 公网出站代理（翻墙）**：
  - **使用 Caido 时**：在 Caido Web UI -> `Settings -> Network -> Upstream Proxies -> SOCKS` 中添加 SOCKS5 代理，链路为 `沙箱 -> mitmproxy -> Caido -> SOCKS5 -> 公网`。
  - **不经 Caido 时**：在 `dsh-sandbox config edit` 中直接设置：
    ```bash
    DSH_MITM_UPSTREAM="socks5://192.168.123.201:1082"
    # 也支持带认证：socks5://user:pass@host:port
    ```
    执行 `dsh-sandbox sync` 后会自动拉起内置 HTTP-to-SOCKS5 桥接器（`docker/socks5_bridge.py`）并串联 `mitmproxy`。

---

## 常用命令

| 命令 | 说明 |
| :--- | :--- |
| `dsh-box` / `dsh-sandbox menu` | 交互式快捷菜单 |
| `dsh-sandbox -h` | 查看完整帮助（也支持 `dsh-sandbox <子命令> -h`） |
| `dsh-sandbox build [--version <ver>]` | 构建/重建 `dsh-sandbox:latest` 镜像（可指定 `dsh` 版本） |
| `dsh-sandbox setup-firewall` | 配置 `br-dshbox` -> 宿主机 `DSH_DOCKER_IN` / `DSH_DOCKER_IN6` 防火墙（重启持久化） |
| `dsh-sandbox config [show\|edit\|path]` | 查看或编辑 `~/.dsh-sandbox/sandbox.env`（自动脱敏展示密钥） |
| `dsh-sandbox caido <install\|enable\|disable\|start\|stop\|restart\|status>` | 一键安装/启停/串联 Caido 抓包服务与查看 SOCKS5 指引 |
| `dsh-sandbox sync` | 只读同步配置并重载 `mitmproxy` 与 `llm_gateway` 内存密钥 |
| `dsh-sandbox start <task> [--port N] [--fg] [-- cmd]` | 启动后台常驻沙箱（或前台执行自定义命令） |
| `dsh-sandbox shell\|exec <task> [-- cmd]` | 一键进入运行中沙箱的交互式终端（或执行单条命令） |
| `dsh-sandbox restart <task>` | 重启沙箱（保留固定端口、工作区列表、home 与会话） |
| `dsh-sandbox stop <task>` | 停止沙箱（保留数据与固定端口） |
| `dsh-sandbox delete [-f] <task>` | 彻底删除沙箱、释放端口并清空任务目录 |
| `dsh-sandbox auth [task\|normal]` | 查询正常 `dsh` 和运行中沙箱的 `?token=...` 认证链接 |
| `dsh-sandbox logs <task> [lines]` | 查看沙箱运行日志 |
| `dsh-sandbox status` | 查看代理、防火墙、工作区及外泄审计看板 |
| `dsh-sandbox stop-mitm` | 停止 `mitmproxy` 与 `llm_gateway` 并清空内存密钥 |
