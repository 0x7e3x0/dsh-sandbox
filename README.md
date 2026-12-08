# dsh-sandbox (Docker + mitmproxy)

面向 Debian（4C8G）环境的 `dsh` 安全测试强隔离沙箱方案，基于 **Docker（独立 RootFS + `--internal` 无外网 NetNS）** + **宿主机 `mitmproxy` 内存级 Key 注入与防外泄审计**。

## 核心安全特性

1. **完全独立的 RootFS（零宿主机文件挂载）**
   - 自包含镜像 `dsh-sandbox:latest`（[Dockerfile](./Dockerfile)）：内置 `Node 22`、`Chromium`（`--no-sandbox` 封装 + NSS DB 自动信任 mitmproxy CA）、`@deepseek-ai/dsh@0.2.3-alpha.4` 及核心 Web 插件（`dsh-ego-browser`、`dsh-context`、`dsh-cost-meter`、`dshmarket`、`dsh-skills-manager`）。
   - 容器以非 root 用户 `node`（UID 1000）+ `--cap-drop=ALL` + `--security-opt no-new-privileges:true` 运行；宿主机 `/home/<user>`、`~/.dsh`、`~/.local`、`~/.ssh` 物理上完全不可见。
2. **内核级网络隔离（Fail-Closed）**
   - 专用 Docker 网桥 `dsh-sandbox-internal`（`br-dshbox`，`172.30.200.0/24`，`--internal` + `enable_icc=false`）：无默认路由，容器**无法直连外网、局域网或其他沙箱容器**。
   - 宿主机 `DSH_DOCKER_IN` 防火墙链（持久化于 `dsh-sandbox-firewall.service`）：从 `br-dshbox` 到宿主机**仅放行 `172.30.200.1:18080`（`mitmproxy`）**，其余宿主机端口（SSH、数据库、正常 `dsh` 等）全部 `DROP`。
   - 宿主机 [docker/tcp_forwarder.py](./docker/tcp_forwarder.py) 将局域网固定端口（`19100-19199`）转发到容器内 `dsh web`。
3. **API Key 零落盘内存注入 & 域名+端口白名单**
   - `sanitize_dsh.py` 只读脱敏配置并通过匿名内核管道（FD 3）将真实 Key 注入宿主机 `mitmproxy` 内存（从不落盘或进入容器环境）。
   - 容器内只有占位符 `sk-sandbox-<task_id>`；`inject_key.py` 仅在请求精确匹配白名单 `host:port`（如 `192.168.123.201:3000`）时在内存中替换为真实 Key；外发到非白名单域名直接剥离并记录 `[ALERT]` 审计日志；响应体回显真实 Key 自动 `[REDACTED]`。
   - 默认不继承宿主机模型配置与密钥（`DSH_INHERIT_MODELS=0`），支持 `new-api` 独立转发与串联上游抓包工具（如 Caido）。
4. **按任务独立持久化与一键销毁**
   - 每个任务拥有固化端口（`runs/<task_id>/port`）、独立 `/workspace`（`runs/<task_id>/workspace`）和独立容器 `$HOME` / `sessions` / `storages`（`runs/<task_id>/home`、`runs/<task_id>/sessions`）。
   - `stop` / `restart` 保留固定端口、工作区列表与对话历史；`delete` 彻底销毁容器、释放端口并清空任务目录。

---

## 目录结构

```text
dsh-sandbox/
├── Dockerfile                    # 自包含 dsh + Chromium + 核心插件镜像
├── docker/
│   ├── entrypoint.sh             # 容器入口：初始化配置、导入 mitmproxy CA 到 Chromium NSS DB、启动 dsh web
│   ├── profile-web-package.json  # 镜像内置 Web 插件清单
│   └── tcp_forwarder.py          # 零依赖 asyncio TCP 转发器（LAN -> --internal 容器）
├── dsh-sandbox.sh                # 主控脚本（build / sync / start / stop / restart / delete / auth / status / menu）
├── sanitize_dsh.py               # 只读脱敏与配置生成（输出 JSON 到内存管道）
├── inject_key.py                 # mitmproxy 插件：白名单 Key 注入、外泄阻断、响应脱敏
└── README.md
```

---

## 快速上手

```bash
# 1. 构建沙箱镜像（首次或升级 dsh/插件时执行）
./dsh-sandbox.sh build

# 2. 配置宿主机 Docker 网桥防火墙（一次性，重启持久化）
./dsh-sandbox.sh setup-firewall

# 3. 编辑统一配置 ~/.dsh-sandbox/sandbox.env（填入 NEW_API_API_KEY 等）
./dsh-sandbox.sh config edit

# 4. 同步配置并启动 mitmproxy（监听 172.30.200.1:18080）
./dsh-sandbox.sh sync

# 5. 启动一个常驻沙箱任务（后台运行，断开 SSH 不中断）
./dsh-sandbox.sh start ucloud

# 或打开交互式菜单
./dsh-sandbox.sh menu
```

## 常用命令

| 命令 | 说明 |
| :--- | :--- |
| `dsh-sandbox menu` | 交互式快捷菜单 |
| `dsh-sandbox build` | 构建/重建 `dsh-sandbox:latest` 镜像 |
| `dsh-sandbox setup-firewall` | 配置 `br-dshbox` -> 宿主机 `DSH_DOCKER_IN` 防火墙（重启持久化） |
| `dsh-sandbox config [show\|edit\|path]` | 查看或编辑 `~/.dsh-sandbox/sandbox.env`（自动脱敏展示密钥） |
| `dsh-sandbox sync` | 只读同步配置并重载 `mitmproxy` 内存密钥 |
| `dsh-sandbox start <task> [--port N] [--fg] [-- cmd]` | 启动后台常驻沙箱（或前台执行自定义命令） |
| `dsh-sandbox restart <task>` | 重启沙箱（保留固定端口、工作区列表与会话） |
| `dsh-sandbox stop <task>` | 停止沙箱（保留数据与固定端口） |
| `dsh-sandbox delete [-f] <task>` | 彻底删除沙箱、释放端口并清空任务目录 |
| `dsh-sandbox auth [task\|normal]` | 查询正常 `dsh` 和运行中沙箱的 `?token=...` 认证链接 |
| `dsh-sandbox logs <task> [lines]` | 查看沙箱运行日志 |
| `dsh-sandbox status` | 查看代理、防火墙、工作区及外泄审计看板 |
| `dsh-sandbox stop-mitm` | 停止 `mitmproxy` 并清空内存密钥 |
