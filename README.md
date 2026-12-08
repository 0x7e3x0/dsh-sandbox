# `dsh` 安全测试沙箱工具集 (`bubblewrap` + `mitmproxy`)

一套运行在 **Debian (PVE 4C8G VM)** 上的零侵入 `dsh` 安全测试沙箱工具集，用于隔离安全测试过程中的文件系统、进程、会话历史和模型 API Key。

## 核心特性

1. **零侵入日常环境**：只读同步 `~/.dsh` 到 `~/.dsh-sandbox/base.dsh`，**绝不修改原 `~/.dsh` 里的任何文件**。
2. **保留插件、会话不残留**：
   - 自动跳过 `sessions`、`memory`、`history`、`chats`、`logs`、`cache`、`*.sqlite*` 等目录与文件（可通过 `DSH_EXTRA_SKIP_DIRS` 扩展）。
   - 每次启动沙箱从 `base.dsh` 克隆临时可写目录 `/tmp/dsh-ephemeral-<task_id>-XXXXXX` 挂载到沙箱内 `$HOME/.dsh`，退出时通过 `trap` 自动销毁，杜绝会话残留和 Prompt Injection 持久化投毒。
3. **多开与 Workspace 持久落盘**：
   - 按 `<task_id>` 隔离运行，支持同时多开多个互不干扰的沙箱。
   - `/workspace` 持久化在 `~/.dsh-sandbox/runs/<task_id>/workspace`，各沙箱彼此不可见。
4. **API Key 零落盘与防套话外泄**：
   - 沙箱内配置文件与环境变量中的 API Key 全部替换为 `sk-sandbox-<task_id>`。
   - 真实 Key 通过内核匿名管道（FD 3）直接送入沙箱外 `mitmdump` 进程内存，加载后立即擦除环境变量，**绝不落盘**。
   - 仅对**模型域名白名单**（常见官方域名 + `~/.dsh` 中提取的 `base_url`/`endpoint` + `DSH_EXTRA_ALLOWED_HOSTS`）透明替换 Header 与 Query 中的占位符。
   - 向非白名单域名发送占位符时，代理直接剥离对应 Header/Query 并记录 `[ALERT]` 审计日志；上游响应体若意外回显真实 Key，自动脱敏为 `[REDACTED_BY_SANDBOX_PROXY]`。
5. **4C8G 资源防护与状态看板**：
   - 优先通过 `systemd-run --user --scope` 限制单沙箱资源（默认 `MemoryMax=1536M`、`CPUQuota=150%`、`TasksMax=128`），不可用时自动平滑降级直接执行 `bwrap`。
   - 记录 `state/mitm.json`、`state/mitm.pid`、`state/runs.jsonl` 与 `logs/mitm-audit.jsonl`。

---

## 一、Debian 依赖安装

```bash
sudo apt-get update
# Debian 12 (bookworm) 可直接 apt 安装 mitmproxy：
sudo apt-get install -y bubblewrap mitmproxy python3 python3-yaml ca-certificates

# Debian 13 (trixie) 官方源不含 mitmproxy，建议通过 pipx 独立安装：
sudo apt-get install -y bubblewrap python3 python3-yaml ca-certificates pipx
pipx install mitmproxy
pipx ensurepath
```

> **提示（4C8G `systemd-run --user --scope` 支持）**：
> 若通过 SSH 登录后希望 `systemd-run --user --scope` 生效，建议确认当前用户已启用 user systemd 会话：
> ```bash
> sudo loginctl enable-linger "$USER"
> ```
> 若环境不支持 user cgroup，`dsh-sandbox.sh` 会自动降级直接运行 `bwrap`，不影响使用。

赋予脚本可执行权限：

```bash
chmod +x dsh-sandbox/dsh-sandbox.sh dsh-sandbox/sanitize_dsh.py dsh-sandbox/inject_key.py
```

---

## 二、Shell 启动快速选择菜单接入

生成并追加到 `~/.bashrc`（或 `~/.zshrc`）：

```bash
# 查看将要追加的 Hook 内容（自带 DSH_IN_SANDBOX 与 DSH_MENU_SHOWN 防递归守卫）
./dsh-sandbox/dsh-sandbox.sh shell-hook

# 追加到 ~/.bashrc
./dsh-sandbox/dsh-sandbox.sh shell-hook >> ~/.bashrc

# 或追加到 ~/.zshrc
./dsh-sandbox/dsh-sandbox.sh shell-hook >> ~/.zshrc
```

下次打开交互式终端时，将出现快捷菜单：
- `[1]` 正常模式（直接回车默认进入当前 Shell）
- `[2]` 启动新安全测试沙箱
- `[3]` 复用已有 workspace 续测
- `[4]` 重新同步插件并刷新 mitmproxy 密钥
- `[5]` 查看状态看板与外泄审计
- `[6]` 停止 mitmproxy 清空内存 Key

---

## 三、日常命令与多开用法

```bash
# 1. 首次同步 ~/.dsh -> base.dsh 并启动 mitmproxy（内存加载真实 Key）
./dsh-sandbox/dsh-sandbox.sh sync

# 2. 启动新沙箱（自动生成 task_id，例如 task-20261208-203500）
./dsh-sandbox/dsh-sandbox.sh start

# 3. 多开互不干扰的测试任务（在不同终端/tmux 窗口执行）
./dsh-sandbox/dsh-sandbox.sh start target-api-a
./dsh-sandbox/dsh-sandbox.sh start target-web-b

# 4. 续测已有任务（复用 ~/.dsh-sandbox/runs/target-api-a/workspace，但 .dsh 仍是全新干净副本）
./dsh-sandbox/dsh-sandbox.sh start target-api-a

# 5. 在沙箱内运行自定义命令（如进入 bash 调试代理与证书）
./dsh-sandbox/dsh-sandbox.sh start debug-env -- /bin/bash -i

# 6. 查看状态看板、已保存 workspace 与 [ALERT]/[REDACT] 审计记录
./dsh-sandbox/dsh-sandbox.sh status

# 7. 测试结束后停止 mitmproxy，清空内存中的真实 Key
./dsh-sandbox/dsh-sandbox.sh stop-mitm
```

### 常用环境变量覆盖

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DSH_EXTRA_SKIP_DIRS` | 空 | 同步时额外跳过的目录名（逗号或冒号分隔，如 `notes,scratch`） |
| `DSH_EXTRA_ALLOWED_HOSTS` | 空 | 额外放行的模型 API 域名（支持 `*.example.com`） |
| `DSH_MITM_PORT` | `18080` | `mitmdump` 监听端口 |
| `DSH_WEB_HOST` | `127.0.0.1` | 沙箱内 `dsh web` 绑定地址（远程浏览器直连可设为 `192.168.123.233`） |
| `DSH_PORT_START` / `DSH_PORT_END` | `19100` / `19199` | 沙箱固化端口段，每个 `task_id` 首次分配后持久化到 `runs/<task_id>/port`，续测始终复用同一端口 |
| `DSH_WEB_PORT` | 空 | 手动指定并固化某任务的端口（等同 `start <task_id> --port <N>`） |
| `DSH_MEM_MAX` | `1536M` | 单沙箱内存上限 |
| `DSH_CPU_QUOTA` | `150%` | 单沙箱 CPU 配额 |
| `DSH_TASKS_MAX` | `128` | 单沙箱最大进程/线程数 |

---

## 四、默认强制加固：`iptables -m owner --uid-owner` 强制流量过代理

`dsh-sandbox.sh` 默认开启 **Fail-Closed 强制代理防火墙**（`DSH_ENFORCE_IPTABLES=1`）：沙箱进程以独立低权用户 `dshbox` 运行，`mitmproxy` 继续以日常用户运行在 `127.0.0.1:18080`。一键初始化并持久化开机生效：

```bash
./dsh-sandbox/dsh-sandbox.sh setup-firewall
```

该命令会自动完成：
1. 创建无登录权限的专用低权用户 `dshbox`。
2. 写入 `/usr/local/sbin/dsh-sandbox-firewall` 与开机自启服务 `dsh-sandbox-firewall.service`，为 `dshbox` 启用 IPv4 + IPv6 强制出站隔离（`DSH_SANDBOX_OUT` 链）：
   - 仅放行发往 `127.0.0.1:18080` 的 TCP 连接与 `ESTABLISHED,RELATED` 回包（保证浏览器可正常访问沙箱 `dsh web` 的 `19100–19199` 端口）。
   - **REJECT 其余所有 IPv4/IPv6 直连出站流量**（含忽略 `HTTP_PROXY` 的直连 80/443/DNS/UDP/ICMP）。
3. 配置最小化 `/etc/sudoers.d/dsh-sandbox` 与只读/穿越 ACL（不暴露 `~/.ssh` 或 `~/.dsh/.credentials.yaml`）。
4. 每次 `start` 前自动校验 `iptables` 规则存活，规则缺失时拒绝启动（Fail-Closed）。

手动规则参考与排查命令：

```bash
# 假设 mitmproxy 由日常用户 raoul 运行在 127.0.0.1:18080，
# 沙箱进程以专用低权用户 dshbox 运行（替换为你实际的沙箱 UID/用户名）：
SANDBOX_USER="dshbox"
MITM_PORT="18080"

# 1. 允许沙箱用户访问本地 mitmproxy 端口
sudo iptables -A OUTPUT -m owner --uid-owner "$SANDBOX_USER" -d 127.0.0.1/32 -p tcp --dport "$MITM_PORT" -j ACCEPT

# 2. 允许已建立连接的回包
sudo iptables -A OUTPUT -m owner --uid-owner "$SANDBOX_USER" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 3. 拒绝该用户一切其他直连出站流量（含直连 80/443/DNS/UDP，强制只能走正向代理）
sudo iptables -A OUTPUT -m owner --uid-owner "$SANDBOX_USER" -j REJECT --reject-with icmp-port-unreachable
```

如需查看或回滚规则：

```bash
sudo iptables -L OUTPUT -n -v --line-numbers
# 按行号删除（示例）
# sudo iptables -D OUTPUT <line_number>
```

> **注意**：不要对运行 `mitmdump` 本身的 UID（例如 `raoul`）应用上述 `REJECT` 规则，否则 `mitmdump` 自身也无法访问公网模型 API。必须让 `mitmdump` 与沙箱进程分属不同 UID 时再启用 `iptables -m owner` 强制拦截。
