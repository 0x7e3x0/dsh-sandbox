---
name: src-vuln-report
description: 把已发现的漏洞整理成可直接提交 SRC 的报告，做提交前复验、定级，并生成可上传的 PDF 附件。用户要求"写漏洞报告""按模板整理提交稿""这个能不能提交""会不会被驳回""帮我复验""把报告转成PDF"时使用。
---

# SRC 漏洞报告撰写

## 七条核心纪律

1. **先复验，再成文。** 旧结论会过期（产品修复、默认值变更、灰度差异）。成文前至少重跑一次确认漏洞仍成立。
2. **不夸大。** 每条危害指到实测证据；无法证实的假设写进「已实测否定的影响」并声明「不以其定级」。主动列否证远好于被复测人员问出来。
3. **做决定性对照实验，且对照必须「单侧成功」。** 详见下方《对照实验的可靠性判定》—— 没有有效对照的漏洞不可信。
4. **报告自包含。** 只拿 .md + 截图就能复现；不引用本地文件路径、外部 json、附件包。
5. **敏感值零落盘。** 密钥 / Seed / Cookie / Token 只写长度、算法、字符集、格式特征。
6. **每次都从干净状态重新取证。** 不在已被污染的现场上补丁式追加证据；现场异常就重建靶标重做。
7. **发现旧结论有误时，整篇重写而非打补丁。** 打补丁会留下互相矛盾的段落，评审一眼看穿；重写才能保证逻辑自洽。

## 对照实验的可靠性判定（高频翻车点）

**核心原则：一个对照只有在「A 成功」且「B 被拒」时才成立。**
双侧返回同一错误码 → **不是有效对照**，那个错误码可能来自业务条件、参数校验、资源状态，而非权限。

### 必做的四重检查

| # | 检查 | 目的 | 失败时的含义 |
|---|---|---|---|
| 1 | **A（属主）能成功吗？** | 确认接口本身可用 | A 也失败 → 现场异常，先修环境 |
| 2 | **B（攻击者）被拒吗？** | 确认存在校验 | B 也成功 → 找到漏洞 |
| 3 | **A 与 B 的错误码相同吗？** | 同码即对照组作废 | 同码 → 该错误码无关权限 |
| 4 | **用伪 ID 复测 A** | 区分「权限拒绝」与「对象不存在」 | A + 伪 ID 报同样的码 → 是「不存在」，不是「无权限」 |

### 反例（真实踩过）

```text
接口 X：
  A + 真实ID → 21004
  B + 真实ID → 21004      ← 双侧同码
  A + 伪ID   → 21004      ← A 用假 ID 也是这个码
```

**结论：`21004` 在这个接口上不代表「权限拒绝」，而是「资源查不到」。**
把它写成"B 被正确拒绝"是**错误结论**，必须从对照表中剔除或标注「不计入对照」。

### 报告里必须写清对照可信度

在对照表后加一段**可靠性声明**，列出哪些项是有效对照（A 成功 / B 被拒），
哪些项是「双侧同码、不计入定级依据」。这样评审无法用无效对照反驳你。

---

## 现场污染与重建

### 污染来源（都真实踩过）

| 污染方式 | 后果 |
|---|---|
| 在同一资源上连续调用 A 和 B 的写操作 | 无法区分是谁造成的变更 |
| 在实例 `Creating` / `Resizing` / `Restarting` 期间测试 | 所有操作被拒，误判为「权限正确」 |
| 被测资源已被自己删除 | 后续所有调用都返回「不存在」，误判为「被拒」 |
| 传了与当前值相同的参数（no-op） | 返回「修改失败」，误判为「权限拒绝」 |

### 处置

- **每次关键结论都要有「基线确认」**：先证明 A 自己能成功。
- **实例类资源要等 `State=Running`** 再测；`Creating`/`Resizing` 期间的数据一律作废。
- **no-op 陷阱**：修改类接口传入与当前相同的值，常返回「修改失败」而非成功。
  复现步骤必须写「传入与当前**不同**的值」，并在报告中显式提醒评审。
- **一个资源只做一件事**：测 B 越权用干净资源，测 A 正常行为用另一个，或每次测完立刻恢复。

---

## `rc=0` 的三种含义（必须读回才能定论）

同一个 `rc=0` 在不同接口可能意味着三件完全不同的事：

| 含义 | 判定方法 | 是否算漏洞 |
|---|---|---|
| **真实执行成功** | 读回确认有变化 | ✅ 可能是漏洞 |
| **no-op**（新值=旧值）| 传入不同值再试 | ❌ 不算，需换值重测 |
| **静默假成功**（不校验也不执行）| 读回确认无变化 | ❌ **不算问题** |

**核心：`rc` 只是信号，读回才是事实。**

### 静默假成功为什么不算问题

接口对任意输入（他人资源 ID、不存在的 ID、空串）都返回 `rc=0` 但什么都不做 ——
**不构成越权、不构成数据破坏，属实现质量问题，不是安全缺陷。**

处置：
- ❌ 不单独立报
- ❌ **不写进修复建议**（占篇幅且降低报告质量）
- ✅ 只在内部台账记一句「这个接口不能靠返回码判断」
- ✅ 把它当作测试方法提醒：关键结论必须「写后读回」

### 识别静默假成功的三步

1. 用**真实 ID** 调用 → 记录 `rc`
2. 用**完全伪造的 ID** 调用 → 若同样 `rc=0`，说明不校验存在性
3. **读回确认**目标对象是否真的改变 → 无变化即为假成功

---

## 8 段式模板

标题格式：`# {产品}-{漏洞名称}`

```markdown
# {产品}-{漏洞名称}
> 报告编号 / 提交日期

## 摘要
（2-3 句：资产 + 漏洞 + 攻击者能实现什么）

## 一、漏洞标题
（简洁，点明漏洞类型 + 资产）

## 二、漏洞简介
（1-2 句）

## 三、漏洞类型与危害等级
| 项 | 内容 |
| 漏洞类型 | CWE-xxx |
| 危害等级 | 中危 / 高危（如实，不拔高）|
| 影响资产 | 完整 URL |
| 认证要求 | 无需认证 / 需登录态 |

## 四、前置条件
（账号、环境、工具；关键约束如「必须用原始 TCP，HTTP 库会自动规范化」）

## 五、详细复现步骤
### 步骤 1：构造请求
### 步骤 2：发送并读取响应（完整脚本 + 执行结果截图）
### 步骤 3：观察返回结果
### 步骤 4：决定性对照实验
### 步骤 5：验证影响范围
### 步骤 6：验证其他变体
### 步骤 7：稳定性复验（N/N）

## 六、漏洞证明
证明 1：完整请求包
证明 2：完整响应包（关键响应头）
证明 3：请求-响应配对对照表

## 七、漏洞影响描述
### 已实测确认的影响（逐条具体化，不写"危害很大"）
### 已实测否定的影响（列表，写明"不以其定级"）
### 真实风险定位

## 八、修复建议
（可落地配置 / 代码，不写"加强安全检测"这类空话）

## 九、提交前自检
（资产范围 / 完整复现 / 包完整 / 影响不夸大 / 无脏数据 / 无敏感值）

## 十、证据与时间线
（自包含声明 + 证据清单表，每项标注内联在正文哪一节）
```

## 证据自包含化

写完后必查：

```bash
# 外部文件引用必须为 0
grep -nE '\`[^\`]*\.(json|zip|py|txt)\`|recon2/|reports/' report.md

# 敏感值必须为 0
grep -nE 'sk-live|P@ssw0rd|eyJhbGci|[A-Z2-7]{32}' report.md
```

外部 json 内容内联成正文表格（证据清单 E1..En + 每项标注内联在 §几 + 原始数据汇总表）。

### ⚠️ 打包时必须动态收集被引用的证据文件（真实踩坑）

**事故**：报告正文引用 40 个 `recon2/*.json` 证据文件，但打包脚本的文件清单是**手写 glob**
（`'recon2/r2[6-9]*.json'` 只覆盖 r260-r299），导致 **19 个被引用的文件没进 zip**。

**后果**：审核方打开 zip 找不到证据 → 怀疑报告数据是编的。

**修复**：打包时**正则扫描所有报告正文**，把引用到的文件全部纳入：

```python
_REF_RE = re.compile(r'(recon2/[\w./-]+\.json)')

def referenced_evidence():
    refs = set()
    for f in glob.glob(os.path.join(ROOT, 'reports', 'USRC-2026-*.md')):
        text = open(f, encoding='utf-8', errors='replace').read()
        for m in _REF_RE.finditer(text):
            rel = m.group(1)
            if os.path.exists(os.path.join(ROOT, rel)):
                refs.add(rel)
    return sorted(refs)
```

**交付前必查**：

```python
z = zipfile.ZipFile('xxx.zip')
inzip = {n for n in z.namelist()}
refs = set()
for f in glob.glob('reports/USRC-2026-*.md'):
    s = open(f, encoding='utf-8').read()
    refs |= set(re.findall(r'(recon2/[\w./-]+\.json)', s))
missing = refs - inzip
assert not missing, f'缺失证据文件: {missing}'
```

**核心原则**：**打包清单不能手写**。报告越长、轮次越多，手写清单必然漏。

### ⚠️ 报告内计数必须程序化核对（另一个真实踩坑）

**事故两次**：
1. 对照表只有 12 行，但「可靠性说明」引用了第 13/14/15 项（**行不存在**）
2. 表格有 10 个 ✅，但说明写「9 项有效对照」（**漏了 1 项**）

**根因**：修改表格后没有回头同步说明文字；或替换锚点不存在导致**静默失败**。

**交付前必查**：

```python
import re
s = open('report.md', encoding='utf-8').read()
# 1) 表格行数 vs 声明数字
m = re.search(r'（同族 (\d+) 个接口', s)
declared = int(m.group(1))
tbl = s[s.find('### 证明 3'):s.find('### 证明 3b')]
rows = len(re.findall(r'^\| \*?\*?\d+[ab]? \*?\*?\|', tbl, re.M))
assert declared == rows, f'声明 {declared} vs 实有 {rows}'
# 2) ✅ 标记数 vs 声明有效对照数
eff = len(re.findall('✅', tbl))
```

**核心原则**：**数字一致性不能靠人眼**。改了表格必须重新数，最好用脚本。

截图要求：
- 真实运行脚本并截图（终端窗口样式，含命令 + 输出）
- 截图放对应步骤下方，同目录相对引用（evidence-xxx.png）
- 提交时 .md + 截图一起交付

## PDF 生成（附件提交用）

SRC 平台通常要求附件 PDF。核心要求：**简洁明了，只要结构清晰，不要花哨样式**。过度设计（彩色标题条、灰底卡片、大圆角）会被明确要求返工。

### 剥离版 PDF（提交用）

> **PDF 与 markdown 内容可以不一致**：提交用的 PDF 应**剥掉 `## 九、提交前自检` 与 `## 十、证据与时间线` 两节**，因为这两节是给内部自检用的，不面向审核方。markdown 源文件**保留全部内容不做删改**。生成方式：读取 md 后在内存中按二级标题切掉这两节，再转 HTML→PDF。

要点：
- **源文件零改动**：剥离只发生在内存/临时文件里，绝不写回 `.md`。生成前后用 `md5sum` 对比确认源文件未变。
- 剥离范围：从 `## 九、提交前自检`（或 `## 十、证据与时间线`）标题行起，到下一个不匹配的 `## ` 二级标题（通常是 `## 附：测试环境与清理声明`）或 `# ` 一级标题为止。
- `## 附：测试环境与清理声明` **要保留**——资质声明对审核方有用，只砍自检与时间线两节。
- 剥离后清理可能残留的孤立 `---`（若其后没有有效内容或又是一个 `---`）。
- 生成脚本内置断言：剥完必须不含「提交前自检」「证据与时间线」，且**必须仍含 `八、修复建议`**（防止误砍前面的章节）。

```python
import re

STRIP_TITLES = ('九、提交前自检', '十、证据与时间线')

def strip_sections(md, titles=STRIP_TITLES):
    """只在内存里剥掉内部自检两节，返回 (new_md, removed_titles)。"""
    lines = md.split('\n')
    out, skip, removed = [], False, []
    for ln in lines:
        # 命中目标二级标题 → 进入跳过模式
        if ln.startswith('## ') and any(t in ln for t in titles):
            skip = True
            removed.append(ln.strip())
            continue
        # 命中其它二级标题 → 退出跳过模式
        if skip and ln.startswith('## ') and not any(t in ln for t in titles):
            skip = False
        # 命中更大的标题也退出
        if skip and ln.startswith('# '):
            skip = False
        if not skip:
            out.append(ln)
    # 清理剥离后可能残留的孤立分隔符
    cleaned = []
    for i, ln in enumerate(out):
        if ln.strip() == '---':
            nxt = next((x for x in out[i + 1:] if x.strip()), None)
            if nxt is None or nxt.strip() == '---':
                continue
        cleaned.append(ln)
    return '\n'.join(cleaned), removed


md = open(md_path, encoding='utf-8').read()
stripped, removed = strip_sections(md)
assert '提交前自检' not in stripped, 'strip failed: 提交前自检 仍在'
assert '证据与时间线' not in stripped, 'strip failed: 证据与时间线 仍在'
assert '修复建议' in stripped, 'strip over-removed: 修复建议 被误砍'
body = markdown.markdown(stripped, extensions=['tables','fenced_code','sane_lists'])
```

成品模板见 `/tmp/gh_pdf_strip.py`（在原 `gh_pdf.py` 的 `md` 读取之后、`markdown.markdown()` 之前插入剥离逻辑），命令：

```bash
python3 /tmp/gh_pdf_strip.py reports/USRC-2026-0050.md reports/USRC-2026-0050.pdf
# → 1067KB / 9页  [stripped: ## 九、提交前自检, ## 十、证据与时间线]
```

剥离后必核（用 `pdftotext` 回读 PDF 正文，不靠脚本自报）：

```bash
for n in 50 51 52 53 54 55 56; do
  f=reports/USRC-2026-00$n
  pdftotext -layout $f.pdf /tmp/c_$n.txt
  echo "$n 自检=$(grep -c 提交前自检 /tmp/c_$n.txt)" \
       "时间线=$(grep -c 证据与时间线 /tmp/c_$n.txt)" \
       "修复建议=$(grep -c 修复建议 /tmp/c_$n.txt)" \
       "旧=$(pdfinfo $f.pdf|awk '/^Pages/{print $2}')"
done
```

| 判据 | 期望 |
|---|---|
| `提交前自检` 出现次数 | **0** |
| `证据与时间线` 出现次数 | **0** |
| `修复建议` 出现次数 | **≥1**（证明只砍了最后两节）|
| 页数 | **必须比剥离前减少** |
| `reports/*.md` md5 | **与生成前完全一致** |

实测（2026-11-19，7 份）：0050 10→9、0051 10→7、0052 10→9、0053 12→11、0054 7→6、0055 8→7、0056 9→8，每份减少 1–3 页，全部不含两节、均含「八、修复建议」。

### 转换器选型（实测结论）

| 方案 | 结果 |
|---|---|
| `soffice --convert-to pdf` + base64 内嵌图 | ❌ **处理 >90KB HTML 时超时（>200s），静默无输出** |
| `soffice` + 本地图片相对路径 | ❌ 产出不稳定，exit code 异常 |
| **`google-chrome --headless --print-to-pdf`** | ✅ **10 秒完成，保真度高** |

**结论：优先用 Chrome headless，不要用 LibreOffice 转 HTML。**

```bash
google-chrome --headless --disable-gpu --no-sandbox \
  --print-to-pdf=out.pdf \
  --no-pdf-header-footer \
  file:///abs/path/to/doc.html
```

要点：
- HTML 路径必须是**绝对路径 + `file://` 前缀**
- `--no-pdf-header-footer` 去掉 Chrome 默认页眉页脚（URL、日期、页码）
- 图片复制到 HTML 同目录用相对路径，**不要 base64 内嵌**（会让转换器超时）

### 完整管线

```python
import markdown, subprocess, os, re, shutil

CSS = '''@page { size: A4; margin: 18mm 16mm; }
body { font-family: -apple-system,"Segoe UI","Droid Sans Fallback",Helvetica,Arial,sans-serif;
       font-size:10pt; line-height:1.6; color:#1f2328; }
h1 { font-size:17pt; font-weight:600; padding-bottom:6pt;
     border-bottom:1px solid #d1d9e0; margin:0 0 12pt 0; }
h2 { font-size:13pt; font-weight:600; padding-bottom:5pt;
     border-bottom:1px solid #d1d9e0; margin:20pt 0 12pt 0; }
h3 { font-size:11pt; font-weight:600; margin:16pt 0 8pt 0; }
p { margin:0 0 10pt 0; }
table { border-collapse:collapse; width:100%; margin:0 0 12pt 0; font-size:9.5pt; }
th,td { border:1px solid #d1d9e0; padding:4pt 8pt; }
th { font-weight:600; background-color:#f6f8fa; }
code { font-family:ui-monospace,"DejaVu Sans Mono",monospace; font-size:9pt;
       padding:0.2em 0.4em; background-color:#eff1f3; border-radius:3px; }
pre { background-color:#f6f8fa; border-radius:4px; padding:10pt 12pt;
      font-size:8.8pt; line-height:1.45; white-space:pre-wrap; word-wrap:break-word; }
pre code { background:transparent; padding:0; }
blockquote { margin:0 0 12pt 0; padding:0 10pt; color:#59636e;
             border-left:3px solid #d1d9e0; }
img { max-width:100%; display:block; margin:10pt auto; }'''

def md_to_pdf(md_path, pdf_path):
    md = open(md_path, encoding='utf-8').read()
    body = markdown.markdown(md, extensions=['tables','fenced_code','sane_lists'])
    html = ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            f'<style>{CSS}</style></head><body>{body}</body></html>')
    os.makedirs('/tmp/ghconv', exist_ok=True)
    h = '/tmp/ghconv/doc.html'
    open(h,'w',encoding='utf-8').write(html)
    out = '/tmp/ghconv/doc.pdf'
    if os.path.exists(out): os.remove(out)
    subprocess.run(['google-chrome','--headless','--disable-gpu','--no-sandbox',
                    f'--print-to-pdf={out}','--no-pdf-header-footer','file://'+h],
                   capture_output=True, timeout=180)
    shutil.copy(out, pdf_path)
    d = open(pdf_path,'rb').read()
    pages = len(re.findall(rb'/Type\s*/Page[^s]', d))
    return f'{os.path.getsize(pdf_path)//1024}KB / {pages}页'
```

### CSS 规范（GitHub markdown 风格）

采用 `github-markdown-css` 核心视觉，**不用彩色**：

| 元素 | 规范 |
|---|---|
| 字体栈 | `-apple-system, "Segoe UI", "Droid Sans Fallback", Helvetica, Arial` |
| 正文色 | `#1f2328`（GitHub 主文本色）|
| h1 | 17pt + **1px `#d1d9e0` 下边框**（GitHub 标志性分隔线）|
| h2 | 13pt + 同款下边框 |
| 表格 | 1px `#d1d9e0` 边框，表头 `#f6f8fa` 灰底 |
| 行内代码 | `#eff1f3` 底 + 3px 圆角 |
| 代码块 | `#f6f8fa` 底 + 4px 圆角 + 12pt 内距 + `white-space:pre-wrap` |
| 引用块 | 3px `#d1d9e0` 左边线，文字 `#59636e` |
| 链接色 | `#0969da` |
| 页边距 | `@page { size:A4; margin:18mm 16mm; }` |

**不要**：彩色标题条、渐变色、阴影、大圆角卡片、emoji 装饰。

### 转换后必验三条

```bash
# 1) 页数 + 图片数
python3 -c "
import re
d=open('out.pdf','rb').read()
print('页数:', len(re.findall(rb'/Type\s*/Page[^s]', d)))
print('图片:', len(re.findall(rb'/Subtype\s*/Image', d)))"

# 2) 文本可提取性（防止图片化死文档）
pdftotext -layout out.pdf - | head -15

# 3) 中文字体是否嵌入
python3 -c "
import re
d=open('out.pdf','rb').read()
print([f.decode() for f in set(re.findall(rb'/BaseFont\s*/([A-Za-z0-9+\-]+)', d))][:6])"
```

必须全过：
- 页数合理（长篇 10-16 页，短报 2-8 页）
- **`pdftotext` 能提取中文正文**（图片化 PDF 提取为空 → 平台无法检索，评审体验差）
- 字体含 `DroidSansFallback`（中文已嵌入，换设备不乱码）

### 常见故障与处置

| 现象 | 原因 | 处置 |
|---|---|---|
| soffice 报"成功"但无输出文件 | 大 HTML（base64 图）静默失败 | 换 Chrome headless |
| soffice 超时/挂起 | 残留进程占锁 | `pkill -9 soffice` + 清 `/tmp/.~lock*` |
| HTML 文件名以 `_` 开头 | soffice 输出命名异常 | 用普通文件名 |
| Chrome 报 no PDF header | 缺 `--no-pdf-header-footer` | 加该参数 |
| PDF 中文变方块 | 缺中文字体 | 装 `fonts-droid-fallback` 或字体栈加 `"Droid Sans Fallback"` |
| 图片未嵌入 | 用了 base64 且转换器不支持 | 图片复制到 HTML 同目录用相对路径 |

### 批量转换

```bash
for f in 0026 0035 0033 0005 0017 0022 0001; do
  python3 gh_pdf.py reports/USRC-2026-$f.md submit/USRC-2026-$f.pdf
done
```

实测输出（8 份）：16 页/509KB（最长）、2 页/135KB（最短），全部文本可提取、中文字体嵌入。

## 定级参考

| 等级 | 判据 |
|---|---|
| 高危 | RCE、SQLi、任意文件上传、可接管账号、**跨租户写入破坏数据完整性** |
| 中危 | 越权（只读）、验证码绕过、未授权访问、**可绕过 WAF/访问控制的协议层缺陷** |
| 低危 | 目录遍历、备份文件、phpinfo、敏感路径泄露 |
| Info | Banner 泄露、前端源码、无用测试页 |

降级因素要写清（如「需客户端误配 + 需网络路径位置」「需先获得目标资源 ID」）。

**跨租户读 → 中危；跨租户写 → 高危**（前提是写产生了真实、可验证的副作用）。

## 撤回 / 暂缓判定

| 情况 | 处理 |
|---|---|
| 复验不可复现（如未登录态与报告描述不符）| 标注「待确认」，不提交 |
| 官方已修复（页面公告 / 接口下线 / 默认值变更）| 撤回，归档 reports_withdrawn/，删 submit 文档 |
| 前提不成立（如以为被墙实际本就开放）| 立即撤回，写清原因 |
| 攻击链后半段失效（种子接口还在但消费接口下线）| 撤回或降 Info |
| **对照组被判定无效（双侧同码）** | **重新设计对照；拿不到有效对照则降级或撤回** |

撤回后必须同步：本地报告目录、submit 目录、交付包 zip、OpenViking 汇总笔记。

## 常见踩坑（直接对应驳回）

1. 步骤省略，默认复测人员懂你的思路 → 分步骤，每步一件事
2. 截图无 URL / 无关键标注 → 截图带地址栏，圈出关键
3. 只贴数据包无文字说明 → 指出哪一行是关键点
4. 证据顺序混乱 → 严格按复现顺序
5. **夸大危害**（最常见驳回原因）→ 列否证表，主动声明「不以其定级」
6. 测试产生脏数据未清理 → 报告里写清理声明
7. 资产不在 SRC 范围 → 提交前先核对范围
8. **把双侧同码当对照**（隐蔽但致命）→ 必须做「A 成功 + B 被拒」四重检查
9. **no-op 误判为权限拒绝** → 修改类接口必须传与当前不同的值
10. **在被污染的现场上打补丁** → 重建靶标，整篇重写

## 交付物布局

```
submit/
├── USRC-xxxx-{漏洞名}.md      # 自包含定稿
├── USRC-xxxx-{漏洞名}.pdf     # 附件（GitHub 风格，含截图）
└── evidence-{name}.png        # 执行结果截图
reports/                       # 原始报告
reports_withdrawn/             # 撤回归档
recon2/                        # 证据 json + 台账
```

## 本 skill 的边界

本 skill 只讲**报告怎么组织、证据怎么自包含、PDF 怎么生成、什么时候该撤回**。

具体漏洞类型的复现方法（请求走私、SSRF、越权等）不作为本 skill 内容——那些属于漏洞知识本身，应放在各自的 PoC 记录或项目笔记中，避免 skill 膨胀成漏洞百科。
