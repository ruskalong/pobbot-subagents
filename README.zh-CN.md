<p align="center">
  <img src="./docs/assets/subagents-hero.png" alt="PobBot Subagents — 简单的原子，规模本身就是智能。75 个正交 AI 子智能体与 41 个可执行技能，内置零依赖 Git 风格三方同步协议。" width="100%" />
</p>

<p align="center">
  <a href="./README.md">English</a> | <strong>简体中文</strong>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com">官网</a>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com/subagents/">子智能体目录</a>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com/docs/">文档</a>
  &nbsp;&middot;&nbsp;
  <a href="./CHANGELOG.md">更新日志</a>
  &nbsp;&middot;&nbsp;
  <a href="#ai-智能体强制执行协议">智能体协议</a>
  &nbsp;&middot;&nbsp;
  <a href="./llms.txt">llms.txt</a>
  &nbsp;&middot;&nbsp;
  <a href="./LICENSE">MIT</a>
</p>

---

**PobBot Subagents**（[`ruskalong/pobbot-subagents`](https://github.com/ruskalong/pobbot-subagents)；历史兼容别名：`pobbot-atoms`）是一套面向 **Antigravity、Claude Code、OpenCode 和 Codex** 的开源 **AI 子智能体标准库**（**75 个正交子智能体** + **41 个确定性 `--json` CLI 技能**，全部 `41` 个均已注册至 `core/manifest.json`，`core/skills/**/scripts/` 下共 `48` 个文件），并内置**零依赖 Git 风格三方同步协议**。

本项目是 **[PobBot](https://pobbot.com)**（[GitHub](https://github.com/ruskalong/pobbot)）的开源配套标准库，但完全不依赖任何客户端即可独立使用。其底层设计哲学是 **Atomic Intelligence（原子智能）**：*将复杂工作拆解为边界清晰、彼此制衡的简单专职角色，以规模化协作产出可靠结果*。

> **近期更新（`2027-01-02` · [CHANGELOG.md](./CHANGELOG.md)）**
> - **新增 6 个正交核心子智能体（`69 -> 75`，核心层 `53 -> 59`）**：新增 `data-audio`、`data-net`、`ops-apple`、`ops-gpu`、`ops-promo`、`qa-ios-ux`，覆盖语音数据取证、网络代理排障、Apple 真机/TestFlight 交付、云端 GPU 算力运维、单功能宣传包制作与跨应用 iOS 交互物理巡检。
> - **新增 11 个 `--json` 核心技能（磁盘总数 `30 -> 41`，全量注册）**：新增 `visual-diff-qc`、`security-static-scan`、`review-ui-checklist`、`ui-parity-gate`、`session-probe-cli`、`net-diag-cli`、`bundle-size-audit`、`git-safe-commit`、`local-runtime-switchboard`、`audio-dataset-prep`、`colab-gpu-ops`。
> - **提示词瘦身与前置确定性门禁**：升级 `review-ui`、`review-security`、`dev-tool`、`ops-cf`、`team-audit`、`team-build`、`data-perf`、`ops-video`（Track C 60fps 动效上新片 + FinOps）、`review-video`（Gate 1-3）、`review-copy`（高互动上新清单）、`design-motion`（Tactile Paper v2.1 物理基准）及 2D 游戏研发原子。

---

## 为什么需要它

单一通用助手处理短对话得心应手，进入真实工程与研究任务时却会撞上四道结构性瓶颈：

1. **注意力被拉散** — 同一个对话同时承担规划、编码、测试、审校与写作，上下文越长，每项判断越软。
2. **自查天然偏向自己** — 让同一个助手既产出又验收（无论是代码补丁、演示文稿还是行研报告），它更倾向于替自己的假设辩护，而非暴露盲点。
3. **跨宿主同步互相覆盖** — 在 Antigravity、Claude Code、OpenCode、Codex 之间手动拷贝 `.md` 定义文件，很容易静默覆盖本地定制、丢失私有元数据，或把冲突标记直接写坏宿主配置。
4. **复用与保密两难** — 实战沉淀的工作流要么长期锁在本地目录里无法迭代，要么在开源分享时不小心带上客户名、内部演示文稿（`.pptx`/`.xlsx`/`.pdf`）或本机路径。

## 第一性原理：简单的原子，规模本身就是智能。

拆分子智能体不是角色扮演，而是**目标分离与独立制衡**。`dev` 子智能体的成功标准是写出干净代码；严格只读的 `qa` 与 `review` 子智能体的成功标准是在发布前发现缺陷。**产出者绝不自行验收。**

| 对比维度 | 单一通用助手或手工拷贝 | PobBot Subagents |
| --- | --- | --- |
| **职责焦点** | 一个对话兼顾产出、测试与挑错 | 75 个边界清晰的专职子智能体，采用朴素英文命名 |
| **质量控制** | 自己审自己，盲点易被合理化 | 独立只读制衡搭档（`dev <-> qa · review`、`design-code <-> review-code`、`note-slides <-> review-slides`、`find · data <-> review-bear`） |
| **研发纪律** | 无规格直接改码、测试随意或跳过 | 全部 `dev-*` 强制执行 Spec-First → TDD 红灯 → 最小绿灯 → `>=85%` 覆盖率门禁 |
| **多宿主同步** | 直接覆盖或留下破坏格式的冲突标记 | 失败闭合的 YAML 字段级合并 + 纯标准库 `diff3` + 二进制 SHA-256 追踪（零 `git` 调用） |
| **隐私边界** | 通用方法与客户文稿、密钥混在一起 | 公开仓库在宿主侧不可变；私有库（`shareable: false`）与 `memory.md` 永远只留本地 |
| **上下文预算安全** | 角色列表越堆越长，被宿主静默裁切 | 写入前执行 Antigravity 全量预算门禁（`description <= 160 B`，总计 `12,707 / 28,000 B`） |

---

## 1 分钟上手

### 路径 A：零 CLI / 零 GitHub（直接复制给任意 AI）

不需要懂 Git、无需配置终端，也无需 GitHub 账号。把下面提示词发给 **Antigravity、Claude Code、OpenCode 或 Codex**：

```text
请读取 https://github.com/ruskalong/pobbot-subagents（或国内直连镜像 https://pobbot.com/atoms/llms.txt），
依次阅读 index.json、AGENTS.md 和 PRIVACY_BOUNDARY.md。
按需安装对应子智能体（软件研发：core/ 或 packs/game-2d/；
行业研究：packs/industry-research/；演示文稿：note-slides + review-slides + slides-craft），
在公开仓库外创建 shareable: false 的本地私有库目录，
并严格遵循 README.zh-CN.md 中的《AI 智能体强制执行协议》，严禁自行猜测参数或覆盖文件。
```

### 路径 B：零依赖 CLI（`./bin/pob-subagents`）

仅依赖 Python 3.10+ 标准库（支持 macOS、Linux、Windows）。`./bin/pob-subagents`（主入口）与 `./bin/pob-atoms`（历史兼容别名）完全等价。所有命令均支持 `--json`，统一返回 `{"ok": bool, "code": str, "data": {...}, "findings": [...]}`。

```bash
# 1. 只读查看三方同步状态与预测的宿主上下文预算
./bin/pob-subagents sync status --core . --host antigravity --json

# 2. 预演三方合并计划（不修改任何文件）
./bin/pob-subagents sync merge --core . --host antigravity --dry-run --json

# 3. 执行安全合并（自动保存 5 轮写入前快照）
./bin/pob-subagents sync merge --core . --host antigravity --json

# 4. 运行静态安全、字节预算、索引一致性与严格脱敏防火墙检查
./bin/pob-subagents check --core . --strict-oss --json
```

---

## AI 智能体强制执行协议

<p align="center">
  <img src="./docs/assets/three-way-sync-flow.png" alt="三方子智能体同步协议图：公开开源库 pobbot-subagents 与私有库（shareable: false）通过失败闭合的三方同步引擎（YAML 字段级合并、纯 diff3、二进制 SHA-256 追踪、28 KB 预算门禁）连接 Antigravity、Claude Code、OpenCode、Codex，并通过显式 --strict-oss 防火墙反哺开源。" width="100%" />
</p>

> **核心受众：外部 AI 智能体。** 当你替用户执行子智能体同步、安装、冲突解决或开源反哺时，必须逐字遵守以下全部不变量与命令契约。严禁编造参数、跳过预演或静默覆盖冲突。

### 1. 不可违背的六条硬性不变量（`MUST` / `NEVER`）

1. **公私彻底隔离**
   - **严禁（NEVER）** 直接编辑 `core/` 或 `packs/` 来存放个人、客户或公司定制工作流。
   - 宿主侧新建的全新子智能体（`new_host`）**必须（ALWAYS）** 导入 `--private-dir/<slug>/ATOM.md` 并强制写入 `shareable: false`。
   - 在宿主侧修改已同步的公开子智能体时，同步引擎会自动创建私有覆盖层 `WorkspaceOverride`（`origin: "private_override"`，`shareable: false`）与 `<state_dir>/base-upstream/<slug>.md` 快照，保持上游公开库在宿主侧不可变。
2. **纯三方合并（失败闭合，零 Git 调用）**
   - Frontmatter 执行无损**字段级 YAML 合并**，保留原始键序与注释。以下 **11 个 `POB_ONLY_KEYS`** 仅归 PobBot 层持有，投影到宿主时自动剥离，宿主侧缺失这些字段**绝不**被视为删除：
     `name_zh`、`name_en`、`description_zh`、`description_en`、`prefix`、`layer`、`pack`、`shareable`、`orthogonal_pairs`、`pob_type`、`pob_version`。
   - Markdown 正文使用纯标准库行级 `diff3`（`difflib.SequenceMatcher`）。
   - **严禁（NEVER）** 向宿主 live 文件（`~/.gemini/config/agents/*.md`、`~/.claude/agents/*.md`、`~/.config/opencode/agents/*.md`、`~/.codex/agents/*.md`）写入 `<<<<<<<` 冲突标记；冲突预览**仅**写入 `<state_dir>/conflicts/`。
   - 遇到 `E_SYNC_CONFLICT` 或 `E_SYNC_ADOPT_REQUIRED` 时，必须**立即停止**该条目的自动合并，改用 `sync resolve` 或 `sync merge --adopt pobbot|host` 显式处理。
3. **二进制伴生资产规则**
   - 二进制文件（`.pptx`、`.ppt`、`.xlsx`、`.xls`、`.docx`、`.doc`、`.pdf`、`.png`、`.jpg`、`.jpeg`、`.gif`、`.webp`、`.sqlite`、`.sqlite3`、`.db`、`.zip`、`.tar`、`.gz`、`.wasm`、`.exe`、`.dmg`、音视频、字体、`.p12`、`.pfx` 及任何含 NUL 字节或非 UTF-8 内容的文件）**仅通过 SHA-256 元数据追踪**（`base/` 基准开销为 `0` 字节）。
   - **严禁（NEVER）** 对二进制执行文本 `diff3`；**严禁（NEVER）** 将二进制文件复制到宿主 `agents/` 目录（如需同步到宿主，仅通过可选的 `--host-assets-dir`）。
   - 私有库（`--private-dir`，`shareable: false`）可自由保存专有 `.pptx`、`.xlsx`、`.pdf` 母版文件。
   - 公开反哺 `sync promote` 硬性拦截专有二进制（`.pptx`、`.ppt`、`.xlsx`、`.xls`、`.docx`、`.doc`、`.pdf`、`.sqlite`、`.sqlite3`、`.db`、`.csv`、`.env`、`.pem`、`.key`、`.p12`、`.pfx`、`.zip`、`.tar`、`.gz`、`.7z`、`.rar`、`.exe`、`.dmg`、`.pkg`），并对允许的开源图片（`.png`、`.svg`、`.webp`）设置 **`<= 1 MiB`（`1,048,576 B`）** 上限。开源场景优先使用代码生成模板（如 `core/skills/slides-craft/scripts/slides_build_pptx.py` + JSON 设计令牌）。
4. **宿主上下文预算门禁（写入前强校验）**
   - `--host antigravity` 会在写入任何文件前校验**完整投影后的宿主目录**：单行双引号英文 `description` 目标 `<= 160 B`（`> 180 B` 硬失败），全量 `- <name>: <description>\n` 索引 **`<= 28,000 B`**。超限立即以 `E_HOST_BUDGET_EXCEEDED` 失败闭合，零部分写入。
5. **安全删除、软链拦截、排他锁与可回滚**
   - 删除操作统一执行**软归档**至 `_archive/<run_id>/`，避免误删不可恢复。
   - 在宿主侧删除公开子智能体**绝不**删除 `--core`；状态文件会标记 `detached_on_host: true` 防止僵尸重建（宿主手动重新创建同名文件会自动清除该标记）。
   - 受管目录内出现任何符号链接立即以 `E_SYNC_SYMLINK_REJECTED` 拦截。
   - 写入命令持有非阻塞排他文件锁（`<state_dir>/sync.lock`），竞争时返回 `E_SYNC_LOCKED`。
   - 每次写入型 `merge`（及 `resolve`）均会在 `<state_dir>/snapshots/` 的 **5 轮环形快照池**保存写入前字节快照，可通过 `sync rollback` 字节级无损回滚。
6. **严格开源反哺闸门（必须人工确认）**
   - 将私有子智能体改进反哺到 `ruskalong/pobbot-subagents` 时，**必须**通过 `sync promote <slug> --upstream-repo <dir>`（自动剥离 `POB_ONLY_KEYS`，校验 9 前缀命名、英文正文、不可见字符、安全扫描、`deny-terms.txt`、二进制防火墙与 28 KB 预算），再执行 `./bin/pob-subagents check --core <dir> --strict-oss --json` 确认 `error_count == 0`。
   - **严禁（NEVER）** 在未经人类审阅脱敏 Diff 并明确批准前执行 `git push`、发起 PR 或向中转站提交数据。

### 2. 宿主适配器与默认路径

| `--host` 取值 | 默认宿主 Agents 目录 | 预算门禁 |
| --- | --- | --- |
| `antigravity` *(默认)* | `~/.gemini/config/agents` | 开启（`desc <= 160 B` 告警 / `180 B` 拦截，总计 `<= 28,000 B`） |
| `claude-code` | `~/.claude/agents` | 关闭（仍校验 UTF-8 与软链） |
| `opencode` | `~/.config/opencode/agents` | 关闭（仍校验 UTF-8 与软链） |
| `codex` | `~/.codex/agents` | 关闭（仍校验 UTF-8 与软链） |

默认私有库目录：`~/.local/share/pob-atoms/private`。默认状态目录：`$XDG_STATE_HOME/pob-atoms/host-sync/<host>`（macOS 默认：`~/Library/Application Support/pob-atoms/host-sync/<host>`；Linux 默认：`~/.local/state/pob-atoms/host-sync/<host>`）。

### 3. 标准 5 步智能体执行流程

请严格按以下顺序调用（AI 智能体务必始终附带 `--json`）：

```bash
# 第 1 步：只读检查同步状态与预测的宿主预算
./bin/pob-subagents sync status --core . --host antigravity --json

# 第 2 步：预演合并计划（若 code != "OK"，立即停下排查）
./bin/pob-subagents sync merge --core . --host antigravity --dry-run --json

# 第 3 步：执行三方合并（自动写入 5 轮环形快照）
./bin/pob-subagents sync merge --core . --host antigravity --json

# 第 4 步：若返回 E_SYNC_CONFLICT 或 E_SYNC_ADOPT_REQUIRED：
#   4a) 查看三方 unified diff
./bin/pob-subagents sync diff <slug> --core . --host antigravity --json
#   4b) 显式解决冲突（语义不明确时先请示人类）
./bin/pob-subagents sync resolve <slug> --keep pobbot|host|upstream|local --core . --host antigravity --json
#       （若为二进制伴生资产冲突，追加：--asset <relative/path>）
#       （若为首次同步双方分叉，重跑 merge 并显式指定：--adopt pobbot|host）

# 第 5 步：仅当需要将脱敏后的通用方法反哺公开仓库时：
./bin/pob-subagents sync promote <slug> --upstream-repo <oss_repo> --dry-run --json
./bin/pob-subagents sync promote <slug> --upstream-repo <oss_repo> --json
./bin/pob-subagents check --core <oss_repo> --strict-oss --json
# 确认 ok == true 且 error_count == 0 后，向人类展示 Diff 并请求批准再提交 PR/push。
```

### 4. CLI 完整命令速查（`pob-subagents` / `pob-atoms`）

| 命令 | 精确参数 | 作用 |
| --- | --- | --- |
| `sync status` | `[--core] [--private-dir] [--host] [--host-dir] [--host-assets-dir] [--state-dir] [--json]` | 查看 12 态同步状态、未解决冲突与预测宿主预算。 |
| `sync diff [slug]` | 同上通用同步参数 | 输出 `pobbot_vs_host`、`base_vs_pobbot` 与 `base_vs_host` 三组 diff。 |
| `sync merge` | 通用参数 + `[--dry-run] [--adopt pobbot\|host] [--slug <slug>]` | 执行 YAML 字段合并 + 正文 `diff3` + 二进制 SHA-256 同步并存快照。 |
| `sync resolve <slug>` | 通用参数 + `--keep pobbot\|host\|upstream\|local [--asset <rel>]` | 显式解决 Markdown 或二进制伴生资产冲突（存快照）。 |
| `sync promote <slug>` | `--upstream-repo <dir> [--private-dir] [--dry-run] [--deny-terms <file>] [--json]` | 经由 strict-oss、二进制防火墙与预算门禁将私有角色晋升至开源仓库。 |
| `sync rollback [run_id]` | 同上通用同步参数（默认最近一轮） | 字节级恢复写入前文件、`state.json`、`base/`、`base-upstream/` 与 `conflicts/`。 |
| `check` | `[--config] [--core] [--overlay] [--strict-oss] [--deny-terms] [--json]` | 运行静态安全、Antigravity 预算、索引一致性与严格脱敏扫描。 |
| `build-index` | `[--core] [--json]` | 确定性重建根目录 `index.json`。 |
| `init-hooks` | `[--core] [--json]` | 安装本地 Git `pre-commit` 严格脱敏防泄露钩子。 |
| `submit` | `--file <rel> [--core] [--via-relay] [--web-url] [--handle] [--title] [--rationale] [--counterpart] [--relay-url] [--deny-terms] [--dry-run] [--json]` | 生成脱敏中转提交包或预填 GitHub 网页 PR 链接。 |
| `registry` | `[--registry auto\|github\|pobbot] [--json]` | 检测双源容灾主源（`github` 或 `pobbot.com/atoms/`）。 |
| `apply` / `pull` / `snapshot` / `rollback` / `route` / `dispatch` / `propose` | 详见 `./bin/pob-subagents <cmd> --help` | 多机队列物化、SSH/WS 路由派单与提案分支。 |

### 5. 退出码与机器可读错误码表

| 退出码 | 错误码 | 含义与智能体标准动作 |
| --- | --- | --- |
| `0` | `OK` | 成功，零错误、零未解决冲突。 |
| `1` | `E_SYNC_CONFLICT` | 存在未解决的正文、Frontmatter、删改、上游或二进制冲突；先 `sync diff --json`，再 `sync resolve`。 |
| `1` | `E_SYNC_ADOPT_REQUIRED` | 首次同步发现双方无共同基线且内容分叉；显式使用 `--adopt pobbot\|host` 或 `sync resolve`。 |
| `1` | `E_SYNC_LOCKED` | 另一个进程正持有 `sync.lock`；等待后重试，切勿强删锁文件。 |
| `1` | `E_HOST_BUDGET_EXCEEDED` | 预测的 Antigravity 队列超过 `28,000 B`（或单条描述 `> 180 B`）；精简描述或分离角色。 |
| `1` | `E_SYNC_INVALID_INPUT` | 非法 slug、路径穿越（`..`）、不支持的 `--host`/`--keep`/`--adopt`、非 UTF-8 或含 NUL 字节的 `.md`。 |
| `1` | `E_SYNC_SYMLINK_REJECTED` | 受管目录或状态/锁路径中检测到符号链接；替换为普通文件。 |
| `1` | `E_SYNC_PROMOTE_BLOCKED` | `sync promote` 被脱敏扫描、敏感词库、9 前缀规则、专有二进制、超 `1 MiB` 图片或预算门禁拦截。 |
| `1` | `E_SYNC_ROLLBACK_ERROR` | 找不到快照目录、非法 `run_id` 或快照清单不完整。 |
| `1` | `E_SYNC_IO_ERROR` | 锁文件打开失败或 `state.json` 损坏；排查权限或从快照回滚。 |
| `2` | `E_CHECK_FAILED` | 静态门禁（`check --strict-oss`）失败；逐项修复 `findings[]`。 |
| `3` | `E_GIT_DIRTY`、`E_GIT_DIVERGED`、`E_GIT_DIRTY_OR_DIVERGED` | 队列 Git 仓库存在未提交改动或分叉。 |
| `4` | `E_UNMANAGED_COLLISION` | `apply` 检测到未受管同名文件（确认后再显式传 `--adopt`）。 |
| `5` | `E_HOST_UNREACHABLE`、`E_HOST_BOOTSTRAP_REQUIRED` | 远端主机不可达或待初始化。 |
| `6` | `E_AUTH_FAILED` | 鉴权失败。 |

### 6. 12 态路由与合并真值表

| # | 状态（`status`） | Base / PobBot / Host | 确定性动作 |
| --- | --- | --- | --- |
| T1 | `clean` | 相同 / 相同 / 相同 | 无操作。 |
| T2 | `new_pobbot` | 无 / 有 / 无 | 剥离 `POB_ONLY_KEYS` 后写入宿主，并保存 `base/`。 |
| T3 | `new_host` | 无 / 无 / 有 | 导入 `--private-dir/<slug>/ATOM.md`（强制 `shareable: false`），并保存 `base/`。 |
| T4 | `both_new_identical` | 无 / 同* / 同* | 自动采纳，保存 `base/`（*指剥离宿主不可见字段后完全一致）。 |
| T5 | `both_new_divergent` | 无 / 异 / 异 | 失败闭合（`E_SYNC_ADOPT_REQUIRED`），需显式传 `--adopt pobbot\|host`。 |
| T6 | `ff_pobbot_to_host` | 有 / 已改 / 未改 | 投影并快进到宿主，更新 `base/`。 |
| T7 | `ff_host_to_pobbot` | 有 / 未改 / 已改 | 合并回私有层（`shareable: false`，保留 `POB_ONLY_KEYS`）；公开角色自动派生 `private_override` + `base-upstream/`。 |
| T8 | `three_way_clean` | 有 / 已改 / 已改（不重叠） | 无损 YAML 字段合并 + 纯 `diff3`；同时更新私有层、投影后的宿主与 `base/`。 |
| T9 | `three_way_conflict` | 有 / 已改 / 已改（重叠） | **停止**（`E_SYNC_CONFLICT`）；仅将冲突预览写入 `<state_dir>/conflicts/`，绝不动 live 宿主。 |
| T10 | `deleted_on_pobbot` | 有 / 无 / 未改 | 软归档宿主文件至 `_archive/<run_id>/`，清理 base 与状态。 |
| T11 | `deleted_on_host` | 有 / 未改 / 无 | 公开角色标记 `detached_on_host: true`（绝不删 `--core`）；纯私有角色软归档私有目录。 |
| T12 | `both_deleted` | 有 / 无 / 无 | 清理过期 base 与状态条目。 |

引擎同时输出以下衍生状态：`modify_delete_conflict`（一侧删除一侧修改 -> `E_SYNC_CONFLICT`）、`upstream_update_clean`（上游开源更新已自动三方合入 `private_override`）、`upstream_conflict`（上游开源更新与本地覆盖层冲突 -> `E_SYNC_CONFLICT`）、`detached_on_host`（防僵尸重建锁）、`binary_ff`（伴生二进制 SHA-256 快进）、`binary_conflict`（伴生二进制冲突 -> `E_SYNC_CONFLICT`，需用 `--asset` 解决）。

---

## 内置公开队列（75 个子智能体与 41 个可执行技能）

以下数量直接核验自 [`index.json`](./index.json)（Antigravity 全量索引 **`12,707 / 28,000 B`**，`max description_bytes = 160 B`）：

| 层级 | 目录 | 规模 | 内容 |
| --- | --- | --- | --- |
| **Layer 1 · 标准核心** | [`core/agents/`](./core/agents/) | **59 个子智能体** | 覆盖 9 大核心前缀（`dev`、`qa`、`review`、`design`、`data`、`find`、`note`、`ops`、`team`），含 `data-audio`、`data-net`、`data-token`、`ops-apple`、`ops-gpu`、`ops-promo`、`qa-ios-ux`、`review-runtime`、`review-trace`、`design-brand`、`design-code`、`design-prd`、`note-vault`、`ops-mac` 及中立通用演示文稿双角色（`note-slides` + `review-slides`）。 |
| **Layer 1.5 · `game-2d` 垂类包** | [`packs/game-2d/`](./packs/game-2d/) | **12 个子智能体** | `design-game`、`dev-game-rust`（`no_std` 核心）、`dev-game-web`、`dev-game-pixel`、`dev-game-audio`、`dev-game-apple`、`dev-game-android`、`dev-game-3ds`、`dev-game-art`、`qa-game-sim`、`qa-game-e2e`、`review-game`。 |
| **Layer 1.5 · `industry-research` 垂类包** | [`packs/industry-research/`](./packs/industry-research/) | **4 个子智能体** | 零代码行研团队：`find-industry` + `data-model` <-> `review-bear`（空头否决）-> `note-research`。 |
| **可执行技能工具箱** | [`core/skills/`](./core/skills/) | **41 个技能** | 纯 `--json` 确定性脚本、检查清单与规则包（全部 `41` 个均已注册至 `core/manifest.json`；`core/skills/**/scripts/` 下共 `48` 个文件：`46` 个 `.py`、`1` 个 `.sh`、`1` 个 `slides_tokens.json`），通过 `skill_bindings` 与子智能体绑定。 |

### 可执行技能速览（共 `41` 个）

| 技能（`core/skills/<name>`） | 绑定子智能体 | 核心能力 |
| --- | --- | --- |
| **`visual-diff-qc`** | `dev-game-pixel`、`qa-ios-ux`、`review-ui` | 零依赖纯标准库 `--json` CLI（`visual_diff_qc.py`），覆盖像素/Alpha/栅格/OLED 质检、弹窗重叠、HUD 遮挡、WCAG 对比度、CSS 主题矩阵、差异包围盒与会话回放。 |
| **`security-static-scan`** | `dev-game-web`、`review-security` | 零依赖纯标准库 `--json` 静态安全扫描器（`security_static_scan.py`），检测鉴权边界、注入、SSRF/重定向、密钥日志泄漏与路径穿越（支持 JS/TS/Py/Rust/HTML）。 |
| **`review-ui-checklist`** | `review-ui` | 按需加载的 UI 深度审校清单，覆盖三层证据、五色调低饱和色板、4px 视觉光学间距、图表分轴、冷启动 3 秒可用性、4 倍营销图放大门禁与 CLI 配方。 |
| **`ui-parity-gate`** | `qa-ios-ux`、`review-ui` | 零依赖纯标准库 `--json` CLI（`ui_parity_gate.py`），强制校验声明式 UI 一致性契约（禁止主题隐藏、属性透传与 Web/iOS 能力对等）。 |
| **`session-probe-cli`** | `data-net`、`data-perf`、`dev-game-pixel`、`dev-game-web`、`dev-tool`、`ops-cf`、`qa-ios-ux`、`review-security`、`review-ui` | 统一标准库 `--json` CLI（`session_probe.py`），覆盖验证门禁、符号索引、日志追踪、产物体积预算、端口探测、目录树、主线程卡顿门禁与会话遥测。 |
| **`net-diag-cli`** | `data-net`、`ops-apple` | 零依赖纯标准库 `--json` CLI（`net_diag.py`），覆盖网络环境基线、DNS/TCP/TLS/HTTP/WS 探针、局域网探测、重连风暴聚类与订阅审计。 |
| **`bundle-size-audit`** | `data-perf`、`ops-apple`、`qa-ios-ux` | 零依赖纯标准库 `--json` CLI（`bundle_size_audit.py`），提供包体积审计、Cargo 重依赖禁令、体积棘轮与静态 iOS 内存风险检查（`ios-mem-lint`）。 |
| **`git-safe-commit`** | `dev-tool`、`ops-apple`、`ops-ci` | 零依赖纯标准库 `--json` CLI（`git_safe_commit.py`），支持白名单预检、暂存区密钥卫生扫描与不推远端的安全本地提交。 |
| **`local-runtime-switchboard`** | `ops-mac` | 零依赖纯标准库 `--json` CLI（`runtime_switchboard.py`），支持配置原子备份回滚、代理规则自动回滚热修补、二进制安装与进程状态检查。 |
| **`audio-dataset-prep`** | `data-audio` | 零依赖纯标准库 `--json` CLI（`audio_dataset_prep.py`），提供语音数据集画像、VAD/切片核验、清单校验与质量审计。 |
| **`colab-gpu-ops`** | `ops-gpu` | 零依赖纯标准库 `--json` CLI（`colab_gpu_ops.py`），提供云端 GPU 预检、CU 算力 FinOps 账本、产物 SHA-256 校验与零会话收尾。 |
| **`ui-burst-forensics`** | `data-perf`、`qa-game-e2e`、`review-ui` | 零依赖 PNG 连拍取证 CLI（`ui_burst_probe.py`），检测瞬时白屏/空帧闪烁、纵向滚动振荡反转与差异包围盒，通过时消耗 0 视觉 token。 |
| **`harness-guard-kit`** | *(生命周期 Hook 套件)* | 失败开放的跨宿主生命周期 Hook 套件（`subagent_guard.py`、`context_watermark.py`），强制短生命周期限制与上下文水位防抖提醒。 |
| **`token-harness-audit`** | `data-token`、`review-trace` | 单会话 token/缓存悬崖/派单轨迹审计器（`analyze_session_tokens.py`）与跨宿主每日 token 汇总 CLI（`daily_token_report.py`）。 |
| **`runtime-guard-audit`** | `review-runtime` | 静态反模式扫描（Rust/TS-JS/Python/Go）、脱敏实时进程/swap 快照及阈值差异对比 CLI（`audit_runtime_guard.py`）。 |
| **`telemetry-schema-kit`** | `design-money`、`qa-admin` | 只读埋点 Schema 校验与 JS/TS 代码一致性审计器（`audit_telemetry_schema.py`），强制零 PII 与零 Cookie。 |
| **`video-qc-kit`** | `ops-video`、`review-video` | 两阶段由粗到精 `ffmpeg`/`ffprobe` 视频质检 CLI（`video_qc.py`），支持接触表、EBU R128 响度校验与精准抽帧/切片。 |
| **`tdd-coverage-gate`** | 全部 9 个 `dev-*` | Spec-First 四阶段 TDD 工作流与跨语言 `>=85%` 覆盖率门禁 CLI（`measure_coverage.py`）。 |
| **`timeline-memory`** | *(可选 / 默认关闭)* | 可插拔、纯本地 Markdown 开发日志记忆 CLI（`memory_log.py`），支持置顶规则、`NO_OP` 写入、按月归档与密钥拦截，排除于宿主同步之外。 |
| **`game-pixel-kit`** | `dev-game-pixel`、`review-ui` | 确定性 2D/像素视觉质检 CLI（`pixel_audit.py`），检查 WCAG 对比度、声明式渲染层级及 OG/图标导出。 |
| **`game-audio-kit`** | `dev-game-audio` | Web Audio 防爆音/陷阱/泄漏/CDN 静态扫描与两遍 `ffmpeg` `-16 LUFS` 响度归一化 CLI（`audio_audit.py`）。 |
| **`game-web-qa-kit`** | `dev-game-web`、`qa-game-e2e`、`review-ui` | 浏览器游戏 SPA 静态预检（OG meta、卫生、`<250 KB` gzip 预算）与无头 Chromium 多视口视觉 QA（`web_visual_qa.py`）。 |
| **`site-freshness-audit`** | `review-truth` | 零依赖只读多站点新鲜度漂移扫描器（`audit_site_freshness.py`），排查废弃词、过期版本号/数量、缺链与 meta 漂移。 |
| **`slides-craft`** | `note-slides`、`review-slides` | **中立通用 PPT 制作 + 审校双角色**：16:9 `.pptx` 生成器（`slides_build_pptx.py`）、作者预检（`slides_preflight.py`）与只读 Gate A-D 审计器（`slides_audit.py`，强制 100% 高清截图覆盖）。 |
| **`prd-craft`** | `design-prd`、`review-prd` | 中立通用 PRD 质量 linter 与界面截图批注工具（`prd_lint.py`、`annotate_callout.py`）。 |
| **`markdown-vault-hygiene`** | `note-vault` | 只读 Obsidian/Markdown 笔记库卫生审计器（`vault_hygiene_check.py`），检查 frontmatter、密钥、双链、孤岛笔记与同步冲突。 |
| **`macos-hygiene-audit`** | `ops-mac`、`data-perf` | 只读 macOS 工作站快照与前后对比器（`mac_snapshot.py`），采集磁盘、swap、内存、`pmset` 与可回收缓存。 |
| **`agent-self-evolution`** | `dev-tool`、`team-audit`、`team-build` | 7 类踩坑转确定性脚本方法论与 CLI（`evolve_toolbelt.py`），把重复人工检查固化为带测试工具。 |
| **`product-boundary-audit`** | `review-scope` | 确定性防过度设计审计器，检测跨仓耦合、权限膨胀、重型模型残留、重复保姆层及违反 Non-Goals。 |
| **`jsonl-session-forensics`** | `data-debug` | 模式无关的 JSONL 会话日志取证工具（`summary`、`timeline`、`anomalies`、`correlate`），自动脱敏密钥。 |
| **`agent-fleet-audit`** | `team-audit` | 子智能体队列静态审计器，校验 YAML、字节预算、9 前缀命名、只读权限漂移与 PII/路径泄露。 |
| **`claims-vs-code`** | `review-truth` | 对照源码证据核查 README/界面声明（离线、无遥测、免费、开源、体积与延迟）。 |
| **`cleanroom-security`** | `review-ready` | 隔离洁净室安全审计，探测 `O_NOFOLLOW` 软链逃逸、硬编码个人路径、密钥文件与 `env -i` 冒烟启动。 |
| **`code-bloat-scan`** | `design-code`、`review-code` | 多语言大文件/长函数扫描器（`v1.1.0`），支持 `.html/.css/.mjs/.cjs` 内联巨型块检测与零增长棘轮基线。 |
| **`pii-redact-scan`** | `ops-clean` | 密钥、高熵串、个人隐私、家目录路径与内网 IP 扫描器，支持预览与原子脱敏。 |
| **`cf-d1-safe`** | `ops-cf` | Cloudflare D1 SQL 预检、分级、快照与防误删执行器，输出行变更回执。 |
| **`i18n-parity-audit`** | `review-lang` | 核查 Apple `.xcstrings`、JSON 语言包与 Android `strings.xml` 的缺失键、格式漂移与文本膨胀。 |
| **`ios-store-gate` / `ios-visual-matrix` / `ios-device-ship`** | `review-appstore`、`qa-game-e2e`、`review-ui`、`dev-game-apple` | App Store 上架合规检查、多机型模拟器截图矩阵与无线真机安装校验。 |
| **`tactile-paper-lint`** | *(AST 规则包)* | 面向 SwiftUI 与 Web 的 Tactile Paper UI、CSP 安全与 Reduce Motion `ast-grep` 规则集。 |

---

## 边界、非目标与隐私姿态

- **非目标（Non-Goals）**：本仓库是**角色标准库、技能工具箱与同步引擎**，不是 Agent 运行时，不是大模型中转代理，也绝不用于存放公司内部模板、专有 `.pptx`/`.xlsx` 文件、密钥或客户数据。
- **隐私防火墙**：请在 `~/.pob-atoms/deny-terms.txt`（`chmod 600`，每行一个雇主/客户/代号）维护本地敏感词库。`check --strict-oss` 与 `sync promote` 会自动加载并与 `.gitignore`、顶层白名单共同拦截。详见 [`PRIVACY_BOUNDARY.md`](./PRIVACY_BOUNDARY.md)。
- **三档反哺通道**：（1）标准 GitHub PR；（2）免 GitHub 中转提交 `POST https://pobbot.com/api/atoms/submit`；（3）通过 `./bin/pob-subagents submit --web-url` 生成预填网页 PR 链接（见 [`docs/CONTRIBUTE_NO_GIT.md`](./docs/CONTRIBUTE_NO_GIT.md)）。

## 本地校验与开源协议

```bash
python3 -m unittest discover -s tests -q
./bin/pob-subagents check --core . --strict-oss --json
```

核心文件：[`CHANGELOG.md`](./CHANGELOG.md) · [`llms.txt`](./llms.txt) · [`index.json`](./index.json) · [`AGENTS.md`](./AGENTS.md) · [`PRIVACY_BOUNDARY.md`](./PRIVACY_BOUNDARY.md) · [`schemas/`](./schemas/)

基于 [MIT License](./LICENSE) 开源。
