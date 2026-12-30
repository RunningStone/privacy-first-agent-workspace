# PAW (`privacy-first-agent-workspace`) 正式需求规格说明

- **文档状态**：已锚定（Clean-Slate Rewrite Baseline · v3.0）
- **锚定时间**：`2026-12-30T17:37:10+00:00`
- **关联领域模型**：[领域术语表（GLOSSARY.md）](../GLOSSARY.md)
- **关联架构决策（ADR）**：
  - [ADR-0001：纯确定性 Mask，无加解密](./adr/0001-pure-deterministic-mask-without-encryption.md)
  - [ADR-0002：薄层开源拼装 + 可选 LLM 辅助](./adr/0002-thin-oss-glue-with-optional-llm-layer.md)
  - [ADR-0003：Debug / Blind Run 双模式与外置版本锚定评估器](./adr/0003-dual-mode-debug-and-blind-run-with-anchored-evaluator.md)
  - [ADR-0004：完整生活物品类树、十进制真率值与 Append-Only 映射](./adr/0004-exact-rates-and-full-everyday-taxonomy-with-append-only-map.md)
  - [ADR-0005：Public Git 原地编辑复审与缓存正向映射数据视图](./adr/0005-public-git-edit-reverification-and-cached-mapped-data-view.md)

---

## 1. 目标定位与核心范式

### 1.1 目标
构建一个轻量、通用的**隐私优先 Agent 研发工作区工具（PAW）**，作为**整合多个成熟开源库的薄层胶水**：
- 将包含私有科研目标、敏感业务命名、私有分类体系及真实数据集的工程，确定性地构建为结构完整、算法等价、性能指标真实、可由外部 Agent 用 Git 日常读写协作的 **`Public Workspace`**；
- 对外部 Agent 而言，**`Public Workspace` 就是它的全部世界**；外部 Agent 可用同构合成数据进行无限制 **`Debug Run`**，并可提交真实数据 **`Blind Run`**，在完全屏蔽 `stdout/stderr` 与原始数据的前提下，仅拿回经外置版本锚定评估器与严格白名单校验后的真实性能率值与公开映射标签；
- 真实语义转换、校准核验、私侧排障与真实结果解读均由 **Project Owner** 或拥有私侧权限的 **Internal Trusted Agent**（通过 Skill 或用户可选的 `PydanticAI` 扩展）借助确定性管线完成。

### 1.2 明确不做（Non-Goals / 红线）
1. **零加密 / 零密钥管理**：不提供 `age`/FUSE/密文归档或密钥恢复链；隔离完全依靠操作系统目录/账号权限或 OS 原生沙箱。
2. **核心确定性管线零 LLM 依赖**：`build`、`check`、`decode`、`debug`、`eval` 的确定性执行绝不依赖任何大模型；LLM 辅助（`paw[ai]` 与 Internal Skill）仅为可选配置层。
3. **源项目只读，绝不覆盖日常工作区**：源项目不修改、不删除；新构建与历史回退均采用同盘暂存后独占显露到新目录，绝不覆写既有 `Public` 日常编辑。
4. **不引入重型远端协作平台或常驻中继服务**：不引入 `SyftBox`/`syft-rds`、`OpenSAFELY`、`Codabench`、`TIRA` 或 `Multi Anonymizer`。
5. **不许诺“合成样本还原真样本”，不把文件哈希当成语义无泄露证明**：遇未知格式、未分类报告数字或泄露命中，一律 **fail-closed** 阻断发布并记入私侧待审队列。
6. **公开工具仓零私有内容**：本仓库仅含通用工具代码、通用规范与公开合成示例，绝不混入任何具体科研项目的真实词表、内部规则或机器私有路径。

---

## 2. 角色与信任边界

| 角色 | 权限边界与职责 | 严禁越过的红线 |
|---|---|---|
| **Project Owner（项目持有人）** | 拥有全部目录访问权；审定权威规则与映射；锚定项目评估器版本；审批高风险策略升级与非标准导出 | 不得绕过确认流程将未经审核的私有数据发往公网模型 |
| **Internal Trusted Agent（内部受信 Agent）** | 以 Skill（从 Orca / Codex / 终端等进入）或可选 `paw[ai]`（`PydanticAI`）形态运行于私侧权限内；负责草拟映射与脱敏改写、审阅私侧失败日志、执行 `paw decode` 解读真实结果 | 产出的任何映射/规则/改写均仅为**草案**，未经确认不得直接生效；默认仅连接本地模型端点 |
| **External Agent（普通外部 Agent）** | 如 Codex / Claude Code 等外部协作 Worker；**仅可见 `Public Workspace` 与极简 `debug` / `eval` 提交入口**；可在 `Public` 用 Git 自由开发、放公开文档与公开文献、用合成数据自由排错 | OS 权限或沙箱层面**完全不可读、不可列举、不可进入** `Private`、`RawData`、`Source Project` 及私侧任务日志；无法修改 **Anchored Evaluator** |
| **Deterministic Core（PAW 确定性核心）** | 纯确定性 CLI 与 `Pydantic v2` 契约层；执行构建、核验、反解、数据视图投影、无网容器调度与白名单出口校验 | 零 LLM 依赖；面对外部 Agent 时严格收口输出，绝不回显路径、原词、堆栈或真实样本 |

---

## 3. 存储区划分与目录权限隔离

各存储区物理路径彼此独立，**解除旧版禁止祖先目录含 `.git` 的限制**：

1. **`Public Workspace`（公开脱敏工作区 · 外部 Agent 可读写）**
   - 普通独立 Git 仓库，保留 `Source Project` 的完整工程目录树；
   - 包含脱敏代码、脱敏文档（`.md`/`.tex`/`.html`）、一般化目标模板、`Everyday Taxonomy`、真实 `Preserved Rate` 报告、`Synthetic Sample`（JSONL）、安全核验报告及 `Blind Run` 获准率值结果；
   - **可自由存放公开文档与公开文献**，像普通独立研发项目一样使用。
2. **`Private Control Store`（轻量私侧控制区 · 仅主人与内部受信 Agent 可读）**
   - 存放唯一 `Authority Map`（`map.json`）与 `Masking Rules`（`rules.json`）、核心敏感陈述、模板配置、**Private Literature（会暴露真实问题/数据/背景的私有文献）**、**Anchored Evaluator** 不可变版本定义与策略配置、`Build Receipt`、核验详单与待审队列；
   - **不存整项目副本，不存大数据集，不存大体积训练权重**。
3. **`Raw Data Store`（原始数据区 · 仅主人与获批受信任务只读）**
   - 统一存放未脱敏真实数据集；
   - **`paw build` 默认完全不读取、不扫描真实样本路径**（前置路径排除）；仅在生成 **Mapped Data View** 时由受信管线只读访问。
4. **独立任务存储区与薄运行时门控目录（Runtime Gate）**
   - **任务存储区**（仅私侧可读）：存放大体积 `checkpoint`、缓存的只读 **Mapped Data View**、以及 `Blind Run` 截断保存的完整 `stdout/stderr` 排障日志；
   - **薄运行时门控目录**（Linux `0o711` 或独立提交通道）：供外部 Agent 提交 `debug` / `eval` 请求并接收结果，避免因 `Private` 目录 `0o700` 导致外部 Agent 无法叩门。
5. **外部 Agent 隔离部署方式（零加密）**：
   - **Linux（主力）**：为外部 Agent 分配独立低权 OS 账号（`Private`、`RawData`、任务存储设为 `0o700`），配合 `Podman` / `bwrap`；
   - **macOS（可选本机单账号场景）**：提供 `@anthropic-ai/sandbox-runtime`（`srt`，基于 Seatbelt）沙箱配置模板，包裹整个外部 Agent 进程并显式声明 `filesystem.denyRead` 屏蔽 `Private`、`RawData` 与任务存储。

---

## 4. 一等公民格式与闭合源清单

`Masking Rules` 采用**源树闭合处置清单**（废除旧版全文 ASCII 词白名单与 `X001` 别名限制），每个源文件须在清单中明确归类（`rewrite` / `synthetic` / `copy_checked` / `exclude` / `private_only`）并校验源摘要，未声明项一律 fail-closed：

| 类别 | 一等公民格式 | 确定性处理方式 |
|---|---|---|
| **代码** | `.py`（主力）；其他脚本/代码按需 | Python 使用 **`LibCST`** 无损改写标识符、import、路径与批准字符串常量（完整保留注释与格式，不改算法逻辑）；非 Python 代码/配置按需使用 **`ast-grep-py`** 结构化改写 |
| **文档** | `.md`、`.tex`、**`.html`** | 支持 Unicode/中文；保留 Markdown/LaTeX 公式结构（TeX 命令守门）与 HTML 标签/结构/样式；项目真实科研目标区段按标注位置与原段摘要确定性替换为一般化 ML 目标模板 |
| **结构化数据与报告** | `.json`、`.jsonl`、`.csv`、`.yaml` | 分类树成套映射为 **Everyday Taxonomy**；结构化报告按列/字段选择器保留 **Preserved Rate** 并强制剔除 **Dataset Fact**；样本路径基于 **`Pydantic v2` + `polyfactory`** 按公开 Schema 与固定 seed 生成同构合成 JSONL |
| **二进制 / 图片 / 未知格式** | 其他全部后缀 | 必须在清单中显式声明 `exclude` 或 `private_only`；未声明或无法完成保真/脱敏判定者一律阻断发布并记入私侧待审队列 |

---

## 5. 保真 vs 屏蔽不变量与 Append-Only 映射契约

### 5.1 必须保真（Invariants）
- **工程完整性与可运行性**：保留源工程目录树去向（排除 `.git`、缓存与 `RawData`），跨代码/路径/配置/文档/报告改名严格一致且无路径碰撞，脱敏工程在隔离环境下可通过合成数据 smoke 测试。
- **完整生活物品 Taxonomy 同构**：`Everyday Taxonomy` 完整保留**总体类别数、细类数、全部层级深度与所有父子边**；类别名、定义与示例成套映射为生活物品。
- **十进制真率值逐项不变**：总体与逐类性能率值（`accuracy / precision / recall / F1` 等）按类别 ID、指标名与单位保持**十进制原值逐项精确相等**（不舍入、不重算、不省略逐类行）。

### 5.2 必须屏蔽（Suppression）
- 一律隐藏真实样本内容、真实样本总数、逐类 `support`、混淆矩阵原始计数、数据来源与原始分布；
- 报告中任何未在规则里显式归类为安全率值的未知数字，默认留私侧待审并阻断发布；
- 全面拦截凭据、密钥、私有路径前缀与任何 `Authority Map` 真实原词残留。

### 5.3 Append-Only 单射映射与反向解读（`paw decode`）
- `Authority Map` 严格遵守 **Append-Only（只增不改）单射不变式**：已发布过的 `真实标识 ↔ 公开标识` 永久不可改写、不可复用；废弃项仅标记 `deprecated` 墓碑，新增项追加新版本 `map_rev`；支持整型与字符串类型化 ID（避免 `1` 与 `"1"` 混淆）。
- PAW Core 提供特权确定性命令 **`paw decode`**（仅持有 `Private` 访问权的主人或内部受信 Agent 可运行），按同版 `map_rev` 将 `Public` 的指标、报告或 diff 无歧义反向还原为真实业务术语。

---

## 6. 四大端到端使用场景

### 场景 ①：现有项目脱敏构建（`paw build`）
- **输入**：只读 `Source Project` + 已确认的 `Private` 规则与映射（`rules` / `map` / Schema / 目标模板）。
- **处理**：前置排除 `RawData` 与缓存 → 源树只读扫描与前后防变校验 → 按格式确定性转换（`LibCST` / `ast-grep-py` / MD·TeX·HTML / 结构化报告 / `polyfactory` 合成 JSONL）→ 全量前检（`pyahocorasick` 原词零残留 + `gitleaks` 凭据扫描 + 结构/引用/Taxonomy/真率值核验 + 隔离合成 smoke）→ 先写 `Build Receipt` 至 `Private`，再同盘独占显露全新 `Public Workspace`。
- **失败行为**：源树中途变化、存在未声明文件/未知数字、任意核验不通过或敏感词命中 → 整版阻断发布，保留私侧待审详情，不生成残缺 `Public`。

### 场景 ②：新建项目从零初始化（`paw init` → `paw build`）
- **输入**：安全项目结构描述与私有边界（或通过 Internal Skill / 可选 `paw[ai]` 交互澄清产出草案，经主人确认定版）。
- **处理**：`paw init` 生成定版 `Private` 配置模板与干净最小源骨架 → **直接复用同一 `paw build`** 产出初始 `Public Workspace` 与同构合成样本池。

### 场景 ③：对照核验与日常 Git 编辑复审（`paw check`）
- **双模式只读核验**（永不修改 `Source Project` 或 `Public Workspace`）：
  1. **初版源对照模式**：核验 `Source Project` vs `Public Workspace` 最终字节 + 同版 `Private` 规则/映射（结构、引用、Taxonomy 拓扑、十进制真率值、零泄露、合成 smoke）。
  2. **日常 Git 编辑复审模式**：外部 Agent 在 `Public` 用 Git 修改代码后，核验当前 `public_rev` 相对于父 `Build Receipt` 与 diff 的零泄露、不变量保持与合成 smoke；通过后在 `Private` 登记新的修订绑定记录，供场景④直接引用（仅当 `rules`/`map` 本身变更时才重跑 `paw build` 输出新目录）。
- **结果分流**：详单与待审项写 `Private`；不含源摘要与真实原词的安全状态报告写 `Public`。历史版本回退始终检出至新目录，不覆盖当前工作区。

### 场景 ④：外部 Agent 协作与双模式执行（`Debug Run` vs `Blind Run`）
1. **外部极简体验**：外部 Agent 仅工作在 `Public Workspace` 内，通过统一双模式入口（如 `paw-run debug` / `paw-run eval`）提交任务，完全不感知私侧映射与真实数据存在。
2. **`Debug Run`（调试模式）**：
   - 挂载 `Public` 的同构合成数据池；
   - 零审批门槛，全量返回 `stdout`、`stderr` 与 traceback，支持任意 `print()` 调试。
3. **`Blind Run`（真实数据盲跑评测模式）**：
   - **数据对齐与挂载**：按 `(dataset_rev, map_rev)` 惰性生成并缓存私侧只读 **Mapped Data View**（标签正向映射为生活物品公开标识），以只读卷（`-v ...:ro`）挂载进 Linux 无网只读 `Podman` 容器（支持多文件 PyTorch 工程、CDI GPU 直通与显式批准的跨代码修订 checkpoint 续训）；
   - **防 `print()` 与侧信道泄露**：运行期 `stdout`、`stderr` 全部重定向至私侧限额日志，容器无网无写宿主权限，外部 Agent 看不到任何实时输出或原始文件；
   - **算分信任模型**：
     - **默认主模式（外置版本锚定评估器）**：项目在 `Private` 锚定不可变版本（锁 SHA-256）的 **Anchored Evaluator**；外部代码仅产出预测文件或 checkpoint，由锚定评估器在受信侧对真实标签算分；
     - **显式降级模式（遗留兼容）**：仅当项目配置显式允许时，才允许容器内脚本自算 `metrics.json` 交由出口门禁校验。
   - **自动化出口门禁（Disclosure Gate）**：所有回传结果强制通过 **`Pydantic v2` 严格白名单校验**（`extra="forbid"`，仅放行已登记公开映射标签白名单 → 有限精度浮点率值，禁止自由文本、额外键及整数计数/`support`）+ `pyahocorasick` + `gitleaks` 复检，通过后独占发布至 `Public` 结果目录。
   - **策略自动门控与升级审批**：当前 `public_rev` 已通过自动 `paw check`、使用已锚定评估器与镜像且在配额内时，自动放行标准 `Blind Run` 并回传校验后的率值；若更换评估器/镜像、超配额、申请导出非标准产物（如权重/日志）或项目开启 `require_manual_approval: true`，则暂停等待 **Project Owner** 人工审批。
   - **失败反馈边界**：`Blind Run` 失败时，完整日志仅留私侧任务存储；外部 Agent 仅收粗粒度状态枚举（`SUCCEEDED / OOM / TIMEOUT / RUNTIME_ERROR / OUTPUT_REJECTED / POLICY_DENIED`，零 traceback/错误正文）；如需排障线索，由主人或内部受信 Agent 读私侧日志后脱敏转述。

---

## 7. 可选 LLM 辅助层（Internal Skill + `paw[ai]` via `PydanticAI`）

`PydanticAI`（可选安装 `paw[ai]`，用户可选配置）与 **Internal Agent Skill**（供 Orca / Codex / 终端内受信 Agent 直接调用）共同构成 PAW 的可选智能辅助层，作为本次开发范围的一部分：

- **4 项可选辅助能力**：
  1. 场景②交互澄清并生成 `rules / map / schema` 草案；
  2. 场景①基于源码/目录扫描结果草拟 **Everyday Taxonomy** 映射及 `.md`/`.html` 目标段一般化改写草案；
  3. 场景③核验失败时解释语义风险与待审项修复建议；
  4. 场景④读取私侧失败日志生成脱敏修复提示给外部 Agent，或配合 `paw decode` 将真实跑分翻译为真实业务解读摘要。
- **2 条硬性安全红线**：
  1. **草案不自动生效**：所有模型产出的映射、规则或改写仅写入草案文件，必须经人类确认（或显式采纳）后方可进入确定性 `paw build`；
  2. **默认仅限本地模型端点**：仅允许连接 `localhost` / 局域网 OpenAI-compatible 端点（如 Ollama / vLLM / MLX）；连接公网云端 API 必须显式配置 `allow_remote_llm: true`，且涉及读取真实私有数据时强制阻断或要求二次显式确认。

---

## 8. 技术基线与开源拼装清单

- **语言与工具链**：Python `≥ 3.12`，依赖与虚拟环境管理采用 **`uv`**；核心包零 LLM SDK 强依赖，`paw[ai]` 作为可选 extra。
- **核心开源拼装清单**：
  - 数据契约、合成生成与出口白名单门禁：**`Pydantic v2`** + **`litestar-org/polyfactory`**（配合固定 `Random` 与 `Faker` seed；可选 `datamodel-code-generator` 转 JSON Schema）
  - Python 确定性无损改写：**`Instagram/LibCST`**
  - 多语言/结构化搜索与改写（按需）：**`ast-grep-py`**
  - 全仓敏感原词零残留扫描：**`pyahocorasick`**
  - 凭据与自定义模式防泄露扫描：**`gitleaks`**
  - Linux 盲跑与无网 GPU 隔离：**`Podman`**（rootless + `--network=none` + `--read-only` + CDI GPU）与 **`Bubblewrap (bwrap)`**
  - 可选本地模型智能层（`paw[ai]`）：**`pydantic-ai`**
  - 可选增强插槽（非核心必选）：`data-privacy-stack/presidio`（自由文本 PII 兜底）、`@anthropic-ai/sandbox-runtime`（`srt`，macOS 本机单账号外部 Agent 进程隔离）

---

## 9. 可测验收标准（正常 / 边界 / 异常路径）

| 验证维度 | 必须通过的可测输入、行为与断言 |
|---|---|
| **构建与保真（`build`）** | 给定含 `.py`、`.md`、`.tex`、`.html`、Taxonomy JSON、混含 `support` 与率值的 CSV/JSON 报告及模拟 `RawData` 路径的合成源工程：① 源树构建前后逐文件 SHA-256 不变且未读取 `RawData`；② 输出保留完整原目录树，`.py` 保留注释且可运行，`.tex` 公式命令与 `.html` 结构完好；③ Taxonomy 节点数/细类数/层级/父子边 100% 同构；④ `accuracy/precision/recall/F1` 十进制字符串逐项精确相等，所有 `support`/计数列已被剔除；⑤ `polyfactory` 同 seed 两次生成 JSONL 逐字节一致；⑥ `pyahocorasick` 扫出 0 条原词残留。 |
| **Fail-Closed 与边界异常** | ① 源树存在未声明文件或未知后缀 → 阻断发布、不留半成品 `Public`、私侧写入待审项；② 报告含未分类未知数字列 → 阻断发布；③ `Authority Map` 尝试修改已发布映射或发生双射碰撞 → 校验拒绝；④ 已有 `Public` 目录存在时执行 `build` → 拒绝覆盖，要求独占新目录；⑤ 空文件、中文 Unicode 标识符/文档、整型与字符串类别 ID 混存（`1` vs `"1"`）均正确无歧义处理。 |
| **核验与反解（`check` / `decode`）** | ① 初版对照通过并输出私侧详单 + 无敏感摘要的公开报告；② 在 `Public` 用 Git 修改代码并提交后，`paw check` 原地复审通过并签发新 `public_rev` 绑定；若故意在 `Public` 注入真实原词或密钥，`check` 立即阻断；③ `paw decode` 将脱敏指标/报告 100% 还原为真实业务标签，且无 `Private` 权限时拒绝执行。 |
| **双模式运行（`debug` / `eval`）** | ① `Debug Run` 挂载合成数据，完整透传 `stdout/stderr` 与报错堆栈；② `Blind Run` 在 Linux 无网只读容器执行：故意在外部代码中 `print(真实样本)`、抛含真实样本的异常、尝试联网或读写 `Private`/`RawData`、或在输出 JSON 中夹带额外字段/自由文本/`support` → 全部被拦截，外部 Agent 仅收到干净白名单率值或粗粒度状态枚举（如 `OUTPUT_REJECTED` / `RUNTIME_ERROR`），私侧保留完整截断日志；③ 默认 **Anchored Evaluator** 版本摘要被篡改时立即拒绝执行；④ 跨 `(dataset_rev, map_rev)` 缓存命中不重复生成视图，更新 `map_rev` 后自动失效重建；⑤ 跨 OS UID 实测外部账号访问 `Private`/`RawData` 返回 `Permission denied`。 |
| **可选 `paw[ai]` 与 Skill** | ① 未安装或未启用 `paw[ai]` 时核心全部功能与测试 100% 通过；② 启用 `paw[ai]`（对接本地 mock/本地端点）产出符合 Pydantic Schema 的草案文件且绝不自动写入生效规则；③ 未设 `allow_remote_llm: true` 时配置公网端点立即被拦截。 |

---

## 10. 一次连贯开发内的分阶段里程碑

本项目按**一次连贯开发、统一汇报验收**推进，内部按清晰依赖关系分三阶段落实施工（不人为拆成割裂子项目）：

1. **阶段 A（核心契约、构建、核验与反解）**：搭建 Python ≥3.12 + `uv` 工程结构与 `Pydantic v2` 领域契约；实现 `paw build`（`.py` `LibCST`、`.md/.tex/.html`、Taxonomy、真率值剥 `support`、`polyfactory` 同构合成 JSONL）、`paw check`（初版对照 + Git 编辑复审 + `pyahocorasick`/`gitleaks`）、`paw decode` 及 Internal Agent Skill 定义与完整单元/流测试。
2. **阶段 B（Linux 盲跑执行与外置锚定评估）**：实现 `Debug Run` / `Blind Run` 双模式封装、`(dataset_rev, map_rev)` 只读 **Mapped Data View** 缓存、`Podman` 无网只读 GPU 容器调度、外置版本锚定评估器（默认方案 B + 降级方案 A）、Pydantic 白名单 **Disclosure Gate**、策略自动门控与私侧排障日志/粗粒度状态码，完成 Linux 跨 UID 与隔离实测。
3. **阶段 C（新建脚手架与可选 `paw[ai]` 扩展）**：实现 `paw init`、用户可选的 `paw[ai]`（`PydanticAI` 4 项辅助能力与 2 条安全红线）、按需 `ast-grep-py` 多语言扩展及可选 macOS `srt` 沙箱模板，完成端到端全量回归后统一汇报。
