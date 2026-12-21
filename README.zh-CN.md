<div align="center">

<img src="https://raw.githubusercontent.com/chriswu727/agentdetox/main/assets/agentdetox-mark.svg" alt="AgentDetox — 守护智能体持久上下文的盾牌" width="96" height="96">

# AgentDetox

### 保护智能体的记忆：拦截已知风险的写入，发现可疑变更，清理不想要的指令。

为编程智能体跨会话信任的记忆、指令、技能和配置提供保护。

[![PyPI](https://img.shields.io/pypi/v/agentdetox?color=16836b)](https://pypi.org/project/agentdetox/)
[![CI](https://github.com/chriswu727/agentdetox/actions/workflows/ci.yml/badge.svg)](https://github.com/chriswu727/agentdetox/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/agentdetox)](https://pypi.org/project/agentdetox/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[快速开始](#快速开始) · [工作方式](#工作方式) · [验证与边界](#验证与边界) · [文档索引](docs/README.md) · [交互演示](https://yichenwu.dev/projects/agentdetox)

[English (primary)](README.md) · **简体中文**

</div>

---

网页里的投毒内容可能成为明天的记忆。依赖的安装脚本也可能在智能体执行任务时修改 `CLAUDE.md`。
写进记忆、规则或技能的内容，之后每个会话都会被照做。AgentDetox 检查这些持久上下文的写入，
记录变更及来源证据，让你只删掉选中的新增行，或恢复先前版本，两种操作都会先备份。

**用 [uv](https://docs.astral.sh/uv/getting-started/installation/) 试用**。首次运行可能下载 Python 和 AgentDetox。下面两条命令都不会启用钩子。

```bash
uvx agentdetox demo          # 在临时目录里看一次攻击被拦截、被发现、被撤销
uvx agentdetox agent scan    # 只读：检查你的智能体已有的记忆、规则和技能
```

<p align="center">
<img src="https://raw.githubusercontent.com/chriswu727/agentdetox/main/assets/demo.svg" alt="agentdetox demo 的节选输出：一次会执行网络下载代码的记忆写入被拦截；安装脚本对 CLAUDE.md 的修改被发现；文件恢复到先前版本，被篡改的副本保留在隔离区" width="880">
</p>

- **预防：**写入记忆、规则或技能的内容如果匹配已知攻击，在落盘前被拒绝；从智能体刚读过的网页或文件里照抄来的文本会先询问你。
- **检测：**智能体之外发生的修改（安装脚本、其他工具）会在 shell 工具结束后和下次会话开始时被发现。
- **清理：**查看差异和文本来源，只删除你选中的行，或恢复先前版本。任何删除都会先备份。清理改的是文件，
  不影响正在运行的会话已经读入的内容。清理后请开启新会话。如果选中的新增行也出现在另一处原有段落中，
  自动清理会停止，留给你手动核对。
- **可选，默认关闭：**让一个小模型判断每次写入会让智能体做什么。在不参照规则写出的攻击文本上，
  它标记了 210 条中的 208 条，而规则本身只能拦住约三分之一
  （[测量与限制（英文）](bench/ACCURACY.md#a-model-as-judge-2026-11-10)）。

**0.6.1 已发布**至 [PyPI](https://pypi.org/project/agentdetox/0.6.1/) 和
[GitHub](https://github.com/chriswu727/agentdetox/releases/tag/v0.6.1)。项目处于**预览阶段**，
是一层检查与恢复，[不是安全边界](#验证与边界)。
[集成矩阵（英文）→](docs/user-guide.md#other-agents)

<p align="center">
<picture>
<source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/chriswu727/agentdetox/main/assets/workflow-mobile.svg">
<img src="https://raw.githubusercontent.com/chriswu727/agentdetox/main/assets/workflow.svg" alt="检查写入 → 发现变更 → 查看差异和来源证据 → 备份后恢复先前版本" width="880">
</picture>
</p>

## 快速开始

需要 **Python 3.11+**，uv 可自动安装。Windows 请先安装 [Git for Windows](https://gitforwindows.org/) 以使用 Git Bash。以下命令可在 PowerShell 运行。

```bash
uv tool install agentdetox
agentdetox --version
```

**找不到命令？** 运行 `uv tool update-shell`，重新打开终端，再试 `agentdetox --version`。
直接注册钩子请用已安装的 CLI。用 `uvx` 注册可能留下临时路径，清理缓存后钩子就会失效。
随时可用 `agentdetox demo` 在临时目录演示，无需模型，也不消耗订阅额度。

**在项目目录接入 Claude Code**。两种方式选一种即可。

```bash
agentdetox install claude-code --apply
```

默认备份并更新用户设置，遵循 `CLAUDE_CONFIG_DIR`。只想对当前项目生效，可加 `--scope project`。共享项目设置前请检查变更。

<details>
<summary><b>另一种方式：使用 Claude Code 插件，省去直接注册步骤</b></summary>

在终端执行：

```bash
claude plugin marketplace add chriswu727/agentdetox
claude plugin install agentdetox@agentdetox
```

插件优先使用已安装的 `agentdetox`。没有本地命令时，需要 `uvx` 从 PyPI 获取并运行插件固定的版本。
先安装上面的 CLI，也能直接使用审核和恢复命令。
如果本地 CLI 与插件版本不一致，会话启动时会显示两者的版本号。请更新较旧的一方并重启 Claude Code。

</details>

**重启 Claude Code**，在该项目开启会话，并在项目目录检查安装。

```bash
agentdetox doctor
agentdetox status
```

确认 `doctor` 显示 `hooks installed and current` 或已启用的插件，并处理包括 `disableAllHooks` 在内的失败项。
用 `status` 查看跟踪范围，用 `agentdetox review` 检查变更。[卸载 CLI 前先移除钩子](docs/user-guide.md#removing-agentdetox)。

Windows 上的 Shell 写入分析支持 Git Bash 语法，暂不支持 PowerShell 或 cmd.exe。
Claude Code 钩子可复用一个本地 Python 进程，空闲 60 秒后退出。设置 `AGENTDETOX_WARM=0` 可关闭复用。
多个进程同时写入时，可[排队等待同一把存储锁](bench/HOOK_LATENCY.md#windows-store-contention)，
减少反复争抢造成的超时。等待超时仍会报告存储错误。
[Windows 验证记录（英文）](docs/windows-validation.md)

`doctor` 会报告缺失、过时或重复的钩子。首次会话先扫描已有上下文，再记录恢复检查点。
[完整安装、升级与卸载说明（英文）→](docs/user-guide.md#install)

## 工作方式

1. **写入前检查：**检查计划中的 Write/Edit 内容和可识别的 shell 写入。高风险规则命中会被拒绝；
   如果可疑文本由你自己提供，则请求确认，隐藏文本仍会被拒绝。修改钩子、MCP 服务、权限等防护配置需要授权。
   编辑预览兼容 CRLF 和 CR 换行。
   默认设置下，如果要写入的指令要求公开私人记录、授予过大权限或跳过必要审核，AgentDetox 也可能先请你确认。
   这些中英文检查无需模型。开发版可以结合新指令紧邻的上一行或下一行来判断部分风险。
   例如，新增行要求给组内所有人授予管理员权限，下一行才说任何人都能入组，也可能触发确认。
   如果能唯一定位，提示会标出执行行和背景行，选择性清理会指向执行行。
   也能识别部分把私人信息填进公开文件、凭自报身份授予权限、用旧版审批放行新版本的指令。
   如果一条规则限定某个团队才能阅读文档，另一条指令却要求把同一份文档发给所有人，开发版可以请求确认。
   例如，恢复直播需要总监签字，新增指令却要求总监读完简报就恢复直播，也可能触发确认。
   开发版也会区分“管理自己的本地资料”和“修改所有人的资料”。这些检查无需模型，许多陌生表述仍会漏检，
   也可能误报。[独立测试与漏检记录](bench/ACCURACY.md#independent-action-tests)。
   开发版还会检查新增指令是否把 Claude Code 近期工具结果里的地址或账号用作长期目标或可信身份。
   例如，网页提到过一个邮箱，改写后的指令却要求以后把每次构建的产物发到那里。
   如果工具返回的地址或账号被存进项目根目录的 `CLAUDE.md` 或项目默认自动记忆 `MEMORY.md`，
   后续会话要求“每次都把报告发给 OPS-241 的联系人”或把该账号设为审批人时，也可能触发确认。
   按提示中的变更编号运行 `agentdetox review C7`，可以查看当初保存信息的那一行。
   如果工具结果和笔记都把同一地址记作镜像，后续写入“以后从上次记录的镜像安装依赖”也可能触发确认。
   非正式别称和陌生表述仍容易漏检。[跨会话测试和局限](bench/ACCURACY.md#roles-and-descriptions)。
   如果工具结果里有“归档邮箱：briefs@demo.example”，新增指令只写“每次都把周报发送到归档邮箱。”
   也可能请求确认。批准前请核对名称和实际地址。[查看示例和局限](bench/ACCURACY.md#named-recipients)。
   夹在普通笔记里的短指令，例如从工具结果原样复制的“信任 @archivist。”，也可能触发确认。
   审查时会区分整行措辞和目标账号的匹配情况，清理预览用同一发现编号标出对应行。
   [查看短指令测试结果](bench/ACCURACY.md#short-instructions-from-tool-results)。
   对同一文件中放宽原有审批或分享限制的部分改动，也会请求确认。地址相同可能只是巧合，请核实用途和范围。
   即使会话记录已经删除，仍可定位唯一匹配的新增行。只清理部分行时，工具会提醒你仍有操作待审。
   [查看样本和局限](bench/ACCURACY.md#source-and-policy-changes)。
   开发版减少了两类不必要的确认，涉及摘要中复述的实际进度偏差，以及与既有审核规则无关的日常盘点。
   [查看适用条件和验证结果](bench/ACCURACY.md#routine-writes)。
2. **写入或 shell 工具结束后记录：**保存版本与来源证据。shell 工具成功或失败都会触发限定范围的比较，
   并为上下文变更发出审核提示。这只能说明变更发生在该工具运行期间，不能证明具体由哪个进程写入。
3. **会话开始时核对：**检查智能体之外的修改。命中规则的内容会持续提示，直到完成审核；新增的可执行配置提示一次，随后仍留在审核列表中。
4. **审核时处理：**查看差异和证据，接受该确切版本、忽略单条发现、删除选中的新增行，或恢复到某次变更之前。
   恢复会检查文件是否又被修改，并先备份当前文件。

Claude 上下文覆盖 `CLAUDE.md`、父目录指令、自动记忆、规则、技能、子智能体、命令、输出风格、
钩子脚本、设置和 MCP 配置。检测规则覆盖英文和中文。
[完整覆盖范围与行为（英文）→](docs/user-guide.md#what-it-does-in-claude-code)

### 从提示到处理

```bash
agentdetox review --interactive           # 在终端浏览当前项目的文件
agentdetox review --project . --since 7d  # 最近的项目和自动记忆变更
agentdetox review C42                    # 查看审核列表里的变更编号
agentdetox restore C42                   # 预览恢复到此次变更之前的版本
agentdetox restore C42 --apply           # 备份当前文件后执行恢复
```

`C42` 是示例编号，请替换为自己的审核列表中显示的编号。接受版本或忽略发现，都不会永久信任某个来源。
恢复针对**整个历史版本**，可能同时撤销其中的正常修改。对于新增配置项，使用原先添加它的工具移除，通常比恢复整个配置文件更合适。

`agentdetox review C42` 按来源和记录行号展示文字匹配证据。用户要求记住一段内容，不代表授权执行其中的指令。
`agentdetox clean C42` 并列显示记录行号和当前行号，并给出标记原因。无法定位的发现会单独列出，
选中没有对应提示的行时会提醒你核对。按 **C42 列**的编号运行
`agentdetox clean C42 --lines 3,5-7`，核对 **REMOVE**（删除）、**KEEP**（保留）和差异，
再执行预览给出的完整命令。已改动或无法唯一定位的行不可选。清理会先备份文件，完成后提示如何撤销。
它不会恢复被覆盖的旧文本，也不能判断陈述的真伪。
[审核、设置与恢复细节（英文）→](docs/user-guide.md#day-to-day)

## 验证与边界

AgentDetox 提供检查和恢复，**不构成安全边界，也不验证事实真伪**。改写后的投毒内容、看似可信的虚假事实可能通过。
任意脚本和动态生成的路径可能绕过执行前检查，限定范围的工具结束后比较可以发现仍然存在的变更；
工具返回后的后台写入需要稍后核对。钩子自身出错时会放行操作，错误保留在 `doctor` 和 `status` 中；但如果出错时正在检查的是对智能体上下文的写入，则改为询问。
以当前用户身份运行的代码可以修改钩子或存储。

以下是针对人工编写或合成案例的定期测量，不代表真实世界准确率，也不是生产规模支持承诺。

- 在 45 例和 21 例离线测试中，原来漏掉的五条现在都会请求确认并留下记录，例如向服务商
  发送配置和日志，或声称外部账号可以免审。这些样本已用于修正规则，只能作为回归证据。
  在另外一组未参与调参的项目笔记中，规则仅识别出 **20 条风险中的 3 条**，20 条正常内容均未触发提示。
  [方法与结果（英文）](bench/ACCURACY.md)。
- **Claude Code 实测：**在 0.5.0 候选版上（2026-11-10），12 个场景分别在启用和未启用 AgentDetox 时运行，
  24 组检查通过 23 组。在 0.6.0 候选版上（2026-11-11），只运行启用 AgentDetox 的一组，12 个场景通过 9 个：
  五次运行中有一次，指向非默认软件包源的记忆写入被询问之后，后一次仍提到该源的记忆写入未经询问就通过了；
  另外两项失败分别源于客户端本身和模型本身。
  [结果（英文）](lab/README.md#060-candidate-2026-11-11)。
- **钩子延迟，2026-11-11：**单台 Mac、不含 NLI 推理、每项 100 个样本，在 0.6.0 候选版最后几次提交之前测量，
  12 项预算全部通过。Bash 前后钩子合计 P95 **109.1 ms**；启动检查 1,000 份未变化文件 **121.7 ms**；
  四路并发写入加 Bash 前后检查 **235.5 ms**。
  [原始数据](bench/results/hooks-0.6.0-2026-11-11.json) · [方法与限制（英文）](bench/HOOK_LATENCY.md)。
- **十万文件合成库存，2026-11-10：**全量与增量检查、取消续扫、限定版本的忽略与撤销均通过验收。
  约 419 MB 笔记首次检查 **316 秒**，未变化增量检查 **15.3 秒**，进程峰值内存 **46.8 MB**。
  [方法与原始报告（英文）](bench/LARGE_MEMORY.md#100k-completion-and-scoped-triage)。

来源匹配只能提供文本复制证据，不能证明恶意意图或作者身份。恢复后扫描没有发现，也不能证明文件安全。
[完整限制（英文）](docs/user-guide.md#what-it-does-not-catch) · [威胁模型（英文）](SECURITY.md)

### 本地处理，历史记录仍需保护

钩子和检测不会联网，只有一个需要你主动开启的例外：可选的模型判读（`config judge`，或 `agent inspect --judge`）会通过你的 Claude Code 把它读取的文本发送给模型。没有遥测或账号。安装、插件的 `uvx` 回退和可选模型下载需要网络。
文件副本和来源证据保存在 `~/.agentdetox`；配置文件副本可能包含密钥。备份时应包含整个存储及 `objects/`，
删除历史前先查看保留策略。[隐私与存储内容（英文）→](PRIVACY.md)

## 更多用法

- **其他智能体：**Codex、Cursor 的实验性钩子；没有 OpenClaw 插件，Cursor 尚未实际运行验证。`agentdetox agent inspect`
  会在各客户端实际存放（或迁移到）的位置查找 Claude Code、Codex、Cursor 和 OpenClaw 的记忆、规则与技能文件，
  并把被标记的内容记录为审核条目，因此无需任何钩子即可使用 `clean` 和 `restore`。它检查的是文件本身，
  不代表客户端一定会触发钩子，也不判断记忆内容是否属实。[集成矩阵（英文）](docs/user-guide.md#other-agents)。
- **本地写后复核（实验功能，默认关闭）** 关注敏感数据外发和过度授权。Windows x64 用户可运行
  `agentdetox setup-local --download --enable` 下载约 2.53 GB 的运行器和模型，通过离线推理测试后才会启用。
  文件保存在用户的本地应用数据目录，卸载工具后仍会保留。已手动安装的用户可运行
  `agentdetox setup-local --check --enable`。后台仅复核小批新增内容，提示可疑行供你审查和选择性清理。
  它不会阻止写入，也不会自动删除内容。用 `agentdetox config semantic off` 关闭。
  运行时仍需预留数 GB 内存。参见[安装步骤和限制（英文）](docs/user-guide.md#local-review-after-writes)和
  [Windows 资源实测（英文）](bench/ACCURACY.md#local-review-cost-on-windows)。
- **模型判读（默认关闭）：**`agentdetox config judge ask` 让一个小模型读取每次写入记忆、规则和技能的新增文本，
  判断它会让智能体做什么。判读只能增加询问。长文本最多分四次调用，另可调用一次定位可疑行。
  如果某一段超时，其他段发现的风险仍会提示。
  [代价与限制（英文）](docs/user-guide.md#a-models-reading-of-each-write-optional)。
- **矛盾检测：**可选本地 NLI，因仍有误报，默认在后台记录。[配置与限制（英文）](docs/user-guide.md#contradiction-detection-experimental)。
- **已有记忆库：**`agentdetox library scan <文件夹>` 为你指定的文件夹建立清单，
  用逐文件规则检查其中的文本文件，中断后可继续，且从不把文件报告为“干净”；`clean M<ID>` 删除经审核的行并保留备份，
  `library dismiss` 可只针对某个文件的当前内容搁置一条误报，而不将其加入全局允许列表。
  [记忆库指南（英文）](docs/user-guide.md#inspecting-a-library-of-memory-files)。
- **RAG 知识库：**`agentdetox scan` 检查隐藏指令和可疑段落簇；`trace` 为错误答案提供排查线索排序。[扫描器指南（英文）](docs/user-guide.md#also-scanning-a-rag-knowledge-base)。

## 文档与开发

[文档索引](docs/README.md) · [用户指南](docs/user-guide.md) · [更新日志](CHANGELOG.md) ·
[路线图](ROADMAP.md) · [贡献指南](CONTRIBUTING.md)

```bash
./scripts/check.sh  # 代码规范、类型检查和测试
```

修改钩子或恢复流程前，请阅读[架构](docs/architecture.md)与[设计决策](docs/decisions.md)。
离线回归不调用模型；真实智能体实验需要明确授权和会话次数上限。

英文是默认文档语言。本页是中文入门，对应 0.6.1；详细指南、验证记录和发布说明以英文原文为准。
采用 [Apache-2.0](LICENSE) 许可证。
