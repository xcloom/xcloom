# XCLoom

面向 Apple 平台（`iOS`、`iPadOS`、`macOS`、`visionOS`、`tvOS`、`watchOS`）的单二进制构建、Swift 热补丁、模拟器裁剪与发布 CLI。XCLoom 直接驱动 `swiftc`、`clang`、`actool`、`ibtool`、`metal` 与 `xcstringstool`，通过跨 git worktree 的 APFS `clonefile(2)` 缓存复用编译产物，把改动的 Swift 文件编成签名 `.dylib` 补丁，在模拟器启动前关闭无关后台服务，并在 macOS 与 Linux 上完成免钥匙串签名、`Assets.car` 编译、上架预检与 TestFlight 上传。

[xcloom.dev](https://xcloom.dev) · [English](README.md) · [简体中文](README.zh-CN.md) · [直接构建引擎](docs/direct-engine.md) · [实测基准](#实测基准) · [文档](#文档索引)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xcloom-hero-worktree.zh-dark@2x.png">
  <img src="docs/assets/xcloom-hero-worktree.zh-light@2x.png" width="1200" alt="新 git worktree 首次构建：Xcode 27.1 上 6 个公开 iOS 应用 xcloom 对比 xcodebuild，提速 3.96x 至 51.5x">
</picture>

*六个公开 iOS 应用在新建 git worktree 中的首次构建耗时（`xcodebuild` 对比 `xcloom`，Xcode 27.1，3 轮中位数）。在 Xcode 27.2 的 `34` 个原生 iOS 应用语料库上，直接构建引擎编译出 `28/34`（`82.4%`）个有效签名的 `.app`，其中 `19/34`（`55.9%`）与 `xcodebuild` 的递归 `.app` 文件清单完全一致，`--engine auto` 整体通过率为 `30/34`（`88.2%`）（[完整数据](#实测基准)与[复现记录](docs/claims-ledger.md)）。*

在 macOS 上编译 iOS / macOS 应用仍需安装 Xcode 以提供 SDK 与编译器。支持的工程默认走直接构建引擎；工程用到引擎尚未覆盖的构建规则时，自动回退到 `xcodebuild`，并在构建输出中说明原因。现有仓库可直接运行，无需配置文件、无需改动工程、无需注册账号或配置任何 Agent。

## 安装与上手

```sh
brew install xcloom/tap/xcloom
```

其他安装方式：带 SHA-256 校验的 `install.sh`（支持 macOS `arm64`/`x86_64` 与 Linux `x86_64`/`aarch64`），或从源码编译（需要 Rust 1.98，版本固定在 `rust-toolchain.toml`）：

```sh
curl -fsSL https://xcloom.dev/install.sh | sh
# cargo install --git https://github.com/xcloom/xcloom.git xcloom-cli --no-default-features --locked
```

建议通过 Homebrew 或 `install.sh` 安装，而不是在浏览器中下载发布页的 `.tar.gz`：浏览器下载的文件带有隔离标记，macOS 需要联网核验公证，离线的 Mac 上会因此无法运行。

在任何包含 `.xcodeproj`、`.xcworkspace`、XcodeGen `project.yml`、Tuist `Project.swift` 或 `Package.swift` 的目录中直接运行，不需要先执行 `xcloom init`，也不会修改仓库里的任何文件：

```sh
xcloom build                             # 用直接构建引擎与本地跨工作树缓存编译
xcloom verify parity --repo .            # 对照 xcodebuild 核验直接引擎设置与产物（加 --full 做完整对比）
xcloom run                               # 构建、启动精简模拟器、安装运行并输出日志
xcloom hot --file App/Home.swift         # 把单个 Swift 文件编译为签名 .dylib 补丁（加 --reload 推送到运行中的模拟器）
```

验证跨工作树缓存只需构建一次，再给同一仓库新建第二个 worktree 执行构建。本机所有工作树共用 `~/.cache/xcloom` 下按仓库相对路径索引的内容寻址缓存，新工作树直接复用已编译产物，只执行未命中的步骤（见 [docs/direct-engine.md](docs/direct-engine.md)）；`xcloom build --local --explain-cache` 会列出每个未命中项及其原因。

```sh
git worktree add --detach ../wt2 && cd ../wt2 && xcloom build
```

需要核查本机 Xcode、签名证书与 App Store Connect 凭据时可运行 `xcloom doctor`。构建和发版命令支持 `--dry-run`，所有命令均支持 `--json` 结构化输出（退出码：`0` 成功、`1` 失败、`2` 参数错误）。

## 四条主路径

- **跨工作树直接构建、等价校验与远程缓存（`build`、`bench`、`verify parity`、`cache serve`）：** 直接调用 Xcode 自带的 `swiftc`、`clang`、`actool`、`ibtool`、`metal` 与 `xcstringstool`，以基于 APFS `clonefile(2)` 的内容寻址缓存跨 git worktree 复用产物（新工作树首次构建提速 `3.96x`–`51.5x`；Xcode 27.2 语料库上直接引擎编译通过 `28/34` 个有效签名 `.app`、`--engine auto` 通过 `30/34`），用 `verify parity` 对照 `xcodebuild` 核验构建等价，并支持自托管 HTTP 或 S3/R2 远程二级缓存（[docs/direct-engine.md](docs/direct-engine.md)、[docs/remote-cas.md](docs/remote-cas.md)）。
- **真机实时预览与单文件 `.dylib` 热补丁（`preview --live`、`hot`、`ota`、`tunnel`、`provision --dev-for`）：** 只重新编译改动的 Swift 文件并生成签名 `.dylib` 补丁（Food Truck 热态 `0.37 s`；Signal-iOS `1.93 s` 对比 `xcodebuild` `27.37 s`，提速 `14.2x`），在 `--hot-ready` 构建上同步热重载 `.xcstrings`/`.strings` 与资源改动（`14/14` 个 `iOS >= 17.0` 公开应用通过验证），扫码通过 HTTPS 安装独立的 `.dev` 版本，不覆盖真机上的 TestFlight 或正式版应用（[skills/xcloom/references/ota-and-cloudflare-tunnel.md](skills/xcloom/references/ota-and-cloudflare-tunnel.md)）。
- **排队裁剪模拟器、运行与测试（`sim`、`run`、`test`、`matrix`、`diff-ui`）：** 为模拟器冷启动排队，避免并行任务同时启动拖垮本机；默认在启动前停用 `150` 项闲置后台服务（默认保留推送、StoreKit、相册与 `24` 个核心守护进程，检测到应用依赖 WidgetKit/ActivityKit 时自动启用 `widgets`），`iPhone 18 Pro`（`iOS 27.3`）默认启动物理内存由 `2.72 GiB` 降至 `1.01 GiB`（`-63.0%`），守护进程由 `218` 降至 `91`（`-58.3%`）。支持 XCTest 与 SwiftPM 测试、四态界面拼图（默认浅色、深色、Compact SE、深色 + AX-XXXL；RTL 等其他状态通过 `--states` 指定）与 PR 视觉差分卡片。
- **上架预检、免弹窗签名与 TestFlight 发版（`testflight`、`preflight`、`sign`、`pack-ipa`、`car`、`xray`、`symbolicate`）：** `0.70 s` 打出 `85 MB` `.ipa`（`pack-ipa`），`0.43 s` 在内存中生成 Mach-O `CS_SuperBlob` 与 CMS 签名（`sign`），编译与检视 `Assets.car`（`car`），离线运行 `ITMS-*`、隐私清单与 `2.5.2` 检查（`preflight`）、包体符号可达性分析（`xray`，`0.37 s`）及 `.ips` 崩溃符号化（`symbolicate`，`41 ms` 对比 `atos` `501 ms`），以上耗时均在 macOS 上测得。在 Linux `x86_64` 上原生验证过的有 `car`、`sign`、`preflight`、`xray`、`symbolicate`、`upload-asc --dry-run` 与 `cache serve`。

## 实测基准

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xcloom-sim-slim.zh-dark@2x.png">
  <img src="docs/assets/xcloom-sim-slim.zh-light@2x.png" width="1200" alt="iPhone 18 Pro iOS 27.3 每台已启动模拟器内存与进程对比：默认 xcloom sim boot 将物理内存由 2.72 GiB 降至 1.01 GiB（-63.0%），守护进程由 218 降至 91（-58.3%）">
</picture>

*`iPhone 18 Pro`（`iOS 27.3`，启动后静置 `12 s`，两轮交替中位数，`ri_phys_footprint`）默认 `xcloom sim boot`（无需额外参数）对比原生启动的物理内存与守护进程数（[复现记录](docs/claims-ledger.md)）。*

### 四个公开 iOS 应用（`xcloom` 对比 `xcodebuild`）

耗时数据为 Mac15,14（Apple M3 Ultra、macOS 26.6.2、Xcode 27.1、`iphonesimulator` `arm64` Debug、`XCLOOM_NO_GLOBAL_CAS=1`，远程 SwiftPM 依赖预先解析）上的 3 轮中位数。在 Xcode 27.2（`27B52`）下，`tests/corpus/corpus.json` 覆盖 `41` 个固定提交的公开仓库（尝试构建 `34` 个原生 iOS 应用）：直接引擎编译出 `28/34`（`82.4%`）个有效签名 `.app`，其中 `19/34`（`55.9%`）与 `xcodebuild` 的递归 `.app` 文件清单零差异（最初 18 个原生应用的零差异通过率由 `5/18` 提至 `13/18`，即 `72.2%`），`--engine auto` 整体通过率为 `30/34`（`88.2%`）；另有 `14/14` 个 `iOS >= 17.0` 应用通过 `--hot-ready` 编译验证。原始 TSV 与逐应用明细见 [tests/corpus/bench/large-oss-direct-engine/](tests/corpus/bench/large-oss-direct-engine/) 与 [tests/corpus/bench/v0.11.2-baselines/](tests/corpus/bench/v0.11.2-baselines/)；在自己的仓库中可运行 `xcloom bench --repo . --rounds 2 --markdown` 直接复测。

| 公开仓库（固定提交） | 空缓存冷构 A（`wt1`） | 无改动重编 B（`wt1`） | 新建工作树 C（`wt2`） | 单行改动 D（`wt2`） |
| --- | ---: | ---: | ---: | ---: |
| `apple/sample-food-truck`（`3954a769e99f`） | `7.78 s` vs `23.90 s`（`3.07x`） | `0.22 s` vs `3.63 s`（`16.5x`） | `0.45 s`（`11/0`）vs `23.16 s`（`51.5x`） | `1.51 s` vs `5.43 s`（`3.60x`） |
| `Dimillian/IceCubesApp`（`98098b9c4b59`） | `26.85 s` vs `45.68 s`（`1.70x`） | `0.63 s` vs `12.08 s`（`19.2x`） | `1.00 s`（`63/0`）vs `45.97 s`（`46.0x`） | `3.30 s` vs `12.94 s`（`3.92x`） |
| `jellyfin/Swiftfin`（`5d48ca973c9e`） | `56.65 s` vs `70.55 s`（`1.25x`） | `2.03 s` vs `11.74 s`（`5.78x`） | `3.03 s`（`78/0`）vs `58.70 s`（`19.4x`） | `18.28 s` vs `32.83 s`（`1.80x`） |
| `wikimedia/wikipedia-ios`（`11a763dea0c8`） | `48.37 s` vs `62.34 s`（`1.29x`） | `9.70 s` vs `23.50 s`（`2.42x`） | `11.95 s`（`311/0`）vs `47.36 s`（`3.96x`） | `16.00 s` vs `23.96 s`（`1.50x`） |

### 子系统实测与 Linux 原生验证

以下每项指标均对应可运行脚本与 [docs/claims-ledger.md](docs/claims-ledger.md) 中的实测记录（macOS M3 Ultra，Xcode 27.1/27.2；Linux `x86_64`，32 核，`186 GiB` 内存，`rustc 1.98.0`）。

| 子系统 | 对照基线 | XCLoom |
| --- | --- | --- |
| 单文件 `.dylib` 热补丁（`xcloom hot`） | `xcodebuild` 重新构建 Signal-iOS（`85.4 MB`）：`27.37 s` | Food Truck 热态：`0.37 s`；Signal-iOS `89 KB` `.dylib`：`1.93 s`（`14.2x`） |
| `.xcarchive -> .ipa` 压包（`85 MB`，26 个嵌套包） | `ditto` + `codesign -s -` + `ditto`：`1.40 s` | `pack-ipa`（`64 MB` 分波 SIMD `zlib-rs`，ad-hoc）：`0.70 s`（`2.0x`） |
| Mach-O 与 CMS 签名（`85 MB`，27 个包） | `/usr/bin/codesign --force --deep -s -`：`0.35 s` | `xcloom sign`：CMS `0.43 s` / ad-hoc `0.35 s`（macOS）；Linux `x86_64` 原生通过 |
| 模拟器启动前裁剪（`iPhone 18 Pro`，`iOS 27.3`） | 原生：`2.72 GiB`，`218` 进程 | 默认（`xcloom sim boot`）：`1.01 GiB`（`-63.0%`）、`91` 进程（`-58.3%`）；`--for` 自动保留应用所需服务 |
| 远程二级缓存空机命中（`xcloom cache serve`） | 冷构：Food Truck `10.62 s`，IceCubesApp `38.11 s` | 命中 L2：Food Truck `5.67 s`（`1.87x`），IceCubesApp `10.50 s`（`3.63x`） |
| 包体 X-Ray（`149 MB` 合成 `.ipa`） | 外部 SaaS 或 `bloaty` + `periphery` | `xcloom xray`：`0.37 s`（macOS）；Linux `x86_64` 原生通过 |
| 崩溃符号化（`78 MB` `.dSYM`，64 个地址） | `/usr/bin/atos`：单次启动 `501 ms` | `xcloom symbolicate`：`41 ms`，符号名完全一致（macOS）；Linux `x86_64` 原生通过 |
| 工程增量扫描（`4,953` 文件，`78 MB`） | `git archive`：`295 ms` | `xcloom build --scan-only`：`85 ms`（git 索引已缓存） |

## 上真机与发版

以下两条命令需要苹果签名材料，同样不依赖 `xcloom init`：

- `xcloom preview --team-id <TEAM_ID>` 构建一份可与正式版并存的 `.dev` 应用，签名后给出 iPhone 扫码安装用的二维码。第一次运行前，先在交互式终端里执行一次 `xcloom sign import-keychain --team-id <TEAM_ID>`，把钥匙串里的开发证书导出给 XCLoom，并把手机的 UDID 加进 Development 描述文件（[真机前置条件](skills/xcloom/references/ota-and-cloudflare-tunnel.md)）。
- `xcloom testflight` 先离线预检、列出上传计划，加 `--allow-asc-writes` 才会真正上传。它从 `ASC_KEY_ID`、`ASC_ISSUER_ID`、`ASC_PRIVATE_KEY_PATH` 读取 App Store Connect API 密钥，还需要发布证书（`xcloom sign import-keychain --team-id <TEAM_ID> --include-distribution`，或用 `--p12` 与 `--profile` 指定）。

真机实时预览可直接运行 `xcloom preview --live`：未登录时默认经本地 Cloudflare quick tunnel 提供服务，先运行 `xcloom login` 后则改走 XCLoom 中继，手机离开 Mac 走蜂窝网络也能安装并接收热重载补丁。OTA 安装链接与 6 位配对码均为 24 小时有效；应用内的 Compare 可对比改动前后画面，Circle & Pin 可在多页圈选标注后经 `xcloom tunnel wait --for feedback --json` 回传意见与标注截图（[详见文档](docs/agent-setup.md#physical-iphone-live-preview-and-agent-feedback-loop)）。在苹果 Food Truck 示例上，用一台 iPhone 走 5G 连续改三次单文件，编译中位数 `560 ms`，从开始编译到设备确认的中位数 `4.45 s`，耗时主要在蜂窝网络（[原始记录](tests/corpus/bench/author-production-app/food-truck-5g-hot-reload-2026-12-04.tsv)）。

## 可选集成

以上所有构建、运行、热补丁、签名与发布能力均只需单个 CLI，不要求改动仓库、写配置文件或登录账号。以下集成均按需启用。

### 编程 Agent、MCP 与语义合并驱动

XCLoom 内置 JSON-RPC 2.0 stdio MCP 服务、Agent Skill 及 `.pbxproj` / `.xcstrings` 语义合并驱动，支持 Claude Code、Codex、Antigravity、Cursor、OpenCode、Zed、VS Code 与 Windsurf，可与苹果 `xcrun mcpbridge` 并行使用（完整步骤见 [docs/agent-setup.md](docs/agent-setup.md)）。

如果希望由编程 Agent 自动完成安装与仓库配置，可直接发送：

```text
Read https://xcloom.dev/agent-setup.md and set up XCLoom for this repository.
```

或按需手动配置：

```sh
xcloom init                                  # 可选：写入 .xcloom.json、.mcp.json、合并驱动，并安装用户级 Skill
xcloom mcp install --antigravity             # 直接写入全局 ~/.gemini/config/mcp_config.json
# 或显式为全部受支持客户端安装（仓库内配置加 Antigravity 的用户级配置）：
# xcloom mcp install --all
# xcloom skill install --all                 # 或指定 --claude --codex --antigravity --cursor --opencode
```

Claude Code（`.mcp.json` / `~/.claude.json`）、Antigravity（`~/.gemini/config/mcp_config.json`）与 Cursor（`.cursor/mcp.json`）的手动配置片段：

```json
{
  "mcpServers": {
    "xcloom": {
      "command": "xcloom",
      "args": ["mcp"]
    }
  }
}
```

Codex（`.codex/config.toml` 或 `~/.codex/config.toml`）：

```toml
[mcp_servers.xcloom]
command = "xcloom"
args = ["mcp"]
```

OpenCode（`opencode.json` 与 `.opencode/skills/`）可运行 `xcloom mcp install --opencode` 与 `xcloom skill install --opencode`（或 `--all`）。`xcloom mcp install` 改写前会先备份原文件，`xcloom mcp uninstall` 仅移除 `xcloom` 项。仓库内的配置只写 `xcloom` 命令名；用户级配置（`--global` 与 Antigravity）写入可执行文件的绝对路径，因为从 Dock 或访达启动的编辑器读不到终端的 `PATH`。

在干净的仓库中运行 `xcloom init` 后，`git status` 只多出三处改动：`.xcloom.json`、`.mcp.json` 和 `.gitignore` 新增的几行；仓库里已有其他 Agent 配置目录（如 `.cursor/`、`.codex/`）时，那里也会加入 MCP 配置。Skill 安装到本机各 Agent 自己的 skills 目录（加 `--repo-skills` 则放进仓库）；`.pbxproj` 与 `.xcstrings` 合并驱动配置在 `.git` 中；本机装有 Claude Code 时，还会在 `.claude/settings.local.json` 中加入一个 hook，在 Swift 文件修改后把它热重载到正在运行的 `xcloom dev` 会话（`--skip-claude-hook` 可跳过）。完成后需重启 Agent，它才会加载 MCP 服务。

`xcloom mcp` 默认只列出 11 个常用工具：构建、测试、模拟器、热重载、错误解释、日志、崩溃、符号化、预检、工具链与构建状态。`xcloom mcp --profile full` 或 `XCLOOM_MCP_PROFILE=full` 会列出全部工具；两种模式下所有工具都可以调用。

### XCLoom Cloud 与远端 MCP

XCLoom Cloud（`https://cloud.xcloom.dev`）在托管的 Mac 上构建，目前处于免费内测阶段。在网站上登录即可加入等待名单；如果有现有用户给的邀请码（每个只能用一次），兑换后马上就能用。每个已开通的账号可以生成 3 个邀请码；开通的账号满 200 个后，邀请码就不再开通新账号。免费额度为每月 `100 min` 托管构建时长、1 个私有仓库和 `5 GiB` 构建缓存，不用绑信用卡，也不需要其他付款方式。每次托管构建最长运行 `15 min`。账号开通后，用 `xcloom login` 登录，`xcloom build --remote` 就会把构建提交到云端。

托管构建不接收签名密钥：`xcloom build --remote` 会拒绝 `--p12`、`--cert`、`--key` 和 `--profile`，真机和 TestFlight 所需的签名都在你自己的 Mac 上完成。比如 `xcloom preview --remote` 在云端编译，`.dev` 应用的签名仍在本机进行。

在 GitHub Actions 里用托管的 Mac 跑任务，把 `runs-on` 写成 `xcloom-macos-m6`，且只写这一个标签，并先用 XCLoom GitHub App 连接仓库；属于个人 GitHub 账号的仓库，还要在 XCLoom Cloud 的 Repositories 页面装上 XCLoom Personal Runners 应用。

无法安装 CLI 的 Agent 可以连接远端 MCP 端点 `https://cloud.xcloom.dev/mcp`（MCP Streamable HTTP），通过其中的 `cloud_*` 工具处理构建、日志、预览与用量。支持 MCP 登录的客户端（Claude.ai 与各 Claude 应用、ChatGPT、Claude Code）只需要这个地址，不需要 token。在 Claude Code 里执行：

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp
```

然后输入 `/mcp`，在弹出的 XCLoom 页面登录并授权 `xcloom-cloud`。在各 Claude 应用和 ChatGPT 里，把这个地址添加为自定义连接器即可。

其他客户端需在 `Authorization: Bearer` 请求头中携带工作区 token。token 只能在浏览器中创建：登录 Console 后进入 Settings > Tokens（`https://cloud.xcloom.dev/settings/tokens`）；`xcloom login` 取得的凭据不能创建 token。`ci` scope 覆盖构建、日志与仓库相关工具，`cloud_ota_preview` 另需 `preview`，`cloud_quota` 另需 `billing`。

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp \
  --header "Authorization: Bearer $XCLOOM_TOKEN"
```

Codex 的配置写在 `~/.codex/config.toml`：

```toml
[mcp_servers.xcloom-cloud]
url = "https://cloud.xcloom.dev/mcp"
bearer_token_env_var = "XCLOOM_TOKEN"
```

Codex 调用 MCP 工具时最多等 `tool_timeout_sec`（未设置时为 60）。在 Codex 里调用构建工具，`wait_seconds` 请设为 40 或更小，或者给 `xcloom-cloud` 调大 `tool_timeout_sec`。

<details>
<summary>完整命令与 MCP 工具索引</summary>

| 分类 | CLI 子命令（`69`，见 `xcloom help --all`） | MCP 工具（`37`，见 `xcloom mcp --profile full`） |
| --- | --- | --- |
| 初始化、诊断与 Skill | `init`, `doctor`, `disk`, `explain`, `trace`, `toolchain`, `frameworks`, `lsp`, `bsp`, `completions`, `mcp`, `skill`, `telemetry`, `login`, `logout`, `whoami`, `context` | `xcloom_disk`, `xcloom_explain`, `xcloom_trace`, `xcloom_toolchain`, `xcloom_frameworks`, `xcloom_skill` |
| 构建、热补丁与测试 | `build`, `xcodebuild`, `bench`, `hot`, `bisect`, `run`, `dev`, `test`, `clean` | `xcloom_build`, `xcloom_hot`, `xcloom_test` |
| 界面矩阵、视觉差分与画布 | `matrix`, `diff-ui`, `canvas` | `xcloom_matrix`, `xcloom_diff_ui`, `xcloom_canvas` |
| 语义合并、帧率与掉帧探测、复现与沙箱 | `merge`, `feel`, `repro`, `branch`, `sandbox` | `xcloom_merge`, `xcloom_feel`, `xcloom_repro`, `xcloom_branch`, `xcloom_sandbox` |
| 远程 `.dev` 预览与隧道 | `preview`, `ota`, `tunnel` | `xcloom_ota`, `xcloom_tunnel` |
| 模拟器、E2E、UX 与日志 | `sim`, `e2e`, `ux`, `logs`, `macos-ui`, `device` | `xcloom_sim`, `xcloom_e2e`, `xcloom_ux`, `xcloom_logs`, `xcloom_device` |
| 资产目录与 SPM | `bundle-spm`, `car` | `xcloom_car` |
| 证书签发、签名与压包 | `provision`, `sign`, `stamp-archive`, `pack-ipa` | `xcloom_provision`, `xcloom_sign` |
| 预检、验证、CI 与发布 | `preflight`, `verify`, `ci`, `archive`, `testflight`, `upload-asc`, `record` | `xcloom_preflight`, `xcloom_verify`, `xcloom_ci`, `xcloom_testflight` |
| 包体 X-Ray、启动重排与崩溃 | `xray`, `order-profile`, `crash`, `symbolicate` | `xcloom_xray`, `xcloom_order_profile`, `xcloom_crash`, `xcloom_symbolicate` |
| 云端构建、状态与缓存 | `builds`, `cache`（旧名 `cache-why`、`cas`、`cas-serve`、`cas-gc` 仍可用）, `usage`, `tokens`, `status` | `xcloom_status`, `xcloom_cas_gc` |

</details>

## 升级与卸载

用原来的安装方式升级，然后重启正在运行 `xcloom mcp` 的编辑器（已启动的 MCP 服务在重启前仍使用旧版本）：

```sh
brew upgrade xcloom                              # Homebrew
curl -fsSL https://xcloom.dev/install.sh | sh    # install.sh 会替换 ~/.local/bin/xcloom
```

卸载时，先在每个运行过 `xcloom init` 的仓库中清理配置（此时 xcloom 仍需可用），再删除用户级配置、可执行文件与本地状态：

```sh
xcloom mcp uninstall --all                       # 在每个仓库中运行
git config --remove-section merge.xcloom-pbxproj
git config --remove-section merge.xcloom-xcstrings
xcloom mcp uninstall --all --global              # 运行一次，清理用户级配置
brew uninstall xcloom                            # 或 rm ~/.local/bin/xcloom
rm -rf ~/.config/xcloom ~/.xcloom ~/.cache/xcloom
```

<details>
<summary>合并规则、Claude Code hook、Skill 与其他文件</summary>

- 在每个仓库中删除 `*.pbxproj merge=xcloom-pbxproj` 与 `*.xcstrings merge=xcloom-xcstrings` 两行：`xcloom init` 写在 `.git/info/attributes`，`xcloom merge install-git-driver` 写在 `.gitattributes`。若不删除，卸载 xcloom 后 `git merge` 会对每个改动过的 `.pbxproj` 或 `.xcstrings` 文件报冲突。
- 删除 `.claude/settings.local.json` 中的 `__agent-hook` 项；不再使用时一并删除 `.xcloom.json`。
- `~/.config/xcloom` 存放 `config.json` 与 `telemetry.json`，`~/.xcloom` 存放 Cloud 登录信息 `cloud.json`，`~/.cache/xcloom` 存放构建缓存、签名材料与辅助程序。设置过 `XCLOOM_CACHE_DIR` 时，该目录也需删除。
- Skill 是以 `xcloom` 开头的目录：`xcloom init` 与 `xcloom skill install --global` 装在 `~/.claude/skills/`、`~/.codex/skills/`、`~/.cursor/skills/`、`~/.gemini/config/skills/`、`~/.config/opencode/skills/` 与 `~/.agents/skills/`；`xcloom init --repo-skills` 与 `xcloom skill install` 装在仓库内的 `.claude/skills/`、`.agents/skills/`、`.cursor/skills/` 与 `.opencode/skills/`。
- 被修改过的编辑器配置旁留有 `*.xcloom-backup-<unix 秒>` 备份。

</details>

## 文档索引

- **[xcloom.dev](https://xcloom.dev)：** 产品主页、实测数据与安装脚本。
- **[Agent 接入指南](docs/agent-setup.md)：** 为 Claude Code、Codex、Antigravity、Cursor 与 OpenCode 配置 CLI、MCP 服务与 Skill。
- **[直接构建引擎](docs/direct-engine.md)：** `xcloom build` 如何不经 `xcodebuild` 编译工程，以及支持哪些构建规则。
- **[远程二级缓存](docs/remote-cas.md)：** 用 `xcloom cache serve` 或 S3、R2、共享目录在多台机器与 CI 之间共享构建产物。
- **[系统架构](docs/architecture.md)：** 各子系统如何协作，供贡献者阅读。
- **[跨网 OTA 与隧道](skills/xcloom/references/ota-and-cloudflare-tunnel.md)：** 把 `.dev` 构建装到不在同一网络的手机上，并向它推送实时补丁。
- **[实测台账](docs/claims-ledger.md)：** 文档中每个数字对应的脚本与实测记录。
- **[工作树缓存](docs/worktree-cache.md)** 与 **[测试与验证](docs/testing.md)：** `xcodebuild` 引擎的跨工作树缓存，以及如何运行基准与验证脚本。
- **[匿名统计说明](docs/telemetry.md)** 与 **[许可协议说明](docs/licensing.md)：** 默认关闭的匿名统计开关与开启后的字段范围，以及各部分适用的许可协议。

## 范围、匿名统计与许可

**支持平台与工程结构。** 覆盖 `ios`（也接受 `ipados` 这一写法）、`ios-simulator`、`visionos`、`tvos`、`macos` 与 `watchos`，支持 `app-store`、`ad-hoc`、`development` 与 `enterprise` 导出方式。按 `.xcode-version`、`.xcloom.json` 或 `--xcode` 从 `/Applications/Xcode*.app` 选择版本，发版时优先使用正式版 GM 而非 Beta。识别 `.xcodeproj`、`.xcworkspace`、XcodeGen `project.yml`、Tuist `Project.swift`、预生成的 CocoaPods 工程、SwiftPM `Package.swift`，以及位于 `ios/`、`iosApp/`、`apple/`、`macos/` 子目录下的工程（React Native、Expo、Flutter 与 KMP 仓库仅按子目录名识别，不调用其自身工具链）。

**实验性能力。** 无头 Canvas 分支图（`canvas`）与 `iPhone Duo` 双屏检查（依赖 iOS 27.1 SDK）目前由测试工程与模拟输入覆盖，尚未在真机或真实 Apple 服务 CI 上做端到端验证。

**匿名统计。** CLI 匿名统计默认关闭（opt-in），在交互式开发机与 CI 中均不上报、不打印 `stderr` 提示，也不创建 `~/.config/xcloom/telemetry.json`。仅在显式执行 `xcloom telemetry on` 或设置 `XCLOOM_TELEMETRY=1` 时开启；`xcloom telemetry off`、`DO_NOT_TRACK=1`、`XCLOOM_NO_TELEMETRY=1` 及 CI 环境变量始终优先生效。开启后仅采集 32 项字段白名单，90 天后自动删除，不采集源码、文件路径、项目名、凭据、原始 `stderr` 或客户端 IP（实现见 [crates/xcloom-cli/src/telemetry.rs](crates/xcloom-cli/src/telemetry.rs)，规范见 [docs/telemetry.md](docs/telemetry.md)）。如需在关闭统计的情况下本地排查直接构建引擎回退原因，可运行 `xcloom verify parity --redact-report <file>`。

**许可协议。** 按组件分别授权（详见 [docs/licensing.md](docs/licensing.md) 与 [NOTICE](NOTICE)）：
- **Agent Skill（`skills/`）与插件清单：** Apache-2.0（[skills/LICENSE-APACHE](skills/LICENSE-APACHE)、[LICENSE-APACHE](LICENSE-APACHE)）。
- **CLI 与核心引擎：** FSL-1.1-ALv2（Fair Source，发布两年后自动转为 Apache-2.0；见 [LICENSE](LICENSE)、[LICENSE-FSL-1.1-ALv2](LICENSE-FSL-1.1-ALv2)）。个人使用、开源项目及企业内部研发与 CI 均免费；未经商业授权，不得作为竞争性商业产品或托管服务对外提供。
- **商业扩展（不在本仓库中）：** 专有许可（`LicenseRef-XCLoom-Proprietary`）。商业授权联系：`maintainers@xcloom.dev`。

**参与贡献。** 提交 PR 前需要运行的检查见 [CONTRIBUTING.md](CONTRIBUTING.md)。
