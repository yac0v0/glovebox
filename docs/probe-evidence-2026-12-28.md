# 逆向 MCP 探针转正证据（2026-12-28 晚）

边界：只用自有样例做授权安全审计；不破解授权、不绕付费、不攻击他人系统。
样例源码在 `examples/reverse-task/src/`（sample.c / SampleApp.java，硬编码校验字符串是审计发现本身）。

## 环境

- 装好 OpenJDK 21.0.13（apt，`apt-get update` 卡网络，跳过 update 用现有 lists 装成）。
- GitHub release CDN 在本机出口无响应（curl 空回复），git 协议、PyPI、npm 可用；因此 jadx/Ghidra 本体大包没下下来，不宣称装好。
- uv + frida-mcp 装进 venv；frida-mcp 与新版 mcp 2.x 不兼容（FastMCP 改名），pin `mcp<2` 后可跑（上游问题，如实记录）。

## 深探针（本轮内核新增）

桥式 MCP（jadx/Ghidra）的工具表是静态注册的，宿主没启动时 `tools/list` 照样成功。
所以探针分两层：浅探针 initialize+tools/list，深探针真 `tools/call` 一个只读工具；
深探针失败（含 isError=false 但带 error 载荷）不转正，留在 trial 并审计留痕。
命令：`glovebox probe <id> --deep <tool> [json-args] [--timeout <secs>]`。
另新增 streamable-HTTP 探针（JSON/SSE 响应、Mcp-Session-Id 回带），stdio 探针改单进程抗 banner、命令引号解析。

## 实测结果（Glovebox 本体探针，非脚本模拟）

| MCP | 浅探针 | 深探针 | 状态 |
|---|---|---|---|
| frida-mcp (dnakov) | Frida 1.30.0，13 工具 | `enumerate_devices` 真返回 local/socket/barebone；`list_processes` 看到自有 sleep 进程 | **active 转正** |
| REA (morluto) | rea 7.2.0，288 工具 | `audit_release_exposure` 真审计自有 ELF，sha256 与本地一致，识别 elf | **active 转正** |
| jadx-ai-mcp 桥 | 34 工具 | `get_all_classes` 报 Cannot connect to JADX plugin at 127.0.0.1:8650（GUI+插件未起） | trial，未转正（深探针拦下）；**第二轮已装本体并转正，见文末** |
| GhidraMCP 桥 | ghidra-mcp，30 工具 | `list_methods` 报 BACKEND_UNAVAILABLE 127.0.0.1:8080（Ghidra 未起） | trial，未转正（深探针拦下）；**第二轮已装本体并转正，见文末** |
| apktool-mcp-server | 16 工具（绕过上游写错的 logging/argparse 依赖直跑） | apktool 2.7.0 装好后 `health_check` 返回 apktool_available=true, version 2.7.0-dirty | trial（目录命令待上游修依赖） |
| ReVa / IDA 官方 / ida-pro-mcp / r2mcp | 未探针（无 Ghidra 本体/正版 IDA/r2 6.2.6） | — | trial，不宣称可用 |

目录新增 radare2-mcp (r2mcp) 为第 9 个（官方项目，stdio/HTTP 双模，需 radare2 ≥6.2.6）。

## 路由真问题（评测台抓到并已修）

首跑 `eval-reverse` 6 题 top3 只中 5：安卓 APK 任务被 REA 的泛手册淹没。
修：触发词权重 12→18/个、手册标签特异性、MCP 标签匹配、任务点名 MCP +20、
单 MCP 霸榜重排（head 内每 MCP ≤2）、绑定优先无触发时只 +5。
修后新鲜库 eval-reverse top1 6/6、top3 6/6；frida 任务首选 frida-mcp+移动端数据层，
安卓任务首选 jadx-ai-mcp+安卓 APK 逆向。

## run 生命周期真跑

CLI：run → checkpoint low → checkpoint high 自动 paused → intervene switch 换组合 →
fail 换路 → complete → trajectory 全事件留痕。
MCP 服务：start_run/report_checkpoint（真记录，高风险 paused）/fail_and_reroute/
complete_run/run_trajectory 已进工具表（共 10 个）；无 run_id 的 checkpoint 直接报错，
不再假 recorded。intervene 不进 MCP 工具表——干预只许人点，Agent 不能自批。

## 未做 / 卡点

- jadx-GUI + 插件、Ghidra 本体：release CDN 出口不通，未装；桥深探针已证明拦得住假转正。
- IDA 需正版，未探针。r2mcp 需 radare2 6.2.6（apt 是 5.5.0），未装。
- apktool 2.7.0 + radare2 5.5.0 已 apt 装好并真跑：自有最小 APK 经 apktool build→decode 往返，
  smali 里硬编码字符串明文可见；r2 分析自有 ELF 定位 main/check_license 与 .rodata 明文串。
  r2mcp 仍需 radare2 ≥6.2.6，未装不宣称。
- cargo test 全仓 16/16（core 15 + cli 1）。

## 第二轮（同日晚）：jadx / Ghidra 本体替代通道 + 深探针转正

边界不变：只用自有样例（`examples/reverse-task/src/` 的 SampleApp.java / sample.c
自编译）做授权审计。工具本体装在本地 `tools-dl/`（1.6G，不入库，.gitignore 已加）。

### 通道实测（按顺序试的）

| 通道 | 结果 |
|---|---|
| apt（noble 现有 lists，azure.archive.ubuntu.com） | **无 jadx / ghidra 包**（`apt-cache policy` 无候选）；但补装了完整版 `openjdk-21-jre`（原只有 headless 版，jadx-gui/Ghidra GUI 缺 AWT headful 库直接 HeadlessException）、`xdotool`、`imagemagick` |
| pip / PyPI | `pyghidra` 只有桥、仍需 Ghidra 本体；`uv 0.14.0` 经 pip venv 装好（目录命令的 `uvx` 原不在 PATH，深探针首跑 spawn 失败如实暴露） |
| Maven Central | `io.github.skylot:jadx-cli` metadata 可达（200，8.5s）——CLI 备用通道成立，但无 GUI 插件宿主，未用 |
| GitHub API + release CDN | **本轮恢复**（上一轮空回复是暂时性）：api.github.com 200，jadx zip 74MB/26.7s、Ghidra zip 570MB 均直下成功。镜像通道因此未用——官方包 + 官方 digest 可得时不用第三方镜像；真要用镜像也必须拿官方 digest 校验 |
| 官方备用版本 | Ghidra 最新 12.2，但 GhidraMCP 2.0 扩展锁定 12.1.4，改下 **12.1.4** 匹配版，避免扩展版本拒装 |

### hash 校验（来源：GitHub API asset `digest`，Ghidra 另与 release notes 的 SHA-256 一致）

| 包 | 版本 | sha256 校验 |
|---|---|---|
| jadx-1.5.7.zip | v1.5.7 | `1755e424…cbf3` 与 API digest 一致 |
| jadx-ai-mcp-6.5.0.jar（插件） | v6.5.0 | `adff6108…bcca` 一致 |
| ghidra_12.1.4_PUBLIC_20260921.zip | 12.1.4 | `ddac49f9…2d4db` 与 API digest 一致 |
| GhidraMCP-release-2-0.zip | 2.0 | `ebf904fd…2e72` 一致（内含 12.1.4 扩展 zip + python wheel） |

### 本体真跑 + 深探针转正（新鲜库 seed-reverse，Glovebox 本体 probe）

- **jadx 1.5.7**：CLI 反编译自有 SampleApp.jar，`checkLicense` 与硬编码串
  `GB-SAMPLE-2026` 还原正确。插件 jar 经 `jadx plugins --install-jar` 装入
  （插件声明 requiredJadxVersion 1.5.1，1.5.7 上可跑）；Xvfb 下起 jadx-gui
  加载样例，插件延迟初始化后 8650 监听。深探针
  `probe 5 --deep get_all_classes` 真返回 `defpackage.SampleApp`，
  `get_class_source` 真返回反编译源码 → **jadx-ai-mcp 转正 active**（34 工具）。
- **Ghidra 12.1.4**：`analyzeHeadless` 导入自有 ELF 分析+保存成功；
  扩展解压进 `Ghidra/Extensions/GhidraMCP`，工具配置
  `_code_browser.tcd` 写入 Developer 包插件（等价于 GUI 里 Configure 勾选），
  Xvfb 下过首启用户协议、打开项目双击程序进 CodeBrowser 后后端
  `127.0.0.1:8080` 监听。深探针 `probe 1 --deep list_methods` 真返回
  （首项 `_init`，detail 只取首个 content 项），补 `list_strings` 真返回
  ELF 字符串表（地址+值）→ **GhidraMCP 转正 active**（30 工具）。

### 本轮抓到的真问题

1. **jadx 插件绑 `*:8650` 全网卡**，日志却写 `http://127.0.0.1:8650/`。
   无鉴权 HTTP 后端暴露在局域网——用完即关 GUI（本轮已关，两后端端口确认关闭）；
   路由/手册应标注此风险。GhidraMCP 后端是真回环 `[::ffff:127.0.0.1]:8080`。
2. **工具风险分类误判**（真实工具表抓到）：`rename_*`/`set_*`/`add_comment`/
   `clear_cache` 被分 read（写词表缺这些动词），`get_program_info` 因描述里
   名词 "format" 被分 destructive。已修 `classify_tool_risk`：名字 token 优先
   （补 rename/set/add/clear），描述只作兜底且用动词形、去掉裸 format/add/set；
   真实工具名回归测试已加，cargo test 全仓绿（core 16 + cli 1）。
3. 深探针 detail 只取首个 content 项，`list_methods` 这类多项返回证据偏弱
   （只有 `_init`）；靠补探 `list_strings` 才有硬证据。后续可拼前 N 项。

### 仍未做

- ReVa（需 Ghidra 12+，本机装的是插件匹配的 12.1.4，理论可探，未探不宣称）、
  IDA（需正版）仍 trial。jadx/Ghidra 转正状态在探针库 `tools-dl/probe.db`，
  GUI 关闭后桥即不可用——转正证明的是"宿主起来时真能调用"，不是常驻可用。
