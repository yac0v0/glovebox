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
| jadx-ai-mcp 桥 | 34 工具 | `get_all_classes` 报 Cannot connect to JADX plugin at 127.0.0.1:8650（GUI+插件未起） | trial，未转正（深探针拦下） |
| GhidraMCP 桥 | ghidra-mcp，30 工具 | `list_methods` 报 BACKEND_UNAVAILABLE 127.0.0.1:8080（Ghidra 未起） | trial，未转正（深探针拦下） |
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
