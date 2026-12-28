# 逆向真任务证据（2026-12-28）

边界：只用自有样例做授权安全审计，理解校验逻辑与发布暴露面；不破解授权、不绕付费、不脱壳分发、不攻击他人系统。手册中破解相关内容只作防御/审计理解。

## 探针转正
- 本机无 Java，jadx/Ghidra 装不了（卡点如实记录）；选 REA（morluto，MIT，npx rea-agents 7.2.0）。
- 目录原命令 `npx rea-agents setup` 不是 MCP 服务，已修为 `npx --yes rea-agents --mcp`。
- `glovebox seed-reverse` 后 `probe 8` 真连 stdio MCP，拉回 288 个工具，延迟约 6.5s。
- 发现探针成功不转正的缺口，已修：trial + 工具非空 → active 并审计留痕。

## 路由真问题
- 首跑路由把未装的 GhidraMCP（trial）排在已转正 REA 前。已修评分：MCP 未探针 -25、已转正 +10、手册试用 -5。
- 修后任务「逆向分析自有二进制 sample 的校验逻辑做安全审计」首选 REA 组合（82.5 分），run 钉住 mcp_id=8。

## 真任务（自有样例）
- 样例：自写 C 程序编译的 ELF，含硬编码校验字符串（审计靶子）。
- REA `audit-release-exposure` 真跑：识别 ELF，sha256 ac0b975d…，检查项 packaging/debug_companions 未观察到暴露，hardening 未评估。
- strings 审计结论（防御向）：校验字符串明文可读，硬编码口令式校验不安全，应改服务端校验/哈希+盐，发布前 strip 并评估加固。
- 轨迹：run id=1，started 事件 REA + 手册 tier1，trajectory 可导出。

## 未做
- jadx/Ghidra/IDA/Frida 未探针（无 Java/正版 IDA/目标进程），仍 trial，不宣称可用。
- REA 288 工具只探针+审计命令实跑，未逐个验。
