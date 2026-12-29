# 逆向垂直整合（2026-12-28）

先拿逆向做垂直：真实逆向 MCP 目录 + 用户 Skill 包蒸馏手册 + 独有闭环机制。
种子命令：`glovebox seed-reverse`（9 MCP 以 trial 入库，未探针不宣称可用；19 本手册多对多绑定，含 radare2 手册与通用兜底，每 MCP 至少一本绑定）。

## 逆向 MCP 目录（真实项目）

| MCP | 地址 | 工具面 | 备注 |
|---|---|---|---|
| GhidraMCP (LaurieWired) | github.com/LaurieWired/GhidraMCP | decompile/list_methods/strings/xrefs/rename，约14工具，~10k★ | Ghidra 插件+Python 桥，本地 HTTP 无鉴权须绑 127.0.0.1；二进制字符串可带提示注入 |
| ReVa | github.com/cyberkaida/reverse-engineering-assistant | Ghidra MCP，小工具+上下文碎片，86 工具 | **已深探针转正**（v7.3.2 headless stdio `uvx --from reverse-engineering-assistant mcp-reva`；需 GHIDRA_INSTALL_DIR+匹配扩展+JDK21；GUI assistant 模式 http 8080 为备选未探） |
| ida-pro-mcp (mrexodia) [trial，未探针] | github.com/mrexodia/ida-pro-mcp | 约50工具 decompile/disasm/xrefs/patch/py_eval，~13k★ | 需正版 IDA，13337/mcp |
| IDA MCP 官方 [trial，未探针] | github.com/HexRaysSA/ida-mcp | 官方 IDA MCP | Hex-Rays 出品 |
| jadx-ai-mcp + jadx-mcp-server | github.com/zinja-coder/jadx-ai-mcp | JADX-GUI 插件，rename/xref/debug，~3k★ | 适配器 34 工具 |
| apktool-mcp-server | github.com/zinja-coder/apktool-mcp-server | decode/rebuild APK | Android 套件一员 |
| frida-mcp (dnakov) | github.com/dnakov/frida-mcp | Frida stdio MCP，动态 hook | 执行目标进程，高风险检查点 |
| REA (morluto) | github.com/morluto/rea | 二进制/Electron/.NET/APK/固件一站 MCP+CLI，MIT | `npx rea-agents setup` |

未核实不入库：radare2/x64dbg/Binary Ninja 的 MCP（目录文章有提，本轮未逐个核工具清单）。

## 用户 Skill 包盘点（沙箱审查，未执行任何脚本）

| 包 | 内容 | 处理 |
|---|---|---|
| 逆向10本实战包 | re-mindset/re-playbook/native-license/dotnet/engine-asset/mobile-data/protocol/vmprotect/wasm-jsvmp/web-js | 全部蒸馏入库，质量最高 |
| 精选7本（3包重复+1包内含） | 去混淆/VM字节码/反调试/UPX/通用逆向/保护绕过/dotnet-dnspy | 去重蒸馏入库 |
| 无敌逆向渗透skills（801条目/实数73本） | asm-analysis/ida-reverse/apk-reverse/CTF编排等，含 .ps1/.py/.bat 脚本与 keystore | 2026-12-28 逐本安全扫完成：53本蒸馏入库、20本隔离登记（`glovebox seed-wudi`），见 docs/wudi-pack-audit-2026-12-28.md |
| src-hunter（3204文件） | SRC/众测五阶段+19攻击类+字典 | 蒸馏为渗透相邻探路手册 1 本 |
| 光头强65技能包 | 多为办公/红队 artex 系列，含 rea/binary-emulation | 非逆向垂直，暂不入库 |
| 逆向skills.rar（592条目/9本） | akamai/captcha/iv8/trace/wechat小程序等，含大量脚本与 .git | libarchive 只读审查完成：1本蒸馏入库、8本隔离登记，同上证据文档 |

危险信号说明：md 内 curl/base64/password 等多为逆向语境词，非恶意载荷；真正的风险面是无敌包里的可执行脚本与 keystore，已隔离未跑。路径穿越检查 0 命中。

## 同类对照：他们有→我们学；他们缺→我们补

| 同类 | 他们有（已借鉴落实） | 他们缺（Glovebox 独有补齐） |
|---|---|---|
| SkillRoute（索引/排序/置信度/证据/评测） | Candidate.confidence 置信度；evaluate_route 评测台（top1/top3/未命中名单） | 只递说明书不执行：我们有 run 闭环、失败自动换路、玻璃干预 |
| SkillRelay（轨迹/经验学习/审核/版本分发） | run_trajectory 轨迹导出；手册 version 字段+审核入库状态机 | 经验不回流排序：我们组合成功率独立记并直接改路由分 |
| AI Capability Registry（注册/路由/可信来源） | source_trust 来源分级（builtin/manual/ai_draft） | 注册表不看执行：我们检查点暂停、高风险强制人工决定 |
| MCP Skills Registry（注册/调用/隔离/审计） | isolation_policy 按工具风险分级；审计+轨迹留痕 | 隔离是静态的：我们链式调用深度≤3、权限只缩不放、每跳留痕并拦截扩权 |

独有四件（本轮全部进内核并有测试）：
1. 玻璃手套干预：start_run/report_checkpoint（高风险自动暂停）/intervene（继续/换组合/中止），Agent 不能自批。
2. 失败自动换路：fail_and_reroute 按梯队向外走（绑定→同标签→相邻标签探路→通用），已试组合永不重试，全试完 exhausted 汇总。
3. MCP×Skill 组合级多样性：同手册多 MCP 优先、组合成功率独立记、多样性探索分（防早期赢家饿死其他组合）、同手册霸榜重排（梯队内最多2个）。
4. 链式调用：chain_call 深度上限3、权限只缩不放、断链/扩权拦截留痕。

评测台本轮抓到两个真问题并已修：触发词命中未进评分（专手册与泛手册同分）、同手册多组合霸榜。修后固定评测 3/3 top3。

## 边界

- 目录 MCP 全部 trial 未探针：装好后 `probe <id>` 真探针才转正，不宣称已可用。
- 手册为蒸馏版（触发/标签/绑定/验收），全文在用户原始包；整包原文入库需逐本审核（尤其带脚本的无敌包）。
- 逆向用途限授权样本/CTF/自有程序分析；手册验收均要求证据链。
