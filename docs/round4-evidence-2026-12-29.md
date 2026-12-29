# Round4 无人值守证据（2026-12-29，社会实践实测，mock 不算）

## GhidraMCP 7.3.0 评估
- 230 工具目录，默认懒加载 listing/function/program 79 端点+8 静态，其余按需注册；search_tools 搜全目录返回 load_tool_group；忽略 tools/list_changed 的客户端看不见后注册工具，需 --no-lazy 或重列。要求 Ghidra 12.2/Java 25（本机现 Ghidra 12.1.4/Java21，未升级未宣称兼容）。
- Glovebox 适配：探针识别 capabilities.tools.listChanged 与 search_tools，自动 catalog 探针（query="" limit=500）提取全目录名，probe_notes 摊开懒加载警告；stdio+HTTP 双通道。

## 落地
- 未知命令 exit 2、空任务 route/run 报错 exit 1、broken pipe exit 0 不 panic。
- IDA 两行显式 trial 未探针标注。
- 准入门：propose kind 白名单/必填/add_mcp name+command 校验；幂等：重复 pending 提案同 id、重复批准不重复建、重复拒绝/回滚幂等；回滚：rollback-mcp->disabled、rollback-skill->pending_review（CLI）。
- 桌面：前端 invoke 真数据此前已接，本轮未改；真 Tauri 窗口仍未实测（缺 gdk/webkit-dev），不宣称。

## 实测（真实进程/真实样例）
- cargo test --workspace：21 core +1 cli 全过。
- CLI：bogus exit=2；route "" / run 空 exit=1；list|head pipe_exit=0；eval-reverse top1/top3 10/10；doctor ok 101 手册/28 隔离/108 绑定。
- 懒加载真实 stdio MCP 样例（examples/lazy-mcp/lazy_server.py）：probe tools/list=87（79+8）、list_changed=true、lazy_catalog=true、search_tools catalog=230；rollback 两次幂等。
- 真任务：自有 sample.c 编译 ELF，strings 见 GB-SAMPLE-2026 明文校验串（防御结论同前）；route 首选 r2mcp+radare2 手册 tier1。
