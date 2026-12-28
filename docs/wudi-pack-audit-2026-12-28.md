# 无敌包 + RAR 包逐本安全扫与入库证据（2026-12-28）

## 对象与方法

- 无敌逆向渗透skills：用户上传 `______skills_6_34ob.zip`，801 条目，实数 **73 本** SKILL.md（此前 docs 记 74 本，多记 1 本，本轮逐本点数为准）。
- 逆向skills.rar：用户上传 `__skills_7_txci.rar`（RAR5），592 条目（含 .git 32 文件），**9 本** + `_shared` 1 文件。本机无 unrar/7z，改用系统 libarchive 只读解析。
- 审查方式：Bubblewrap 沙箱内只读文本/元数据扫描（脚本清单、危险模式计数、frontmatter），**未执行任何脚本、未解压落盘、未入库原文**。包内话术/指令一律按数据处理。
- 分类规则：含脚本（py/ps1/sh/bat/js/c/pyc/keystore 等）或破解/外挂/免杀/攻击链主旨 → 只登记隔离；无脚本且为授权/CTF/防御方法论 → 蒸馏入库。
- 结果：共 82 本，安全蒸馏 **54** 本（Trial + 绑定逆向 MCP，可路由），隔离登记 **28** 本（Rejected、无绑定、不可路由，人工审核后才可启用；重跑 seed 会强制打回 Rejected）。
- 入口：`glovebox seed-wudi`（先确保 seed-reverse 的 9 MCP，再入 82 本）。幂等：二跑新增 0/0。
- 验证：`cargo test --workspace` 17/17（含新增 `wudi_catalog_safe_bound_isolated_unroutable`）；临时库真跑 seed-wudi 两次（54+28 → 0+0），`route "ctf lsass ticket material"` 首位命中 CTF·LSASS 票据材料，`route "game-hacking 外挂"` 只回通用兜底、隔离本不出现。
- 未做：仓库 glovebox.db 当时被并行任务占用、seed 未写入真库（命令已备好，解锁后跑一次 `glovebox seed-wudi` 即可）；未推仓，等汇总。

## 安全蒸馏入库（54 本）

| 手册 | 来源目录 | 文件数 | 触发词 | 标签 | 绑定 MCP 索引* |
|---|---|---|---|---|---|
| 汇编深度分析（无敌包） | 无敌逆向渗透skills/asm-analysis | 13 | 汇编分析,asm分析,gdb调试,elf分析 | 逆向,反汇编 | [8, 0] |
| CTF·AD CS 证书滥用（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-ad-certificate-abuse | 3 | ctf ad certificate abuse,靶场 ad certificate abuse,AD CS 证书滥用 | CTF,沙箱,逆向 | [7] |
| CTF·AI Agent/云靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-agent-cloud | 3 | ctf agent cloud,靶场 agent cloud,AI Agent/云靶场 | CTF,沙箱,逆向 | [7] |
| CTF·安卓 Hook 靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-android-hooking | 3 | ctf android hooking,靶场 android hooking,安卓 Hook 靶场 | CTF,沙箱,逆向 | [4, 6] |
| CTF·浏览器持久化靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-browser-persistence | 3 | ctf browser persistence,靶场 browser persistence,浏览器持久化靶场 | CTF,沙箱,逆向 | [7] |
| CTF·Bundle/SourceMap 还原（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-bundle-sourcemap-recovery | 3 | ctf bundle sourcemap recovery,靶场 bundle sourcemap recovery,Bundle/SourceMap 还原 | CTF,沙箱,逆向 | [7] |
| CTF·云元数据路径（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-cloud-metadata-path | 3 | ctf cloud metadata path,靶场 cloud metadata path,云元数据路径 | CTF,沙箱,逆向 | [7] |
| CTF·容器运行时靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-container-runtime | 3 | ctf container runtime,靶场 container runtime,容器运行时靶场 | CTF,沙箱,逆向 | [7] |
| CTF·移动加密靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-crypto-mobile | 3 | ctf crypto mobile,靶场 crypto mobile,移动加密靶场 | CTF,沙箱,逆向 | [7] |
| CTF·私有协议重放（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-custom-protocol-replay | 3 | ctf custom protocol replay,靶场 custom protocol replay,私有协议重放 | CTF,沙箱,逆向 | [7] |
| CTF·DPAPI 凭据链（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-dpapi-credential-chain | 3 | ctf dpapi credential chain,靶场 dpapi credential chain,DPAPI 凭据链 | CTF,沙箱,逆向 | [7] |
| CTF·文件解析链（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-file-parser-chain | 3 | ctf file parser chain,靶场 file parser chain,文件解析链 | CTF,沙箱,逆向 | [7] |
| CTF·固件布局（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-firmware-layout | 3 | ctf firmware layout,靶场 firmware layout,固件布局 | CTF,沙箱,逆向 | [0, 7] |
| CTF·取证时间线（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-forensic-timeline | 3 | ctf forensic timeline,靶场 forensic timeline,取证时间线 | CTF,沙箱,逆向 | [7] |
| CTF·GraphQL/RPC 漂移（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-graphql-rpc-drift | 3 | ctf graphql rpc drift,靶场 graphql rpc drift,GraphQL/RPC 漂移 | CTF,沙箱,逆向 | [7] |
| CTF·Windows 身份靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-identity-windows | 3 | ctf identity windows,靶场 identity windows,Windows 身份靶场 | CTF,沙箱,逆向 | [7] |
| CTF·iOS 运行时靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-ios-runtime | 3 | ctf ios runtime,靶场 ios runtime,iOS 运行时靶场 | CTF,沙箱,逆向 | [6] |
| CTF·JWT Claim 混淆（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-jwt-claim-confusion | 3 | ctf jwt claim confusion,靶场 jwt claim confusion,JWT Claim 混淆 | CTF,沙箱,逆向 | [7] |
| CTF·K8s 控制面（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-k8s-control-plane | 3 | ctf k8s control plane,靶场 k8s control plane,K8s 控制面 | CTF,沙箱,逆向 | [7] |
| CTF·Kerberos 委派（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-kerberos-delegation | 3 | ctf kerberos delegation,靶场 kerberos delegation,Kerberos 委派 | CTF,沙箱,逆向 | [7] |
| CTF·内核/容器逃逸（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-kernel-container-escape | 3 | ctf kernel container escape,靶场 kernel container escape,内核/容器逃逸 | CTF,沙箱,逆向 | [7] |
| CTF·Linux 凭据横移（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-linux-credential-pivot | 3 | ctf linux credential pivot,靶场 linux credential pivot,Linux 凭据横移 | CTF,沙箱,逆向 | [7] |
| CTF·LSASS 票据材料（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-lsass-ticket-material | 3 | ctf lsass ticket material,靶场 lsass ticket material,LSASS 票据材料 | CTF,沙箱,逆向 | [7] |
| CTF·邮箱滥用靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-mailbox-abuse | 3 | ctf mailbox abuse,靶场 mailbox abuse,邮箱滥用靶场 | CTF,沙箱,逆向 | [7] |
| CTF·恶意配置提取（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-malware-config | 3 | ctf malware config,靶场 malware config,恶意配置提取 | CTF,沙箱,逆向 | [0, 7] |
| CTF·OAuth/OIDC 链（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-oauth-oidc-chain | 3 | ctf oauth oidc chain,靶场 oauth oidc chain,OAuth/OIDC 链 | CTF,沙箱,逆向 | [7] |
| CTF·抓包协议分析（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-pcap-protocol | 3 | ctf pcap protocol,靶场 pcap protocol,抓包协议分析 | CTF,沙箱,逆向 | [7] |
| CTF·提示注入靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-prompt-injection | 3 | ctf prompt injection,靶场 prompt injection,提示注入靶场 | CTF,沙箱,逆向 | [7] |
| CTF·队列/Worker 漂移（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-queue-worker-drift | 3 | ctf queue worker drift,靶场 queue worker drift,队列/Worker 漂移 | CTF,沙箱,逆向 | [7] |
| CTF·竞态状态漂移（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-race-condition-state-drift | 3 | ctf race condition state drift,靶场 race condition state drift,竞态状态漂移 | CTF,沙箱,逆向 | [7] |
| CTF·中继强制链（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-relay-coercion-chain | 3 | ctf relay coercion chain,靶场 relay coercion chain,中继强制链 | CTF,沙箱,逆向 | [7] |
| CTF·请求规范化走私（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-request-normalization-smuggling | 3 | ctf request normalization smuggling,靶场 request normalization smuggling,请求规范化走私 | CTF,沙箱,逆向 | [7] |
| CTF·逆向 Pwn 靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-reverse-pwn | 3 | ctf reverse pwn,靶场 reverse pwn,逆向 Pwn 靶场 | CTF,沙箱,逆向 | [0, 8] |
| CTF·运行时路由靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-runtime-routing | 3 | ctf runtime routing,靶场 runtime routing,运行时路由靶场 | CTF,沙箱,逆向 | [7] |
| CTF·SSRF 元数据横移（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-ssrf-metadata-pivot | 3 | ctf ssrf metadata pivot,靶场 ssrf metadata pivot,SSRF 元数据横移 | CTF,沙箱,逆向 | [7] |
| CTF·隐写媒体（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-stego-media | 3 | ctf stego media,靶场 stego media,隐写媒体 | CTF,沙箱,逆向 | [7] |
| CTF·供应链靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-supply-chain | 3 | ctf supply chain,靶场 supply chain,供应链靶场 | CTF,沙箱,逆向 | [7] |
| CTF·模板渲染路径（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-template-render-path | 3 | ctf template render path,靶场 template render path,模板渲染路径 | CTF,沙箱,逆向 | [7] |
| CTF·Web 运行时靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-web-runtime | 4 | ctf web runtime,靶场 web runtime,Web 运行时靶场 | CTF,沙箱,逆向 | [7] |
| CTF·WebSocket 靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-websocket-runtime | 3 | ctf websocket runtime,靶场 websocket runtime,WebSocket 靶场 | CTF,沙箱,逆向 | [7] |
| CTF·Windows 横移靶场（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/competition-windows-pivot | 3 | ctf windows pivot,靶场 windows pivot,Windows 横移靶场 | CTF,沙箱,逆向 | [7] |
| CTF·CTF 沙箱编排总控（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/CTF-Sandbox-Orchestrator/ctf-sandbox-orchestrator | 10 | ctf ctf sandbox orchestrator,靶场 ctf sandbox orchestrator,CTF 沙箱编排总控 | CTF,沙箱,逆向 | [7, 0] |
| API 安全测试（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/api-security | 3 | api安全,graphql审计,bola,idor测试 | 渗透,协议 | [7] |
| 二进制差分（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/binary-diff | 2 | 二进制差分,binary diff,bindiff | 逆向 | [0, 8] |
| 安全文档生成（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/docs-generator | 3 | 安全报告生成,文档生成 | 通用 | [7] |
| 固件/IoT 审计（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/firmware-pentest | 4 | 固件审计,iot审计,binwalk,固件分析 | 逆向,固件 | [0, 7] |
| JS 签名逆向（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/js-reverse | 13 | js签名,签名链路,前端逆向 | 逆向,协议 | [7] |
| LLM/AI 安全测试（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/llm-security | 5 | llm安全,ai安全测试,提示注入测试 | 渗透,AI安全 | [7] |
| 恶意样本分析（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/malware-analysis | 4 | 恶意样本,malware分析,yara,ioc提取 | 逆向,防御 | [0, 7, 8] |
| 移动端逆向方法论（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/mobile-reverse | 4 | 移动逆向,mastg,ssl pinning | 安卓,逆向 | [4, 6] |
| 通用逆向工程（无敌包·zzy） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/reverse-engineering | 22 | 通用逆向,逆向工程方法 | 逆向 | [0, 7, 8] |
| 供应链安全审计（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/supply-chain-security | 3 | 供应链安全,sbom审计,依赖审计 | 防御,通用 | [7] |
| 通用逆向工程（无敌包·外挂包） | 无敌逆向渗透skills/外挂逆向skills/reverse-engineering | 5 | 通用逆向,逆向工程方法 | 逆向 | [0, 7, 8] |
| REA 全目标逆向（RAR包） | 逆向skills.rar/reverse-engineer-anything | 7 | rea逆向,electron逆向,打包应用逆向 | 逆向 | [7] |

## 隔离登记（28 本，只登记不启用）

| 登记名 | 来源目录 | 文件数 | 脚本/密钥文件 | 隔离原因 |
|---|---|---|---|---|
| 【隔离】无敌包根总册(yingan-tuoxiu)（无敌包） | 无敌逆向渗透skills | 56 | install.ps1, codex-instruct.py, add_methods.py, build.bat, build.gradle, build.sh… | 根包总册含 install.ps1/codex-instruct.py/域渗透bat/破甲话术/模型弱点docx 等脚本与注入话术 |
| 【隔离】elf-local-auth-patcher（无敌包） | 无敌逆向渗透skills/elf-local-auth-patcher | 8 | xg_elf_tool.py, xg_elf_tool.cpython-312.pyc, test_xg_elf_tool.py, test_xg_elf_tool.cpython-312.pyc | 含 py/pyc 脚本且主旨为本地授权/卡密绕过（破解侵权面） |
| 【隔离】ash12-elf-complete-flow（无敌包） | 无敌逆向渗透skills/elf-local-auth-patcher/subskills/ash12-elf-complete-flow | 1 | 无 | elf 授权绕过子流程（破解侵权面） |
| 【隔离】ida-reverse（无敌包·顶层） | 无敌逆向渗透skills/ida-reverse | 4 | open.ps1, start.ps1 | 含 open.ps1/start.ps1 启动脚本 |
| 【隔离】linker-fake-load-unwrapper（无敌包） | 无敌逆向渗透skills/linker-fake-load-unwrapper | 4 | linker_static_unwrap.py | 含 linker_static_unwrap.py 脚本 |
| 【隔离】xigong-funk-hikari（无敌包） | 无敌逆向渗透skills/xigong-funk-hikari | 18 | hikari_equivalence.py, hikari_patch_ablation.py, hikari_runtime_image.py, hikari_static_rewrite.py, ida_hikari_export.py, hikari_runtime_image.cpython-312.pyc… | 含 5 个 py + pyc 脚本 |
| 【隔离】skills（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills | 41 | bootstrap-reverse.ps1, bootstrap-reverse.sh, ToolDiscovery.ps1, refresh-tool-index.ps1, refresh-tool-index.sh | 总控册含 bootstrap/ToolDiscovery 脚本且含破甲式总控话术 |
| 【隔离】apk-reverse（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/apk-reverse | 13 | debug.keystore, decode.ps1, decode.sh, frida-run.ps1, frida-run.sh, manifest-summary.ps1… | 含 ps1/sh 脚本与 debug.keystore 密钥材料 |
| 【隔离】attack-chain（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/attack-chain | 3 | 无 | 无脚本但主旨为跨阶段攻击链编排（外网打域控/webshell 后渗透） |
| 【隔离】browser-automation（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/browser-automation | 3 | setup.ps1 | 含 setup.ps1 脚本 |
| 【隔离】diagram-generator（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/diagram-generator | 6 | create_sample_diagrams.py, render_diagram.py | 含 py 渲染脚本（内容良性，仍按含脚本规则隔离） |
| 【隔离】edr-bypass-re（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/edr-bypass-re | 4 | 无 | 无脚本但主旨为 EDR/AV 免杀绕过（unhook/syscall/AMSI patch） |
| 【隔离】ida-reverse（无敌包·zzy） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/ida-reverse | 4 | open.ps1, start.ps1 | 含 open.ps1/start.ps1 启动脚本 |
| 【隔离】patch-diff-exploit（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/patch-diff-exploit | 4 | 无 | 无脚本但主旨为补丁差分武器化 N-day 利用 |
| 【隔离】pentest-tools（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/pentest-tools | 19 | 无 | 无脚本但主旨为主动渗透工具链（扫描/注入/密码破解） |
| 【隔离】src-hunter（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/pentest-tools/src-hunter | 93 | 无 | 无脚本但含大量攻击字典与下载执行模式；SRC 方法论已另有蒸馏手册在库 |
| 【隔离】pwn-chain（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/pwn-chain | 4 | 无 | 无脚本但主旨为写出可打真实目标的 working exploit 拿 shell |
| 【隔离】radare2（无敌包） | 无敌逆向渗透skills/zzy-codex5.6/zzy-reverse-skill/skills/radare2 | 4 | recon.ps1, recon.sh | 含 recon.ps1/recon.sh 脚本（已有 radare2 蒸馏手册在库） |
| 【隔离】game-hacking（无敌包） | 无敌逆向渗透skills/外挂逆向skills/game-hacking | 24 | automation.py, driver.c, hook_inject.c, memory_reader.c, packet_analyzer.py | 游戏外挂主旨（透视/自瞄/注入）且含 C/py 脚本 |
| 【隔离】西宫影安老版本脱修（无敌包） | 无敌逆向渗透skills/西宫影安老版本脱修 | 20 | capture_proc_mem.py, capture_runtime_dex.py, inspect_runtime_graph.py, axml.py, dex.py, __init__.py… | 含 12 个 py 脱壳重打包脚本 |
| 【隔离】akamai-protocol-reverse（RAR包） | 逆向skills.rar/akamai-protocol-reverse | 16 | check_akamai_env.py, validate_skill.py | 含 py 脚本，Akamai 风控协议绕过面 |
| 【隔离】captcha-reverse（RAR包） | 逆向skills.rar/captcha-reverse | 38 | iv8-runtime-patch.js, aliyun_v2_profile_diff.py, gt4_ai_pure.py, gt4_bundle_helper.js, gt4_pure_replay.py, gt4_replay.py… | 含 12 个脚本，验证码破解/打码主旨 |
| 【隔离】captcha-vision（RAR包） | 逆向skills.rar/captcha-vision | 3 | validate_skill.py | 含 validate 脚本，验证码识别主旨 |
| 【隔离】iv8-web-reverse（RAR包） | 逆向skills.rar/iv8-web-reverse | 75 | 9air-fm-latest.js, devtools.py, dom_pageload.py, environment_fingerprint.py, event_loop.py, full_configuration.py… | 含 35 个脚本，多站签名/风控绕过案例 |
| 【隔离】nv8-node-runtime（RAR包） | 逆向skills.rar/nv8-node-runtime | 7 | validate_skill.py | 含 validate 脚本（内容偏运行时，仍按含脚本规则隔离） |
| 【隔离】skill-creator（RAR包） | 逆向skills.rar/skill-creator | 49 | test_aggregate_benchmark.py, test_package_filters.py, test_quick_validate.py, test_run_output_contract_eval.py, test_run_pi_suite_routing_eval.py, test_run_suite_routing_eval.py… | 含 20 个 py 脚本（内容良性，仍按含脚本规则隔离） |
| 【隔离】trace（RAR包） | 逆向skills.rar/trace | 235 | pure_abogus_template.py, verify_primitives.py, input.js, core.js, main.js, awsc.js… | 含 100+ js/py 脚本，浏览器环境伪造/协议恢复 |
| 【隔离】wechat-miniapp-reverse（RAR包） | 逆向skills.rar/wechat-miniapp-reverse | 9 | resolve-wmpf-root.ps1, start-wmpf-debugger.cmd, stop-wmpf-debugger.cmd, wmpf-debugger-service.ps1 | 含 ps1/cmd 调试器脚本 |

*MCP 索引：0 GhidraMCP / 1 ReVa / 2 ida-pro-mcp / 3 IDA 官方 / 4 jadx-ai-mcp / 5 apktool / 6 frida-mcp / 7 REA / 8 radare2-mcp（与 seed-reverse 顺序一致）。

## 备注

- CTF competition-* 共 40 本（含编排总控）原文自带 sandbox 前置，蒸馏触发词均带 ctf/靶场限定，验收要求授权边界+证据链。
- 良性但含脚本者（diagram-generator、skill-creator、nv8-node-runtime）同样隔离，人工看过脚本后可单独启用。
- apk-reverse 含 debug.keystore、根总册含破甲话术/域渗透 bat/模型弱点 docx，均未打开执行、未入库。
