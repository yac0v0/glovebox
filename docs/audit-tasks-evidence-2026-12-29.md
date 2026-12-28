# 更多真任务证据：pyc / 固件 / 日志取证（2026-12-29）

边界：只用自有/自造样例做授权安全审计；不破解授权、不绕付费、不攻击他人
系统。样例在 `examples/audit-tasks/` 新增三类（此前已跑 APK/ELF/WASM/
私有协议/SQLite，本轮不重复）：`pyc/`、`firmware/`、`log-forensics/`。
样例里的密钥/token/IP 均为自造假数据（IP 用文档保留段 192.0.2/198.51.100/
203.0.113）。三脚本纯 Python 标准库、无网络、带断言，可独立复现：

```sh
python3 examples/audit-tasks/pyc/sample_pyc.py
python3 examples/audit-tasks/firmware/sample_firmware.py
python3 examples/audit-tasks/log-forensics/sample_log_forensics.py
```

## Glovebox 路由 + run 轨迹（本体命令实跑）

新鲜库（`/tmp/gb-audit-new.db`）`seed-reverse`（9 MCP/19 手册）+
`seed-wudi`（54 安全手册/28 隔离），三题依次
`route → run → checkpoint(low) → 真跑脚本 → checkpoint(low) → complete
→ trajectory`，run id 1/2/3 全部 `done`，轨迹各 4 事件
（started/checkpoint/checkpoint/done，done 详情为脚本 audit 结论行）。

| 任务 | 路由 top（tier1） | 分数 | 评价 |
|---|---|---|---|
| Python 字节码 pyc 硬编码密钥 | ida-pro-mcp + VM 字节码逆向 | 70.5 | 手册对题；但 MCP 是 IDA 系，pyc 实际靠 stdlib marshal/dis，目录里没有 Python 字节码专用 MCP |
| 固件镜像字符串与熵 | ida-pro-mcp + VM 字节码逆向 | 60.16 | **路由漂移，见下** |
| 日志取证暴力破解 | GhidraMCP + 逆向思维内核 | 70.5 | 目录无日志取证/蓝队手册，靠通用逆向思维命中「取证」触发词 |

诚实边界：新鲜库里 MCP 均为 trial 未探针，本轮**没有经 MCP 工具执行**
分析——Glovebox 负责路由选组合与 run 轨迹留痕，实际审计由本地脚本完成。
这与此前 WASM/协议/SQLite 三类同口径，不宣称 MCP 已干活。

### 路由发现：成功反馈跨题污染（真问题，未修——本轮只加 examples/docs）

固件题在新鲜库单独路由时 top 是正确的
`GhidraMCP + 固件/IoT 审计（无敌包）` 48.5 分；但在同一库里先跑完
pyc 题（ida+VM 字节码组合成功）后再路由固件题，VM 字节码组合被成功率
加成抬到 60.16 分反超固件手册，run 2 实际选了错误组合。三题全跑完后
再路由固件题，top 又变成 `GhidraMCP + 逆向思维内核` 60.16（MCP 级
成功率同样跨题泛化），固件手册仍 48.5 排第三。结论：成功率加成应按
标签/任务类隔离或封顶，否则「越用越偏」——先成功的通用组合会挤掉
后来的专用手册。建议下一轮内核修复并加回归测试（同库顺序跑两类任务，
第二类仍应选专用手册）。

另两个目录缺口（记录不修）：无 Python 字节码专用 MCP/手册（VM 字节码
手册勉强覆盖）；无日志取证/蓝队手册（触发词「取证」挂在逆向思维上，
换说法如「查服务器登录日志异常」大概率只剩通用兜底）。

## 三类真任务结果

1. **Python 字节码**（`pyc/sample_pyc.py`）：自造模块（含假 API key +
   客户端 token 校验）编译为 510B `.pyc` 后删源码，只审计 .pyc：
   magic 校验过，marshal 代码对象常量完整恢复假 key/假 token/端点 URL，
   原始字节 strings 扫描同样可见；`dis` 见 check_token 的
   `LOAD_CONST + COMPARE_OP`；用恢复出的期望值调用校验函数返回 True、
   错误值 False。结论：只发 .pyc 不是保护，字节码按公开源码对待，
   密钥与授权判定回服务端。（.pyc 含时间戳头，sha256 每次编译不同，
   不记录固定哈希。）
2. **固件镜像**（`firmware/sample_firmware.py`）：自造 14,591B 镜像
   （sha256 fafeaebd…，种子固定可复现）：header | 明文 config | 代码样段
   | zlib 压缩段 | 种子随机段 | 零填充 | CRC32 尾。strings 提取 21 条，
   明文 admin 密码/WiFi PSK/http 更新 URL 全可见；分段熵 config 5.286、
   code 5.297、compressed 7.961、random 7.950、padding 0.000——压缩段
   与随机段熵几乎相同，**单靠熵分不清压缩与加密**，靠 magic 扫描
   （zlib `789c` 在偏移 4252 命中、解压回 42,560B；gzip/squashfs/ELF/
   zip 均 absent）才定性。CRC32 能检出翻转字节，但攻击者可重算，
   不是真实性。修复：签名更新（Ed25519）、每设备凭据、https 更新通道。
3. **日志取证**（`log-forensics/sample_log_forensics.py`）：确定性自造
   87 行认证日志（正常 3 用户 + 3 类植入模式），解析回 87 事件
   （失败 67/成功 20）。四检测器全中且正常 IP 零误报：暴力破解
   203.0.113.9 十分钟窗内 40 次失败；密码喷洒 198.51.100.7 涉及
   24 个不同用户；爆发后同 IP admin 成功（12:11，疑似已攻陷）；
   凌晨 03:17 新 IP admin 成功。修复：限流/锁定、admin MFA、
   「爆发后成功」告警、日志集中外送防擦除。

## 验证

- 三脚本独立真跑 exit 0、断言全过（输出数字如上）。
- Glovebox 本体：route/run/checkpoint/complete/trajectory 三题全程
  留痕，run 1/2/3 状态 done。
- `cargo test --workspace`：core 18/18 + cli 1/1 全绿（本轮未改
  core/frontend，仅新增 examples 三脚本与本文档）。

## 未做 / 卡点

- 路由成功反馈跨题污染、pyc/日志目录缺口：已记录，待内核轮次修。
- MCP 未实际执行分析（新鲜库 trial 未探针）；固件/pyc 专用 MCP
  （binwalk/uncompyle 类）未入库探针。
- 样例为自造合成数据：证明的是审计方法与路由/轨迹链路，不等于
  真实固件/真实日志的覆盖率。
