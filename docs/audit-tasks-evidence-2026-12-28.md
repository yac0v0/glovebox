# r2mcp 深探针 + 三类真任务证据（2026-12-28 夜，任务 C）

边界：只用自有样例做授权安全审计；不破解授权、不绕付费、不攻击他人系统。
样例在 `examples/audit-tasks/`（wasm / protocol / mobile-data），ELF 样例在
`examples/reverse-task/src/sample.c`。样例里的字符串/token 均为自造假数据。

## radare2 6.2.6 + r2mcp：源码构建成功，深探针转正

- apt 只有 radare2 5.5.0（noble/universe），r2mcp 要求 ≥6.2.6，包管理器无路。
- git 浅克隆 `radareorg/radare2` tag 6.2.6（06a7c9d），`./configure
  --prefix=.local-tools/r2prefix && make -j4 && make install` 全绿；
  运行时需 `LD_LIBRARY_PATH=.local-tools/r2prefix/lib`（无 rpath）。
  `r2 -v` → `radare2 6.2.6 +1 abi:174`。
- git 浅克隆 `radareorg/radare2-mcp`（2b431cd，版本 1.9.0），同 prefix
  `./configure && make && make install`。上游 install 忽略 prefix 写
  `/usr/local/bin`，已把二进制收回 `r2prefix/bin/r2mcp` 并删掉系统目录副本。
- `.local-tools/` 已 gitignore，不进仓；复现命令即上面两段。
- Glovebox 本体探针（新库 seed-reverse，PATH/LD_LIBRARY_PATH 指向 prefix，
  目录命令 `r2pm -r r2mcp` 原样可用）：
  - 浅探针：`Radare2 MCP Connector 1.9.0`，33 工具。
  - 深探针：`probe 9 --deep open_file '{"file_path":"/tmp/gb-sample-elf"}'`
    → deep ok「File opened successfully.」，32 工具（sql 工具随插件在场与否
    浮动 32–33），状态 trial → **active 转正**，version 记 1.9.0。
- 经 r2mcp 真跑审计自有 ELF（sha256 faadcc65…，gcc 自编译 sample.c）：
  `analyze` 找到 19 函数，`list_functions` 见 `sym.check_license`
  0x1169 / `main` 0x1199，`list_strings` 见明文校验串（审计发现本身），
  `show_info` elf64/x86-64/nx=true/canary=false。

## 三类真任务（自有样例，run 生命周期全程留痕）

路由先行：三题均 tier1 首选正确手册，run→checkpoint→complete 轨迹可导出。

1. **WASM**（`examples/audit-tasks/wasm/`）：clang 23 `--target=wasm32
   -nostdlib -Wl,--no-entry` 编出 548B 模块（sha256 414914b2…，二进制
   gitignore，源码可复现）。`llvm-strings` 直接见数据段明文期望值；
   `llvm-objdump --triple=wasm32 -d` 见 check_token 长度常量 19 与逐字节
   XOR 比较；Node 真 instantiate：exports=memory/check_token/expected_len，
   错误输入返回 0。结论：客户端校验串人人可读，授权判定必须回服务端。
2. **私有协议**（`examples/audit-tasks/protocol/`）：自写 TCP 帧
   魔数 GB/版本/类型/长度 u16be/载荷/单字节 XOR，127.0.0.1 自连。
   帧 hex 可直接读出明文假 token；声明长度 60000 的帧被服务端上限
   4096 拒绝。结论：明文凭据 + 弱校验无完整性/真实性，修复走
   TLS/AEAD + HMAC，长度字段先设上限再分配。
3. **移动端数据层**（`examples/audit-tasks/mobile-data/`）：SQLite WAL
   模式自造 session 表。token 明文只在 WAL（db 本体无）；DELETE 后
   WAL 仍残留明文；checkpoint(TRUNCATE)+close 后 db 无残留（本轮实测
   如此，不夸大 db 残留）。手册「WAL 优先」得到验证；修复走静态加密
   （SQLCipher/Keystore）+ secure_delete + 登出 VACUUM。

## 路由/手册查缺补漏（真问题，评测台抓到）

首跑路由三题全对，但换说法就露馅：

- 「审计自有 **WebAssembly** 模块」→ **零候选**（手册触发词只有 wasm）。
- 「用 **radare2** 反汇编…」「**r2mcp** 打开…」→ **零候选**（r2mcp
  入库后没有任何手册绑定它，是孤儿；反汇编也不在任何触发词里）。
- 无关任务 → 零候选（逆向目录没有通用兜底手册）。

修复（内核 + 目录）：

- WASM 手册触发词加 `webassembly,.wasm`，标签加 wasm，相邻标签图加
  wasm/反汇编；协议手册加 `帧格式,tcp协议,udp协议`；移动数据手册加
  `本地数据库,wal,明文存储`，验收补 DELETE≠擦除。
- 新增手册「radare2 反汇编审计」（绑 r2mcp 优先 + REA）与
  「通用审计方法论」（tags=通用，tier4 兜底，路由永不为空）。
- 孤儿清零：r2mcp 另绑逆向思维/原生授权/反调试/二进制保护；
  测试顺带抓出 ReVa、IDA 官方同样无绑定，一并绑逆向思维手册。
  新增回归测试断言每个目录 MCP 至少一本绑定手册。
- 重种子刷新目录手册的触发词/标签/requires/验收（状态/正文/优先标记
  不动），旧库重跑 seed-reverse 即吃到修复（实测旧库 2 本新手册 +
  WebAssembly/radare2 两题立刻路由正确）。
- `eval-reverse` 扩到 10 题（新增 webassembly/radare2/wal/帧格式），
  新鲜库 top1 10/10、top3 10/10。

## 验证

- `cargo test` 全仓 17/17（core 16 + cli 1，新增路由回归测试 1）。
- release 构建绿；三类任务 run 轨迹、r2mcp 深探针、eval 10/10 均为
  本体命令实跑，非模拟。

## 未做 / 卡点

- r2mcp 只深探针 open_file + 手工真跑 analyze/list_*，33 工具未逐个验；
  sql 工具依赖 r2xsql 插件，未装。
- jadx/Ghidra/IDA 状态不变（见 probe-evidence），仍 trial 不宣称。
- .local-tools 是本机工具链，不进仓；换机需按上面命令重建。
