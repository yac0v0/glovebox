# Glovebox 钉版/密钥修复证据 2026-12-30

来源：动态资讯 MCP Inspector 2.21.0 钉版纪律；真跑坐实缺口——
`npx --yes some-mcp@latest --api-key 明文` 注册表照单全收、导出原样带密钥，
与 SECURITY.md「Secrets stay references」矛盾。

修复：
- `command_safety_issues`：硬拒明文密钥（--api-key 值/=、KEY=value、
  URL userinfo/query）与浮动钉（@latest、git+@main/master/HEAD）；
  裸未钉版 fetch-exec（npx pkg）可注册但 doctor 明列未钉版。
- add_mcp / registry install 硬拒；registry export 对存量条目密钥打码。
- 种子 ReVa 钉 reverse-engineering-assistant==7.3.2（探针证据版本）；
  其余种子版本无证据不编造，doctor 未钉版清单如实列。

实测（真跑，mock 不算）：
- cargo test --workspace 28+1 全过（含新增 command_safety_gate 测试；
  首跑抓到 --from pkg==x tool 误判 entrypoint，已修）。
- 真 CLI 新鲜库：@latest+明文 key 注册 exit=1 拒并说明两因；
  pkg@1.2.3 + $ENV 引用注册成功；裸 npx 注册成功且 doctor warnings
  明列未钉版；registry-export 明文计数 0。

边界：模式规则，混淆密钥查不出；裸未钉版只警告不拒（种子兼容）；
Server Card 导入未做。
