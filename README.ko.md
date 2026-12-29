# 🧤 Glovebox

[中文](README.md) · [English](README.en.md) · [日本語](README.ja.md)

> 클린룸을 들여다보는 유리, 유리에는 작업용 장갑이 달려 있습니다.
> AI는 안에서 일하고, 당신은 밖에서 관찰하고 선택하고 감사합니다.

Glovebox는 **MCP 내장 스킬 라이브러리 + 시각화 워크벤치**입니다. 임의의 호스트 Agent(DSH, Claude Code, Codex, ZCode 등)에서 AI에게 작업을 맡기면, AI는 워크벤치의 MCP를 통해 실행하고, 당신은 어떤 MCP를 호출했는지, 각 MCP가 어떤 내장 스킬을 사용했는지 실시간으로 볼 수 있습니다. 미리 정의된 선택 동작으로 개입할 수도 있습니다. 성공한 경험은 당신의 승인을 거쳐 매뉴얼로 라이브러리에 쌓이며, 쓸수록 두꺼워집니다.

워크벤치 자체는 생각도 실행도 하지 않습니다. 두뇌는 호스트 Agent의 것, 손은 툴체인 MCP의 것입니다. Glovebox는 그 사이의 배차대와 매뉴얼 라이브러리를 맡습니다.

## 핵심 메커니즘

- **키워드/태그 라우팅**: 작업 키워드가 매뉴얼을 깨우고, MCP는 영역/능력/우선 태그로 스킬 라이브러리 안에서 자동 라우팅됩니다.
- **3단계 선택**: ① 바인딩된 스킬 우선 → ② 같은 태그 자동 매칭 → ③ 인접 태그 탐색(예: 리버스 실패 시 침투 매뉴얼로 새 길 탐색) → ④ 범용 폴백.
- **다양성 바인딩**: 같은 매뉴얼이 여러 MCP 안에서 동시에 우선 스킬이 될 수 있습니다. 바인딩은 다대다이며, 우선순위는 조합의 속성입니다. 조합별 성공률을 따로 기록합니다.
- **선택 모드 스위치**: 기본은 AI 자율 선택, 스위치로 사용자 선택 전환 가능. 경험 적재는 항상 당신의 승인이 필요합니다.
- **적재 파이프라인**: MCP는 프로브 검사(도구 스냅샷 해시, 위험 분류, 시범 실행) 후 시범 상태로 들어갑니다. 스킬은 형식 검사, 보안 스캔, 중복 확인, 리플레이 검증, 사람 리뷰를 거칩니다. **AI는 MCP 추가를 제안만 할 수 있고, 스스로 추가할 수 없습니다.**

## 아키텍처

호환성과 가벼움 우선: Rust 커널(`glovebox-core`), SQLite(bundled), Tauri 2 데스크톱 셸(시스템 WebView, Chromium 미포함), 제로 빌드 바닐라 웹 프런트엔드, 워크벤치 MCP 서버(stdio) + CLI. CLI 바이너리는 약 2.7MB(release, strip 후)입니다.

## 빠른 시작

```bash
cargo build --release -p glovebox
./target/release/glovebox --db glovebox.db seed
./target/release/glovebox --db glovebox.db route "逆向 SampleApp.exe 找授权校验逻辑"
```

호스트 Agent 연결은 MCP stdio로 `glovebox --db <path> mcp`를 지정하세요. 도구(21): `route_task`, `start_run`, `report_checkpoint`, `fail_and_reroute`, `complete_run`, `run_trajectory`, `report_outcome`, `submit_skill_draft`, `propose_add_mcp`, `list_library`, `load_skill`, `doctor`, `guardrail_check`, `fault_injection`, `advance_stage`, `list_registry`, `classify_intent`, `export_checkpoint`, `chain_call`, `replay_skills`, `similar_report`. 개입·backup/restore·registry install은 인간 전용(CLI/워크벤치)입니다.

## 상태와 라이선스

v0.1 커널: 레지스트리, 3단계 태그 라우팅, 조합 성공률, stdio+HTTP 심층 프로브(실호출 후에만 승격), provenance 하드 게이트 적재 상태 기계, AI 제안 큐, scope 동결·단계 게이트·체크포인트 재개 run, 토큰 회계 분절 로딩, 의도 schema, proof level, registry 배포, 재생 검증, 체인 호출(깊이≤3·권한 축소만·추적), WAL 다중 프로세스 저장과 인간 전용 backup/verify/restore, CLI와 21개 도구 MCP 서버. 역공학 수직은 실연결됨(REA/frida/r2mcp/jadx/GhidraMCP/ReVa), IDA는 정품 환경 없이 trial 유지. `cargo test` 26+1, 장애 주입 18/18(로컬). 상세는 docs/round9-evidence-2026-12-29.md. 데스크톱 실제 창은 미검증(gdk/webkit 부족).

MIT 라이선스. 당신의 라이브러리는 항상 당신의 컴퓨터에 남습니다.
