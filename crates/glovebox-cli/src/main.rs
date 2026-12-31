//! Glovebox CLI and workbench MCP server.
//!
//! Usage:
//!   glovebox [--db <path>] seed
//!   glovebox [--db <path>] route "<task>"
//!   glovebox [--db <path>] list
//!   glovebox [--db <path>] add-mcp <name> <command...> [--tags a,b]
//!   glovebox [--db <path>] probe <mcp-id>
//!   glovebox [--db <path>] ingest-skill <file.md>
//!   glovebox [--db <path>] approve-skill <id> | approve-proposal <id>
//!   glovebox [--db <path>] proposals
//!   glovebox [--db <path>] mcp        # stdio MCP server for host agents

use glovebox_core::*;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::Duration;

fn db_path(args: &[String]) -> (String, Vec<String>) {
    let mut db = std::env::var("GLOVEBOX_DB").unwrap_or_else(|_| "glovebox.db".into());
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--db" && i + 1 < args.len() {
            db = args[i + 1].clone();
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    (db, rest)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (db, args) = db_path(&args);
    // Restore swaps the DB file: it must run before this process opens
    // a connection. Human glove only; no MCP tool exists for it.
    if args.first().map(|x| x.as_str()) == Some("restore") {
        let src = args.get(1).cloned().unwrap_or_default();
        match restore_database(&db, &src) {
            Ok(r) => { println!("{}", serde_json::to_string_pretty(&r).unwrap()); return; }
            Err(e) => { eprintln!("glovebox: {e}"); std::process::exit(1); }
        }
    }
    let store = match Store::open(&db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("glovebox: {e}");
            std::process::exit(1);
        }
    };
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let result: Result<String> = match cmd {
        "seed" => store.seed_sample().map(|_| "sample seeded".into()),
        "seed-reverse" => store
            .seed_reverse_catalog()
            .map(|(m, s)| format!("reverse catalog seeded: {m} MCP (trial, unprobed), {s} new manuals")),
        "seed-wudi" => store
            .seed_wudi_catalog()
            .map(|(safe, iso)| format!("wudi catalog seeded: {safe} new safe manuals (trial, bound), {iso} new isolated registrations (rejected, unroutable)")),
        "run" => {
            let task = args[1..].join(" ");
            store.start_run(&task).map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "checkpoint" => {
            // checkpoint <run-id> <risk:low|high> <note...>
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let risk = args.get(2).cloned().unwrap_or_else(|| "low".into());
            store.report_checkpoint(id, &args[3..].join(" "), &risk)
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "intervene" => {
            // Human glove only (CLI/workbench): continue | switch | abort
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.intervene(id, args.get(2).map(|s| s.as_str()).unwrap_or(""))
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "fail" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.fail_and_reroute(id, &args[2..].join(" "))
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "complete" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.complete_run(id, &args[2..].join(" "))
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "tools" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.list_tools(id).map(|t| serde_json::to_string_pretty(&t).unwrap())
        }
        "eval-reverse" => store.evaluate_route(&[
            EvalCase { task: "安卓 apk 逆向 jadx 看授权逻辑".into(), expect_skill_contains: "安卓 APK".into() },
            EvalCase { task: "vmprotect 虚拟化保护反调试".into(), expect_skill_contains: "VMProtect".into() },
            EvalCase { task: "upx 脱壳加壳".into(), expect_skill_contains: "UPX".into() },
            EvalCase { task: "协议逆向抓包私有协议".into(), expect_skill_contains: "协议逆向".into() },
            EvalCase { task: "wasm jsvmp 还原".into(), expect_skill_contains: "WASM".into() },
            EvalCase { task: ".net dnspy 混淆逆向".into(), expect_skill_contains: ".NET".into() },
            EvalCase { task: "审计自有 WebAssembly 模块校验逻辑".into(), expect_skill_contains: "WASM".into() },
            EvalCase { task: "radare2 反汇编自有 ELF".into(), expect_skill_contains: "radare2".into() },
            EvalCase { task: "sqlite 本地数据库 wal 明文存储".into(), expect_skill_contains: "移动端数据层".into() },
            EvalCase { task: "私有协议帧格式抓包".into(), expect_skill_contains: "协议逆向".into() },
        ]).map(|r| serde_json::to_string_pretty(&r).unwrap()),
        "trajectory" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.run_trajectory(id)
        }
        "validate-plugin" => {
            // validate-plugin <dir>: cursor/plugins-style bundle check,
            // read-only. Manifest at .cursor-plugin/plugin.json or
            // plugin.json; components auto-discovered by folder.
            let dir = args.get(1).cloned().unwrap_or_default();
            (|| -> Result<String> {
            let root = std::path::Path::new(&dir);
            let manifest_path = [root.join(".cursor-plugin/plugin.json"), root.join("plugin.json")]
                .into_iter().find(|p| p.exists());
            match manifest_path {
                None => Err(Error::Msg(format!("no plugin manifest in {dir}"))),
                Some(mp) => {
                    let text = std::fs::read_to_string(&mp).map_err(Error::Io)?;
                    let manifest: Value = serde_json::from_str(&text)
                        .map_err(|e| Error::Msg(format!("manifest parse: {e}")))?;
                    let count_files = |sub: &str, ext: &str| -> usize {
                        std::fs::read_dir(root.join(sub)).map(|rd| rd.flatten()
                            .filter(|e| e.path().extension().map(|x| x == ext).unwrap_or(false)).count())
                            .unwrap_or(0)
                    };
                    let skill_dirs = std::fs::read_dir(root.join("skills")).map(|rd| rd.flatten()
                        .filter(|e| e.path().join("SKILL.md").exists()).count()).unwrap_or(0);
                    let mut components = std::collections::BTreeMap::new();
                    components.insert("skills".into(), skill_dirs);
                    components.insert("rules".into(), count_files("rules", "mdc") + count_files("rules", "md"));
                    components.insert("agents".into(), count_files("agents", "md"));
                    components.insert("commands".into(), count_files("commands", "md"));
                    components.insert("hooks".into(), if root.join("hooks/hooks.json").exists() { 1 } else { 0 });
                    components.insert("mcp".into(), if root.join("mcp.json").exists() || root.join(".mcp.json").exists() { 1 } else { 0 });
                    let report = validate_plugin_manifest(&manifest, components);
                    Ok(serde_json::to_string_pretty(&report).unwrap())
                }
            }
            })()
        }
        "doctor" => {
            // doctor [--save-baseline <file>] [--baseline <file>]
            let mut save: Option<String> = None; let mut base: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--save-baseline" if i + 1 < args.len() => { save = Some(args[i+1].clone()); i += 2; }
                    "--baseline" if i + 1 < args.len() => { base = Some(args[i+1].clone()); i += 2; }
                    _ => i += 1,
                }
            }
            if let Some(path) = save {
                store.baseline_snapshot().and_then(|snap| {
                    std::fs::write(&path, serde_json::to_string_pretty(&snap).unwrap())
                        .map(|_| format!("baseline saved -> {path} ({} findings)", snap.fingerprints.len()))
                        .map_err(Error::Io)
                })
            } else if let Some(path) = base {
                match std::fs::read_to_string(&path) {
                    Ok(text) => serde_json::from_str::<BaselineSnapshot>(&text)
                        .map_err(|e| Error::Msg(format!("baseline parse: {e}")))
                        .and_then(|snap| store.baseline_diff(&snap))
                        .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                    Err(e) => Err(Error::Io(e)),
                }
            } else {
                store.doctor().map(|r| serde_json::to_string_pretty(&r).unwrap())
            }
        }
        "intent" => {
            let task = args[1..].join(" ");
            if task.trim().is_empty() { Err(Error::Msg("usage: intent <task...>".into())) }
            else {
                let intent = classify_intent(&task);
                Ok(serde_json::to_string_pretty(&json!({
                    "intent": intent, "schema_errors": validate_intent(&intent)})).unwrap())
            }
        }
        "checkpoint-export" => {
            // checkpoint-export <run-id> [file]
            let id: i64 = args.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            match store.export_run_checkpoint(id) {
                Ok(cp) => {
                    let text = serde_json::to_string_pretty(&cp).unwrap();
                    match args.get(2) {
                        Some(path) => std::fs::write(path, &text)
                            .map(|_| format!("checkpoint exported: run {id} stage={} tried={} -> {path}", cp.run.stage, cp.run.tried.len()))
                            .map_err(Error::Io),
                        None => Ok(text),
                    }
                }
                Err(e) => Err(e),
            }
        }
        "checkpoint-resume" => {
            // Human glove only: resume lands paused, human continues.
            let path = args.get(1).cloned().unwrap_or_default();
            match std::fs::read_to_string(&path) {
                Ok(text) => serde_json::from_str::<RunCheckpoint>(&text)
                    .map_err(|e| Error::Msg(format!("checkpoint parse: {e}")))
                    .and_then(|cp| store.resume_run_checkpoint(&cp))
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                Err(e) => Err(Error::Io(e)),
            }
        }
        "similar-sources" => Ok(serde_json::to_string_pretty(&SIMILAR_SOURCES.iter()
            .map(|(n, d)| json!({"source": n, "collect": d})).collect::<Vec<_>>()).unwrap()),
        "similar-report" => {
            // similar-report <observations.json> [--md]
            let path = args.get(1).cloned().unwrap_or_default();
            match std::fs::read_to_string(&path) {
                Ok(text) => serde_json::from_str::<Vec<SimilarObservation>>(&text)
                    .map_err(|e| Error::Msg(format!("observations parse: {e}")))
                    .map(|obs| {
                        let rep = similar_report(&obs);
                        if args.iter().any(|a| a == "--md") { rep.markdown.clone() }
                        else { serde_json::to_string_pretty(&rep).unwrap() }
                    }),
                Err(e) => Err(Error::Io(e)),
            }
        }
        "backup" => {
            // Human glove only: whole-library copy never leaves via MCP.
            let dest = args.get(1).cloned().unwrap_or_default();
            store.backup_to(&dest).map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "verify-db" => {
            // verify-db [file]  (no file: the live DB)
            match args.get(1) {
                Some(path) => verify_db_file(path).map(|(integrity, mcps, skills, bindings)|
                    serde_json::to_string_pretty(&json!({"path":path,"integrity":integrity,
                        "mcps":mcps,"skills":skills,"bindings":bindings})).unwrap()),
                None => Ok(serde_json::to_string_pretty(&store.db_health()).unwrap()),
            }
        }
        "replay" => store.replay_skills()
            .map(|r| serde_json::to_string_pretty(&r).unwrap()),
        "chain" => {
            // chain <run-id> <from-mcp-id> <to-mcp-id> <read,write,...>
            let id: i64 = args.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            let from: i64 = args.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
            let to: i64 = args.get(3).and_then(|x| x.parse().ok()).unwrap_or(0);
            let perms: Vec<String> = args.get(4)
                .map(|x| x.split(',').map(|y| y.trim().to_string()).filter(|y| !y.is_empty()).collect())
                .unwrap_or_default();
            store.chain_call(id, from, to, &perms)
                .map(|h| serde_json::to_string_pretty(&h).unwrap())
        }
        "fault-test" => run_fault_injection().map(|r| serde_json::to_string_pretty(&r).unwrap()),
        "guardrail" => {
            let text = args[1..].join(" ");
            Ok(serde_json::to_string_pretty(&guardrail_check(&text, "task")).unwrap())
        }
        "quarantine" => store.list_quarantined().map(|q| serde_json::to_string_pretty(
            &q.iter().map(|x| json!({"id":x.id,"name":x.name,"status":x.status,
                "scan": scan_skill_text(&x.name, &x.body)})).collect::<Vec<_>>()).unwrap()),
        "review-skill" => {
            // Human glove only: release/reject a quarantined manual.
            let id: i64 = args.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            match args.get(2).map(|x| x.as_str()) {
                Some("approve") => store.review_quarantine(id, true),
                Some("reject") => store.review_quarantine(id, false),
                _ => Err(Error::Msg("usage: review-skill <id> approve|reject".into())),
            }
        }
        "skill" => {
            // skill <id> [--budget N] [query...]
            let id: i64 = args.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            let mut budget = DEFAULT_SKILL_BUDGET; let mut query = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--budget" && i + 1 < args.len() {
                    budget = args[i + 1].parse().unwrap_or(DEFAULT_SKILL_BUDGET); i += 2;
                } else { query.push(args[i].clone()); i += 1; }
            }
            store.load_skill_sections(id, budget, &query.join(" "))
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "route" => {
            // route [--threshold <0..1>] [--limit N] <task...>
            // Default returns top DEFAULT_ROUTE_LIMIT candidates
            // (total_candidates says how many ranked in full).
            let mut threshold: Option<f64> = None;
            let mut limit: Option<usize> = None;
            let mut depth: Option<String> = None;
            let mut parts: Vec<String> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--threshold" && i + 1 < args.len() {
                    threshold = args[i + 1].parse().ok(); i += 2;
                } else if args[i] == "--limit" && i + 1 < args.len() {
                    limit = args[i + 1].parse().ok(); i += 2;
                } else if args[i] == "--depth" && i + 1 < args.len() {
                    depth = Some(args[i + 1].clone()); i += 2;
                } else { parts.push(args[i].clone()); i += 1; }
            }
            store.route_with_depth(&parts.join(" "), threshold, limit, depth.as_deref())
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "config" => {
            // config [low-confidence-threshold <0..1|off>]
            match (args.get(1).map(|x| x.as_str()), args.get(2)) {
                (Some("low-confidence-threshold"), Some(v)) => {
                    let val: f64 = if v == "off" { 0.0 } else { v.parse().unwrap_or(-1.0) };
                    store.set_confidence_threshold(val)
                        .map(|_| format!("low_confidence_threshold = {val} (0 = off)"))
                }
                _ => Ok(format!("low_confidence_threshold = {} (0 = off)", store.confidence_threshold())),
            }
        }
        "list" => Ok(serde_json::to_string_pretty(&json!({
            "mcps": store.list_mcps().unwrap_or_default(),
            "skills": store.list_skills().unwrap_or_default()
                .iter().map(|s| json!({"id":s.id,"name":s.name,"status":s.status,"tags":s.tags,"triggers":s.triggers}))
                .collect::<Vec<_>>(),
            "bindings": store.list_bindings().unwrap_or_default(),
            "proposals": store.list_proposals(true).unwrap_or_default(),
        }))
        .unwrap()),
        "add-mcp" => {
            if args.len() < 3 {
                Err(Error::Msg("usage: add-mcp <name> <command...> [--tags a,b]".into()))
            } else {
                let mut tags: Vec<String> = Vec::new();
                let mut command_parts: Vec<String> = Vec::new();
                let mut i = 2;
                while i < args.len() {
                    if args[i] == "--tags" && i + 1 < args.len() {
                        tags = args[i + 1].split(',').map(|s| s.trim().to_string()).collect();
                        i += 2;
                    } else {
                        command_parts.push(args[i].clone());
                        i += 1;
                    }
                }
                store
                    .add_mcp(&args[1], "stdio", &command_parts.join(" "), &tags, Status::Trial)
                    .map(|id| format!("mcp {id} added as trial; run `probe {id}` to verify"))
            }
        }
        "probe" => {
            // probe <id> [--deep <tool> [json-args]] [--timeout <secs>]
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut deep: Option<(String, serde_json::Value)> = None;
            let mut timeout = 15u64;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--deep" if i + 1 < args.len() => {
                        let tool = args[i + 1].clone();
                        let a = args.get(i + 2)
                            .and_then(|x| serde_json::from_str(x).ok())
                            .unwrap_or_else(|| json!({}));
                        deep = Some((tool, a));
                        i += if args.get(i + 2).map(|x| x.starts_with('{')).unwrap_or(false) { 3 } else { 2 };
                    }
                    "--timeout" if i + 1 < args.len() => {
                        timeout = args[i + 1].parse().unwrap_or(15);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            store
                .probe_and_record_deep(id, Duration::from_secs(timeout),
                    deep.as_ref().map(|(t, a)| (t.as_str(), a.clone())))
                .map(|p| serde_json::to_string_pretty(&p).unwrap())
        }
        "ingest-skill" => {
            let path = args.get(1).cloned().unwrap_or_default();
            match std::fs::read_to_string(&path) {
                Ok(text) => parse_skill_md(&text, "manual").and_then(|s| {
                    let id = store.ingest_skill(&s)?;
                    let report = store.check_skill(id)?;
                    Ok(serde_json::to_string_pretty(&report).unwrap())
                }),
                Err(e) => Err(Error::Io(e)),
            }
        }
        "approve-skill" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.approve_skill(id).map(|_| format!("skill {id} approved -> trial"))
        }
        "approve-proposal" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.approve_proposal(id)
        }
        "reject-proposal" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.reject_proposal(id).map(|_| format!("proposal {id} rejected"))
        }
        "proposals" => store
            .list_proposals(true)
            .map(|p| serde_json::to_string_pretty(&p).unwrap()),
        "mcp" => {
            run_mcp_server(&store);
            return;
        }
        "registry-export" => {
            // registry-export [file]  (no file: print to stdout)
            match store.export_registry() {
                Ok(reg) => {
                    let text = serde_json::to_string_pretty(&reg).unwrap();
                    match args.get(1) {
                        Some(path) => std::fs::write(path, &text)
                            .map(|_| format!("registry exported: {} entries, {} bindings -> {path}",
                                reg.entries.len(), reg.bindings.len()))
                            .map_err(Error::Io),
                        None => Ok(text),
                    }
                }
                Err(e) => Err(e),
            }
        }
        "registry-install" => {
            // Human glove only: agents propose, users install.
            let path = args.get(1).cloned().unwrap_or_default();
            match std::fs::read_to_string(&path) {
                Ok(text) => serde_json::from_str::<RegistryFile>(&text)
                    .map_err(|e| Error::Msg(format!("registry parse: {e}")))
                    .and_then(|f| store.install_registry(&f))
                    .map(|r| serde_json::to_string_pretty(&r).unwrap()),
                Err(e) => Err(Error::Io(e)),
            }
        }
        "registry-uninstall" => {
            // registry-uninstall <mcp|skill> <name...>
            let kind = args.get(1).cloned().unwrap_or_default();
            store.uninstall_registry(&kind, &args[2..].join(" "))
        }
        "registry-list" => store.list_registry()
            .map(|r| serde_json::to_string_pretty(&r).unwrap()),
        "stage" => {
            // stage <run-id> <plan|execute|verify> <evidence note...>
            let id: i64 = args.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
            store.advance_stage(id, args.get(2).map(|x| x.as_str()).unwrap_or(""),
                &args[3..].join(" "))
                .map(|r| serde_json::to_string_pretty(&r).unwrap())
        }
        "rollback-mcp" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.rollback_mcp(id)
        }
        "rollback-skill" => {
            let id: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            store.rollback_skill(id)
        }
        "help" | "--help" | "-h" => Ok("glovebox commands: seed | seed-reverse | seed-wudi | route <task> | run <task> | checkpoint <run-id> <low|high> <note> | intervene <run-id> <continue|switch|abort|expand-scope> | stage <run-id> <plan|execute|verify> <note> | fail <run-id> <detail> | complete <run-id> <detail> | trajectory <run-id> | doctor | skill <id> [--budget N] [query] | eval-reverse | list | tools <mcp-id> | add-mcp <name> <command...> [--tags a,b] | probe <id> | ingest-skill <file> | approve-skill <id> | proposals | approve-proposal <id> | reject-proposal <id> | rollback-mcp <id> | rollback-skill <id> | quarantine | review-skill <id> approve|reject | guardrail <text> | fault-test | registry-export [file] | registry-install <file> | registry-uninstall <mcp|skill> <name> | registry-list | intent <task> | checkpoint-export <run-id> [file] | checkpoint-resume <file> | doctor [--save-baseline <file>|--baseline <file>] | similar-sources | similar-report <observations.json> [--md] | config [low-confidence-threshold <0..1|off>] | route [--threshold N] <task> | chain <run-id> <from-mcp> <to-mcp> <read,write> | replay | backup <file> | verify-db [file] | restore <file> | mcp".into()),
        other => Err(Error::Msg(format!("unknown command '{other}' (try: glovebox help)"))),
    };
    match result {
        Ok(out) => {
            // Broken pipe (e.g. `glovebox list | head`) is not a crash.
            use std::io::Write as _;
            let mut so = std::io::stdout().lock();
            match writeln!(so, "{out}").and_then(|_| so.flush()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
                Err(e) => { eprintln!("glovebox: {e}"); std::process::exit(1); }
            }
        }
        Err(e) => {
            eprintln!("glovebox: {e}");
            let code = if e.to_string().starts_with("unknown command") { 2 } else { 1 };
            std::process::exit(code);
        }
    }
}

// ------------------------------------------------------- workbench MCP
//
// The workbench's own MCP server. Host agents (DSH, Claude Code, ...)
// connect here to route tasks, report checkpoints and outcomes, submit
// experience drafts and propose adding MCP servers. Agents have no
// direct ingestion power: proposals and drafts wait for user approval
// in the workbench.

fn tool_defs() -> Value {
    json!([
        {"name":"route_task","description":"Route a task to ranked (MCP, skill) combinations: bound skills first, same-tag, adjacent-tag exploration. Returns top candidates (default 12, total_candidates/candidates_truncated say the full count) with scores, reasons, explicit no_match flag, guardrail verdict and evidence envelope (coverage/limitations). Generic tier-4 fallback is never a match.",
         "inputSchema":{"type":"object","properties":{"task":{"type":"string"},"confidence_threshold":{"type":"number","description":"low-confidence stop-and-ask threshold 0..1, 0=off; omit to use persisted config"},"limit":{"type":"integer","description":"candidates to return, default 12, clamped 1..200; only raise when you truly need more alternatives"},"depth":{"type":"string","enum":["light","standard","full","auto"],"description":"routing depth: light=fast path tier1-2 top-3 no dropped/load-account (few tokens, simple tasks), standard=default, full=wide exploration top-50 full dropped, auto=pick by task shape"}},"required":["task"]}},
        {"name":"report_outcome","description":"Report a finished run as evidence; updates the (MCP, skill) combination success rate.",
         "inputSchema":{"type":"object","properties":{"task":{"type":"string"},"mcp_id":{"type":"integer"},"skill_id":{"type":"integer"},"tier":{"type":"integer"},"success":{"type":"boolean"},"detail":{"type":"string"},"proof_level":{"type":"integer","description":"0 assertion,1 checked,2 executed,3 proven; below 2 does not move combo stats"}},"required":["task","mcp_id","skill_id","success"]}},
        {"name":"start_run","description":"Start a run: pins the top routed (MCP, skill) combination and returns run_id for checkpoints/outcomes.",
         "inputSchema":{"type":"object","properties":{"task":{"type":"string"}},"required":["task"]}},
        {"name":"report_checkpoint","description":"Report an execution checkpoint on a run. risk=high pauses the run for human glove intervention; the agent cannot resume it by itself.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"},"step":{"type":"string"},"risk":{"type":"string","enum":["low","high"]}},"required":["run_id","step"]}},
        {"name":"fail_and_reroute","description":"Mark the current combination failed; Glovebox reroutes outward (bound -> same-tag -> adjacent-tag exploration), never retrying a tried combination.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"},"detail":{"type":"string"}},"required":["run_id","detail"]}},
        {"name":"complete_run","description":"Complete a run with evidence detail; updates combination success rate.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"},"detail":{"type":"string"}},"required":["run_id","detail"]}},
        {"name":"run_trajectory","description":"Export a run trajectory (events, tried combinations, chain hops) as evidence.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"}},"required":["run_id"]}},
        {"name":"submit_skill_draft","description":"Submit an experience draft (SKILL.md) after a successful run. Enters ingestion; user approval required before it can route.",
         "inputSchema":{"type":"object","properties":{"skill_md":{"type":"string"},"reason":{"type":"string"}},"required":["skill_md"]}},
        {"name":"propose_add_mcp","description":"Propose adding an MCP server. AI may propose, never add: the user approves in the workbench.",
         "inputSchema":{"type":"object","properties":{"name":{"type":"string"},"command":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}},"reason":{"type":"string"}},"required":["name","command","reason"]}},
        {"name":"load_skill","description":"Load a manual by sections within a token budget; query-matching sections first, omitted headings listed.",
         "inputSchema":{"type":"object","properties":{"skill_id":{"type":"integer"},"budget_tokens":{"type":"integer"},"query":{"type":"string"}},"required":["skill_id"]}},
        {"name":"doctor","description":"Registry self-check: counts, orphan bindings, unroutable manuals, active MCPs without tools.",
         "inputSchema":{"type":"object","properties":{}}},
        {"name":"guardrail_check","description":"Deterministic guardrail check (no LLM) over task/checkpoint text: injection, exfiltration, secret material, destructive instructions.",
         "inputSchema":{"type":"object","properties":{"text":{"type":"string"},"context":{"type":"string","enum":["task","checkpoint","proposal","evidence"]}},"required":["text"]}},
        {"name":"fault_injection","description":"Fault-injection regression on an in-memory seeded registry (never the live DB): MCP disable, quarantine, no_match, low confidence, guardrail, chain widening, exhaustion.",
         "inputSchema":{"type":"object","properties":{}}},
        {"name":"advance_stage","description":"Advance a run one stage gate (spec -> plan -> execute -> verify) with an evidence note. Skipping is refused; complete_run requires the verify gate. Scope widening is human-only and has no agent tool.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"},"stage":{"type":"string","enum":["plan","execute","verify"]},"note":{"type":"string"}},"required":["run_id","stage","note"]}},
        {"name":"list_registry","description":"List installed registry entries (kind/name/version/status/freshness). Read-only: installing/uninstalling registry entries is human-only in the workbench.",
         "inputSchema":{"type":"object","properties":{}}},
        {"name":"list_library","description":"List MCP servers, skills, bindings and pending proposals.",
         "inputSchema":{"type":"object","properties":{}}},
        {"name":"classify_intent","description":"Deterministic intent schema classification (category + typed args, validated). Unknown intent invents no match.",
         "inputSchema":{"type":"object","properties":{"task":{"type":"string"}},"required":["task"]}},
        {"name":"export_checkpoint","description":"Export a run checkpoint (state, tried, stage, frozen scope, events, chain) as checksummed JSON for resume elsewhere. Resuming is human-only in the workbench.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"}},"required":["run_id"]}},
        {"name":"chain_call","description":"Record an MCP -> MCP chain hop on a run before calling the next server: depth cap 3, permissions only shrink (read|write|destructive), target must be inside the frozen run scope. Every hop is traced on the glass; widening scope is human-only.",
         "inputSchema":{"type":"object","properties":{"run_id":{"type":"integer"},"from_mcp_id":{"type":"integer"},"to_mcp_id":{"type":"integer"},"permissions":{"type":"array","items":{"type":"string","enum":["read","write","destructive"]}}},"required":["run_id","from_mcp_id","to_mcp_id","permissions"]}},
        {"name":"replay_skills","description":"Replay validation: route every routable manual's own trigger phrases and report top1/top3 wake rates and misses by name. Read-only; proves triggers wake manuals, not task quality.",
         "inputSchema":{"type":"object","properties":{}}},
        {"name":"similar_report","description":"Rank multi-source similar-project observations by real signals (stars/recency/corroboration); uncited rows drop. Observations are host-collected; kernel stays offline.",
         "inputSchema":{"type":"object","properties":{"observations":{"type":"array","items":{"type":"object"}}},"required":["observations"]}},
        {"name":"gateway_search","description":"MCP-over-MCP gateway: search probed upstream tools across routable MCPs. Compact hits only (mcp/tool/risk/policy), upstream schemas never dumped in full. Empty query lists read tools first.",
         "inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer","description":"default 12, clamped 1..50"}}}},
        {"name":"gateway_inspect","description":"Inspect one upstream tool before calling: full probed description + per-call policy verdict (allow/confirm_required/confirm_and_reason_required/deny). Unprobed tools are denied.",
         "inputSchema":{"type":"object","properties":{"mcp_id":{"type":"integer"},"tool":{"type":"string"}},"required":["mcp_id","tool"]}},
        {"name":"gateway_call","description":"Call one upstream tool through the gateway. Every call passes policy (routable MCP, probed tool only, read=allow, write=confirm, destructive=confirm+reason, guardrail over arguments) and is audited; denied calls never reach upstream.",
         "inputSchema":{"type":"object","properties":{"mcp_id":{"type":"integer"},"tool":{"type":"string"},"arguments":{"type":"object"},"confirm":{"type":"boolean"},"reason":{"type":"string"}},"required":["mcp_id","tool"]}}
    ])
}

fn call_tool(store: &Store, name: &str, args: &Value) -> std::result::Result<Value, String> {
    let s = |k: &str| args[k].as_str().unwrap_or("").to_string();
    match name {
        "route_task" => store
            .route_with_depth(&s("task"), args["confidence_threshold"].as_f64(),
                args["limit"].as_u64().map(|n| n as usize), args["depth"].as_str())
            .map(|r| serde_json::to_value(r).unwrap())
            .map_err(|e| e.to_string()),
        "report_outcome" => store
            .record_outcome_proof(
                &s("task"),
                args["mcp_id"].as_i64().unwrap_or(0),
                args["skill_id"].as_i64().unwrap_or(0),
                args["tier"].as_i64().unwrap_or(1),
                args["success"].as_bool().unwrap_or(false),
                &s("detail"),
                args["proof_level"].as_i64().unwrap_or(2),
            )
            .map(|id| json!({"evidence_id": id}))
            .map_err(|e| e.to_string()),
        "start_run" => store.start_run(&s("task"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "report_checkpoint" => {
            let run_id = args["run_id"].as_i64().unwrap_or(0);
            if run_id == 0 {
                return Err("run_id required: call start_run first (checkpoints are recorded on a real run, never faked)".into());
            }
            let risk = if s("risk").is_empty() { "low".to_string() } else { s("risk") };
            store.report_checkpoint(run_id, &s("step"), &risk)
                .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string())
        }
        "fail_and_reroute" => store.fail_and_reroute(args["run_id"].as_i64().unwrap_or(0), &s("detail"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "complete_run" => store.complete_run(args["run_id"].as_i64().unwrap_or(0), &s("detail"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "run_trajectory" => store.run_trajectory(args["run_id"].as_i64().unwrap_or(0))
            .map(|t| json!({"trajectory": t})).map_err(|e| e.to_string()),
        "submit_skill_draft" => store
            .propose(
                "skill_draft",
                "experience draft",
                &s("skill_md"),
                &s("reason"),
            )
            .map(|id| json!({"proposal_id": id, "status": "pending user approval"}))
            .map_err(|e| e.to_string()),
        "propose_add_mcp" => {
            let payload = json!({
                "name": s("name"), "transport": "stdio", "command": s("command"),
                "tags": args["tags"].clone()
            });
            store
                .propose("add_mcp", &s("name"), &payload.to_string(), &s("reason"))
                .map(|id| json!({"proposal_id": id, "status": "pending user approval"}))
                .map_err(|e| e.to_string())
        }
        "load_skill" => store.load_skill_sections(
            args["skill_id"].as_i64().unwrap_or(0),
            args["budget_tokens"].as_u64().unwrap_or(DEFAULT_SKILL_BUDGET as u64) as usize,
            &s("query")).map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "guardrail_check" => {
            let ctx = s("context");
            Ok(serde_json::to_value(guardrail_check(&s("text"),
                if ctx.is_empty() { "task" } else { &ctx })).unwrap())
        }
        "fault_injection" => run_fault_injection()
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "doctor" => store.doctor()
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "advance_stage" => store.advance_stage(
            args["run_id"].as_i64().unwrap_or(0), &s("stage"), &s("note"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "list_registry" => store.list_registry()
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "list_library" => Ok(json!({
            "mcps": store.list_mcps().map_err(|e| e.to_string())?,
            "skills": store.list_skills().map_err(|e| e.to_string())?
                .iter().map(|x| json!({"id":x.id,"name":x.name,"status":x.status,"tags":x.tags,"triggers":x.triggers}))
                .collect::<Vec<_>>(),
            "bindings": store.list_bindings().map_err(|e| e.to_string())?,
            "pending_proposals": store.list_proposals(true).map_err(|e| e.to_string())?,
        })),
        "classify_intent" => {
            let intent = classify_intent(&s("task"));
            Ok(json!({"intent": intent, "schema_errors": validate_intent(&intent)}))
        }
        "export_checkpoint" => store.export_run_checkpoint(args["run_id"].as_i64().unwrap_or(0))
            .map(|cp| serde_json::to_value(cp).unwrap()).map_err(|e| e.to_string()),
        "chain_call" => {
            let perms: Vec<String> = args["permissions"].as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|y| y.to_string())).collect())
                .unwrap_or_default();
            store.chain_call(args["run_id"].as_i64().unwrap_or(0),
                args["from_mcp_id"].as_i64().unwrap_or(0),
                args["to_mcp_id"].as_i64().unwrap_or(0), &perms)
                .map(|h| serde_json::to_value(h).unwrap()).map_err(|e| e.to_string())
        }
        "replay_skills" => store.replay_skills()
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "similar_report" => {
            let obs: Vec<SimilarObservation> = serde_json::from_value(args["observations"].clone())
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(similar_report(&obs)).unwrap())
        }
        "gateway_search" => store
            .gateway_search(&s("query"), args["limit"].as_u64().map(|n| n as usize))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "gateway_inspect" => store
            .gateway_inspect(args["mcp_id"].as_i64().unwrap_or(0), &s("tool"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        "gateway_call" => store
            .gateway_call(args["mcp_id"].as_i64().unwrap_or(0), &s("tool"),
                if args["arguments"].is_object() { args["arguments"].clone() } else { json!({}) },
                args["confirm"].as_bool().unwrap_or(false), &s("reason"))
            .map(|r| serde_json::to_value(r).unwrap()).map_err(|e| e.to_string()),
        other => Err(format!("unknown tool {other}")),
    }
}

fn run_mcp_server(store: &Store) {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) if !l.trim().is_empty() => l,
            _ => continue,
        };
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let r = json!({"jsonrpc":"2.0","id":null,
                    "error":{"code":-32700,"message":format!("parse error: {e}")}});
                let _ = writeln!(stdout, "{r}");
                let _ = stdout.flush();
                continue;
            }
        };
        let id = req["id"].clone();
        let method = req["method"].as_str().unwrap_or("");
        let resp: Option<Value> = match method {
            "initialize" => Some(json!({"jsonrpc":"2.0","id":id,"result":{
                "protocolVersion":"2024-11-05","capabilities":{"tools":{}},
                "serverInfo":{"name":"glovebox","version":"0.1.0"}}})),
            m if m.starts_with("notifications/") => None,
            "tools/list" => Some(json!({"jsonrpc":"2.0","id":id,"result":{"tools":tool_defs()}})),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or("");
                let args = &req["params"]["arguments"];
                match call_tool(store, name, args) {
                    Ok(v) => Some(json!({"jsonrpc":"2.0","id":id,"result":{
                        "content":[{"type":"text","text":v.to_string()}],"isError":false}})),
                    Err(e) => Some(json!({"jsonrpc":"2.0","id":id,"result":{
                        "content":[{"type":"text","text":e}],"isError":true}})),
                }
            }
            "ping" => Some(json!({"jsonrpc":"2.0","id":id,"result":{}})),
            _ if id.is_null() => None,
            _ => Some(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
            ),
        };
        if let Some(r) = resp {
            let _ = writeln!(stdout, "{r}");
            let _ = stdout.flush();
        }
    }
}
