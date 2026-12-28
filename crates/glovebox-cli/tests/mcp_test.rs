use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// Real stdio MCP round-trip against the built glovebox binary:
/// seed -> initialize -> tools/list -> route_task -> propose_add_mcp.
#[test]
fn mcp_stdio_round_trip() {
    let bin = env!("CARGO_BIN_EXE_glovebox");
    let db = std::env::temp_dir().join(format!("glovebox-test-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db);
    let out = Command::new(bin)
        .args(["--db", db.to_str().unwrap(), "seed"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "seed failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut child = Command::new(bin)
        .args(["--db", db.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |req: &str| -> serde_json::Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    assert_eq!(init["result"]["serverInfo"]["name"], "glovebox");

    let tools = rpc(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "route_task",
        "report_outcome",
        "submit_skill_draft",
        "propose_add_mcp",
        "list_library",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected}: {names:?}"
        );
    }

    let routed = rpc(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"route_task","arguments":{"task":"逆向授权校验"}}}"#,
    );
    let text = routed["result"]["content"][0]["text"].as_str().unwrap();
    let route: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(route["candidates"][0]["tier"], 1);
    assert_eq!(route["candidates"][0]["skill_name"], "授权校验逆向");

    let proposed = rpc(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"propose_add_mcp","arguments":{"name":"New MCP","command":"new-mcp --stdio","tags":["逆向"],"reason":"needed"}}}"#,
    );
    let text = proposed["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("pending user approval"), "{text}");

    drop(stdin);
    let _ = child.kill();
    let _ = std::fs::remove_file(&db);
}
