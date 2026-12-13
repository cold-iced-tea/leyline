use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn stdio_contract() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("demo.py"),
        "def f(): pass\ndef test_x(): f()",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_leyline"))
        .arg("--root")
        .arg(dir.path())
        .arg("--db")
        .arg(dir.path().join("db"))
        .args(["mcp", "--verify-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut send = |id: u32, method: &str, params: Value| {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        )
        .unwrap();
    };
    send(1, "initialize", json!({"protocolVersion":"2025-06-18"}));
    send(2, "tools/list", json!({}));
    for (ix, (name, args)) in [
        ("leyline_find", json!({"task_id":"t","query":"f"})),
        (
            "leyline_read",
            json!({"task_id":"t","symbol_id":"demo.py:f"}),
        ),
        (
            "leyline_deps",
            json!({"task_id":"t","symbol_id":"demo.py:f","edge_kinds":["TESTS"]}),
        ),
        (
            "leyline_claim_check",
            json!({"task_id":"t","action":"verify","claims":[{"claim_id":"x"}]}),
        ),
        (
            "leyline_claim_check",
            json!({"task_id":"t","action":"anchor","claims":[]}),
        ),
        ("leyline_index", json!({"task_id":"t"})),
    ]
    .into_iter()
    .enumerate()
    {
        send(
            3 + ix as u32,
            "tools/call",
            json!({"name":name,"arguments":args}),
        );
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let results: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap()["result"].clone())
        .collect();
    assert_eq!(results[1]["tools"].as_array().unwrap().len(), 4);
    for result in &results[2..6] {
        assert_eq!(result["_meta"]["task_id"], "t", "{result}");
    }
    assert_eq!(results[3]["structuredContent"]["source"], "def f(): pass");
    assert_eq!(results[4]["structuredContent"]["edges"][0]["kind"], "TESTS");
    assert_eq!(results[5]["structuredContent"]["status"], "stale_detected");
    assert_eq!(results[6]["isError"], true);
    assert_eq!(results[7]["isError"], true);
}
