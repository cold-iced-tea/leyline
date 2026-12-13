use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use leyline_core::Engine;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead},
    path::PathBuf,
    process::ExitCode,
};
#[derive(Clone, Copy, clap::ValueEnum)]
enum Format {
    Json,
    Marain,
    #[value(name = "marain-v03")]
    MarainV03,
}

fn execute(
    engine: &mut Engine,
    tool: &str,
    args: &Value,
    format: Format,
) -> Result<(Value, String)> {
    match format {
        Format::Marain => engine.run_marain(tool, args),
        Format::MarainV03 => engine.run_marain_v03(tool, args),
        Format::Json => {
            let value = engine.run(tool, args)?;
            let text = value.to_string();
            Ok((value, text))
        }
    }
}

/// On-demand Rust and Python symbol indexer, graph query engine, and MCP server.
#[derive(Parser)]
#[command(
    version,
    about = "On-demand Rust and Python symbol indexer, dependency graph, and claim verifier"
)]
struct Cli {
    /// Repository root directory to index and query.
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    /// Path to the SQLite WAL cache database (defaults to ~/.cache/leyline/<hash>.sqlite).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    /// Task identifier used to isolate loop-detection and claim-check tracking.
    #[arg(long, global = true, default_value = "cli")]
    task_id: String,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Index or refresh Rust and Python source files under --root.
    Index {
        /// Finalize suspended parse faults and invalidate stale claims.
        #[arg(long)]
        finalize: bool,
    },
    /// Search symbols, signatures, files, and bodies by query string.
    Find {
        /// Output format (json, marain, or marain-v03).
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Search query (symbol name, path fragment, or keywords).
        query: String,
        /// Restrict matches to a specific symbol kind (e.g. function, method, struct, file).
        #[arg(long)]
        kind: Option<String>,
        /// Level of detail to return: fold, preview, or full.
        #[arg(long, default_value = "preview")]
        detail: String,
        /// Maximum number of matches to return (capped at 3 for full detail).
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Read a symbol's full source code and interface/body/doc hashes.
    Read {
        /// Output format (json, marain, or marain-v03).
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Exact symbol ID (path:scope::name) or repository-relative file path.
        symbol_id: String,
        /// Include file-level import declarations alongside the symbol source.
        #[arg(long)]
        include_imports: bool,
    },
    /// Inspect one-hop dependency edges for an indexed symbol or file.
    Deps {
        /// Output format (json, marain, or marain-v03).
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Exact symbol ID (path:scope::name) or repository-relative file path.
        symbol_id: String,
        /// Edge traversal direction: in, out, or both.
        #[arg(long, default_value = "both")]
        direction: String,
        /// Comma-separated edge kinds to include (e.g. CALLS,TESTS,USES_TYPE,CO_CHANGES_WITH).
        #[arg(long, value_delimiter = ',')]
        edge_kinds: Option<Vec<String>>,
        /// Traversal depth (currently fixed at 1 hop).
        #[arg(long, default_value_t = 1)]
        hops: u8,
        /// Emit a bounded @ego neighborhood view (with --format marain-v03).
        #[arg(long)]
        ego: bool,
    },
    /// Anchor or verify hash-pinned claims against live indexed symbols.
    ClaimCheck {
        /// Action to perform: anchor or verify.
        #[arg(long)]
        action: String,
        /// JSON array of claim objects, or '-' to read JSON from stdin.
        #[arg(long)]
        claims: String,
        /// Finalize suspended parse faults before evaluating claims.
        #[arg(long)]
        finalize: bool,
    },
    /// Check the IMPORTS graph for cycles; exits 1 on cycles, quarantined files, or errors.
    GraphCheck {
        /// Output format.
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Check for import cycles (the default and only check).
        #[arg(long)]
        cycles: bool,
    },
    /// Ingest a Scry repository digest JSON file to populate co-change edges.
    IngestScry {
        /// Path to the Scry repo digest JSON file.
        file: PathBuf,
    },
    /// Run the Leyline MCP server over stdio.
    Mcp {
        /// Disable claim anchoring and allow read/verify operations only.
        #[arg(long)]
        verify_only: bool,
    },
}
fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let db = if let Some(path) = cli.db {
        path
    } else {
        let root = cli.root.canonicalize()?;
        let home = std::env::var_os("HOME").context("set HOME or --db")?;
        let dir = PathBuf::from(home).join(".cache/leyline");
        fs::create_dir_all(&dir)?;
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        root.hash(&mut hash);
        dir.join(format!("{:x}.sqlite", hash.finish()))
    };
    let mut engine = Engine::open(&cli.root, &db)?;
    let format = match &cli.command {
        Command::Find { format, .. }
        | Command::Deps { format, .. }
        | Command::Read { format, .. }
        | Command::GraphCheck { format, .. } => *format,
        _ => Format::Json,
    };
    let (tool, mut args) = match cli.command {
        Command::Index { finalize } => ("index", json!({ "finalize":finalize })),
        Command::Find {
            format: _,
            query,
            kind,
            detail,
            limit,
        } => (
            "find",
            json!({ "query":query,"kind":kind,"detail":detail,"limit":limit }),
        ),
        Command::Read {
            format: _,
            symbol_id,
            include_imports,
        } => (
            "read",
            json!({"symbol_id":symbol_id,"include_imports":include_imports}),
        ),
        Command::Deps {
            format: _,
            symbol_id,
            direction,
            edge_kinds,
            hops,
            ego,
        } => (
            "deps",
            json!({"symbol_id":symbol_id,"direction":direction,"edge_kinds":edge_kinds,"hops":hops,"ego":ego}),
        ),
        Command::ClaimCheck {
            action,
            claims,
            finalize,
        } => {
            let items: Value = if claims == "-" {
                serde_json::from_reader(io::stdin())?
            } else {
                serde_json::from_str(&claims)?
            };
            (
                "claim-check",
                json!({"claims":items,"action":action,"finalize":finalize}),
            )
        }
        Command::GraphCheck { format: _, cycles } => {
            // Default to cycle checking when invoked as `leyline graph-check` or `leyline graph-check --cycles`.
            let _ = cycles;
            ("graph-check", json!({"cycles": true}))
        }
        Command::IngestScry { file } => (
            "ingest-scry",
            json!({"data":serde_json::from_reader::<_,Value>(fs::File::open(file)?)?}),
        ),
        Command::Mcp { verify_only } => {
            serve(&mut engine, verify_only)?;
            return Ok(ExitCode::SUCCESS);
        }
    };
    args["task_id"] = json!(cli.task_id);
    let (result, text) = execute(&mut engine, tool, &args, format)?;
    println!("{text}");
    Ok(if tool == "claim-check" && result["status"] != "ok" {
        ExitCode::from(5)
    } else if tool == "graph-check" && result["ok"] != true {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
fn tools(verify_only: bool) -> Value {
    let string = json!({"type":"string","minLength":1});
    let spec = |name: &str, desc: &str, mut props: Value, mut required: Vec<&str>| {
        props["task_id"] = string.clone();
        if name != "claim_check" {
            props["format"] =
                json!({"type":"string","enum":["marain","marain-v03","json"],"default":"marain"});
        }
        required.push("task_id");
        json!({"name":format!("leyline_{name}"),"description":desc,"annotations":{"readOnlyHint":verify_only||name!="claim_check"},"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    };
    json!([
        spec(
            "find",
            "Search symbol IDs, signatures, files, and symbol bodies.",
            json!({"query":string,"kind":string,"detail":{"enum":["fold","preview","full"]},"limit":{"type":"integer","minimum":1}}),
            vec!["query"]
        ),
        spec(
            "deps",
            "Read one hop of typed graph edges.",
            json!({"symbol_id":string,"direction":{"enum":["in","out","both"]},"edge_kinds":{"type":"array","items":string},"hops":{"const":1},"ego":{"type":"boolean"}}),
            vec!["symbol_id"]
        ),
        spec(
            "read",
            "Read a complete source construct and its hashes.",
            json!({"symbol_id":string,"include_imports":{"type":"boolean"}}),
            vec!["symbol_id"]
        ),
        spec(
            "claim_check",
            "Anchor hashes or verify existing claims by claim_id.",
            json!({"action":{"enum":if verify_only{vec!["verify"]}else{vec!["anchor","verify"]}},"claims":{"type":"array","minItems":1,"items":{"type":"object","required":["claim_id"],"properties":{"claim_id":string,"symbol_id":string,"tier":{"enum":["interface","impl","doc","ident"]},"bound_ident":string,"expected_sig_hash":string,"expected_body_hash":string,"expected_doc_hash":string,"status":{"enum":["TRUE","FALSE"]}}}}}),
            vec!["action", "claims"]
        )
    ])
}
fn call(engine: &mut Engine, p: &Value, verify_only: bool) -> Result<Value> {
    let name = p["name"].as_str().context("missing name")?;
    let specs = tools(verify_only);
    let spec = specs
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .context("unknown tool")?;
    let a = &p["arguments"];
    ensure!(
        a["task_id"].as_str().is_some_and(|x| !x.is_empty()),
        "task_id required"
    );
    for key in a.as_object().context("expected arguments")?.keys() {
        ensure!(
            !spec["inputSchema"]["properties"][key].is_null(),
            "unknown argument {key}"
        );
    }
    ensure!(
        !verify_only || name != "leyline_claim_check" || a["action"] == "verify",
        "anchoring disabled"
    );
    // Presentation must not affect exact-repeat detection or claim checks.
    let mut args = a.clone();
    let format = match args.as_object_mut().unwrap().remove("format") {
        None if name == "leyline_claim_check" => Format::Json,
        None => Format::Marain,
        Some(v) if v == "json" => Format::Json,
        Some(v) if v == "marain" => Format::Marain,
        Some(v) if v == "marain-v03" => Format::MarainV03,
        _ => anyhow::bail!("format must be marain, marain-v03, or json"),
    };
    let (value, text) = execute(engine, &name[8..].replace('_', "-"), &args, format)?;
    Ok(
        json!({"content":[{"type":"text","text":text}],"structuredContent":value,"_meta":value["_meta"]}),
    )
}
fn serve(engine: &mut Engine, verify_only: bool) -> Result<()> {
    for line in io::stdin().lock().lines() {
        let Ok(m) = serde_json::from_str::<Value>(&line?) else {
            println!(
                "{}",
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
            );
            continue;
        };
        if m.get("id").is_none() {
            continue;
        }
        let mut reply = json!({"jsonrpc":"2.0","id":m["id"]});
        let p = &m["params"];
        reply["result"] = match m["method"].as_str().unwrap_or("") {
            "initialize" => {
                json!({"protocolVersion":p["protocolVersion"].as_str().filter(|v|matches!(*v,"2024-11-05"|"2025-03-26"|"2025-11-25")).unwrap_or("2025-06-18"),"capabilities":{"tools":{}},"serverInfo":{"name":"leyline","version":env!("CARGO_PKG_VERSION")}})
            }
            "ping" => json!({}),
            "tools/list" => json!({"tools":tools(verify_only)}),
            "tools/call" => call(engine, p, verify_only).unwrap_or_else(
                |e| json!({"isError":true,"content":[{"type":"text","text":e.to_string()}]}),
            ),
            _ => {
                reply["error"] = json!({"code":-32601,"message":"Method not found"});
                println!("{reply}");
                continue;
            }
        };
        println!("{reply}");
    }
    Ok(())
}
