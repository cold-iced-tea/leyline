use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use leyline_core::Engine;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

/// Write a line to stdout, treating `BrokenPipe` (e.g. `| head -n 1` or `| true`) as a
/// clean termination (`Ok(false)`) instead of panicking with exit 101.
fn write_stdout_line(text: &str) -> io::Result<bool> {
    let mut out = io::stdout().lock();
    match writeln!(out, "{text}").and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(e),
    }
}

fn write_stdout_raw(text: &str) -> io::Result<bool> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(e),
    }
}

const MAX_INGEST_SCRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLAIMS_STDIN_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
#[derive(Clone, Copy, clap::ValueEnum)]
enum Format {
    Json,
    Marain,
    #[value(name = "marain-v03")]
    MarainV03,
    #[value(name = "marain-1")]
    Marain1,
}

/// Environment variable that selects the default Marain format wherever Leyline picks one on its
/// own (`--orth` defaults and the MCP `format` default). Accepts `marain-1` (the default when
/// unset) or `marain-v03` (explicit v0.3). Any other value fails closed.
const MARAIN_FORMAT_ENV: &str = "LEYLINE_MARAIN_FORMAT";

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Marain => "marain",
            Self::MarainV03 => "marain-v03",
            Self::Marain1 => "marain-1",
        }
    }
}

/// Resolve the default Marain format: Marain-1 unless `LEYLINE_MARAIN_FORMAT=marain-v03`.
fn default_marain_format() -> Result<Format> {
    match std::env::var(MARAIN_FORMAT_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(Format::Marain1),
        Ok(v) if v == "marain-1" => Ok(Format::Marain1),
        Ok(v) if v == "marain-v03" => Ok(Format::MarainV03),
        _ => anyhow::bail!("{MARAIN_FORMAT_ENV} must be marain-1 or marain-v03"),
    }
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
        Format::Marain1 => engine.run_marain_v1(tool, args),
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
    /// Repository root directory to index and query (defaults to '.' for non-checker commands; `taint` and `flow` have no implicit root and return `unknown` `context_missing` on existing-file edits when omitted).
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// Path to the SQLite WAL cache database (defaults to ~/.cache/leyline/<hash>.sqlite).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    /// Task identifier used to isolate loop-detection and claim-check tracking.
    #[arg(long, global = true, default_value = "cli")]
    task_id: String,
    /// Enforce strict bijective wire boundary (orth = strict bijective wire boundary); fails closed with E_ORTH_VIOLATION (exit 1) on non-orth payloads.
    #[arg(long, global = true)]
    orth: bool,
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
        /// Output format (json, marain, marain-v03, or marain-1; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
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
        /// Include full docstrings in compact marain-v03 / marain-1 signature previews.
        #[arg(long)]
        with_docs: bool,
    },
    /// Read a symbol's full source code and interface/body/doc hashes.
    Read {
        /// Output format (json, marain, marain-v03, or marain-1; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Exact symbol ID (path:scope::name) or repository-relative file path.
        symbol_id: String,
        /// Include file-level import declarations alongside the symbol source.
        #[arg(long)]
        include_imports: bool,
    },
    /// Inspect one-hop dependency edges for an indexed symbol or file.
    Deps {
        /// Output format (json, marain, marain-v03, or marain-1; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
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
        /// Emit a bounded @ego neighborhood view (with --format marain-v03 or marain-1).
        #[arg(long)]
        ego: bool,
        /// Maximum displayed peers per edge group or @ego view (defaults to 8 in marain-v03 / marain-1).
        #[arg(long, alias = "limit")]
        max_peers: Option<usize>,
    },
    /// Emit a compact surface digest (50-150 B Marain v0.3 @aspect) for a diff or file paths.
    Aspect {
        /// Output format (marain for compact <=150 B @aspect, marain-v03 or marain-1 for full frame, or json; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Repository-relative file paths, unified diff files, or '-' to read a diff from stdin.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Match a diff's compact surface digest against indexed prior owner rulings (writs).
    #[command(name = "writ-match")]
    WritMatch {
        /// Output format (json for leyline-writ-match/1, marain-v03, marain-1, or marain; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Path to the JSON writ (indexed prior owner ruling) store (defaults to ~/.cache/leyline/writs/<hash>.json).
        #[arg(long)]
        writs: Option<PathBuf>,
        /// Additional threshold paths or symbol identifiers to match against prior writs.
        #[arg(long)]
        threshold: Vec<String>,
        /// Maximum number of ranked writ matches to return (capped at 64).
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Repository-relative file paths, unified diff files, or '-' to read a diff from stdin.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Compute rolling precursor stress score (strain = rolling precursor stress score from near-miss tremor tags on passing runs).
    Strain {
        /// Output format (json for leyline-strain/1, marain-v03, marain-1, or marain; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Path to the JSON tremor (near-miss precursor tag on a passing run) sidecar store (defaults to ~/.cache/leyline/tremors/<hash>.json).
        #[arg(long)]
        tremors: Option<PathBuf>,
        /// Rolling window size for strain computation (capped at 256).
        #[arg(long, default_value_t = leyline_core::DEFAULT_STRAIN_WINDOW)]
        window: usize,
        /// Repository-relative file path or exact symbol identifier.
        target: String,
    },
    /// Synthesize bounded AST-guided defect mutants (foil = AST-forged synthetic defect mutant carrying unforgeable @foil sim=true marker).
    Foil {
        /// Output format (json for leyline-foil/1, marain-v03, marain-1, or marain; under --orth defaults to marain-1, or to LEYLINE_MARAIN_FORMAT when set).
        #[arg(long, value_enum)]
        format: Option<Format>,
        /// Maximum number of synthetic foil mutants to emit (capped at 16).
        #[arg(long, default_value_t = 4)]
        count: usize,
        /// Repository-relative file path or exact symbol identifier.
        target: String,
    },
    /// Validate a Marain wire payload against the strict bijective cloister boundary (orth = strict bijective wire boundary; strips a single trailing LF so CLI stdout pipes cleanly into `orth-check -`; exits 1 with E_ORTH_VIOLATION on violation).
    #[command(name = "orth-check")]
    OrthCheck {
        /// Wire payload file path, or '-' to read from stdin (a single trailing LF is stripped).
        target: String,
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
        /// Output format (json, marain, or marain-v03; marain-1 is not supported).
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
    /// Score a unified diff for new quarantines or tainted edges against the checkout at --root (the parent). Prints one JSON verdict; exits 0 clear, 1 flag, 3 unknown, 2 usage error.
    Taint {
        /// Unified diff file to score, or '-' to read it from stdin.
        #[arg(long)]
        diff: String,
        /// R15: Path to a parent-tree manifest (`git ls-tree -r --full-tree` output) outside --root.
        #[arg(long)]
        root_manifest: Option<PathBuf>,
        /// R35: Expected git tree object id for `--root` / `--root-manifest`.
        #[arg(long)]
        parent_tree: Option<String>,
        /// R6 / R23: Optional path to `external-macros-noread.tsv` loaded at run time.
        #[arg(long)]
        external_macros_noread: Option<PathBuf>,
    },
    /// Score a unified diff for new quarantines or tainted call flows one hop through neighbours, against the checkout at --root (the parent). Prints one JSON verdict; exits 0 clear, 1 flag, 3 unknown, 2 usage error.
    Flow {
        /// Unified diff file to score, or '-' to read it from stdin.
        #[arg(long)]
        diff: String,
        /// R15: Path to a parent-tree manifest (`git ls-tree -r --full-tree` output) outside --root.
        #[arg(long)]
        root_manifest: Option<PathBuf>,
        /// R35: Expected git tree object id for `--root` / `--root-manifest`.
        #[arg(long)]
        parent_tree: Option<String>,
        /// R6 / R23: Optional path to `external-macros-noread.tsv` loaded at run time.
        #[arg(long)]
        external_macros_noread: Option<PathBuf>,
    },
    /// Run the Leyline MCP server over stdio.
    Mcp {
        /// Disable claim anchoring and allow read/verify operations only.
        #[arg(long)]
        verify_only: bool,
    },
}
fn main() -> Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // For the diff checkers, help or version is never a verdict: with `taint` or `flow`
        // anywhere on the line it is a usage error (exit 2, nothing on stdout), so an exit code
        // read as a verdict can never say `clear`. `leyline --help` alone still succeeds.
        Err(e)
            if !e.use_stderr()
                && std::env::args_os()
                    .skip(1)
                    .any(|a| a == "taint" || a == "flow") =>
        {
            let _ = writeln!(io::stderr(), "{e}");
            return Ok(ExitCode::from(2));
        }
        Err(e) if !e.use_stderr() => {
            write_stdout_raw(&e.to_string())?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => e.exit(),
    };
    if let Command::Taint {
        diff,
        root_manifest,
        parent_tree,
        external_macros_noread,
    }
    | Command::Flow {
        diff,
        root_manifest,
        parent_tree,
        external_macros_noread,
    } = &cli.command
    {
        let kind = if matches!(cli.command, Command::Taint { .. }) {
            leyline_core::checker::CheckerKind::Taint
        } else {
            leyline_core::checker::CheckerKind::Flow
        };
        return run_diff_checker(
            kind,
            diff,
            cli.root.as_deref(),
            root_manifest.as_deref(),
            parent_tree.as_deref(),
            external_macros_noread.as_deref(),
            cli.orth,
        );
    }
    if let Command::OrthCheck { target } = &cli.command {
        let payload = read_orth_input(target)?;
        let trimmed = payload.strip_suffix('\n').unwrap_or(&payload);
        return match leyline_core::marain_codec::decode_orth(trimmed) {
            Ok(_) => {
                write_stdout_line(
                    &json!({"format": "leyline-orth-check/1", "status": "ok", "orth": true})
                        .to_string(),
                )?;
                Ok(ExitCode::SUCCESS)
            }
            Err(e) => {
                eprintln!("{e}");
                Ok(ExitCode::from(1))
            }
        };
    }
    if matches!(
        cli.command,
        Command::GraphCheck {
            format: Format::Marain1,
            ..
        }
    ) {
        eprintln!(
            "graph-check does not emit canonical Marain-1 frames and cannot run with format marain-1"
        );
        return Ok(ExitCode::from(1));
    }
    if cli.orth {
        if leyline_core::marain_codec::atom::is_blank_or_invisible(&cli.task_id) {
            eprintln!("E_ORTH_VIOLATION: task_id must not be empty or whitespace under --orth");
            return Ok(ExitCode::from(1));
        }
        let orth_incompatible = match &cli.command {
            Command::Index { .. } => Some("index only emits JSON and cannot run under --orth"),
            Command::ClaimCheck { .. } => {
                Some("claim-check only emits JSON and cannot run under --orth")
            }
            Command::IngestScry { .. } => {
                Some("ingest-scry only emits JSON and cannot run under --orth")
            }
            Command::GraphCheck { .. } => Some(
                "graph-check does not emit canonical Marain v0.3 frames and cannot run under --orth",
            ),
            Command::Find { format, .. }
            | Command::Deps { format, .. }
            | Command::Read { format, .. }
            | Command::Aspect { format, .. }
            | Command::WritMatch { format, .. }
            | Command::Strain { format, .. }
            | Command::Foil { format, .. } => match format {
                Some(Format::Json) => Some("format json is forbidden under --orth"),
                Some(Format::Marain) => Some(
                    "format marain (non-v0.3) is forbidden under --orth; use marain-v03 or marain-1",
                ),
                None | Some(Format::MarainV03 | Format::Marain1) => None,
            },
            Command::Mcp { .. }
            | Command::OrthCheck { .. }
            | Command::Taint { .. }
            | Command::Flow { .. } => None,
        };
        if let Some(reason) = orth_incompatible {
            eprintln!("E_ORTH_VIOLATION: {reason}");
            return Ok(ExitCode::from(1));
        }
    } else if !matches!(cli.command, Command::Mcp { .. } | Command::OrthCheck { .. })
        && leyline_core::marain_codec::atom::is_blank_or_invisible(&cli.task_id)
    {
        anyhow::bail!("task_id must not be empty or whitespace");
    }
    let cli_root = cli.root.unwrap_or_else(|| PathBuf::from("."));
    let (root_hash, db) = {
        let root = cli_root.canonicalize()?;
        let root_hash = leyline_core::stable_path_hash(&root);
        let db = if let Some(path) = cli.db {
            path
        } else {
            let dir = resolve_default_cache_dir(&[".cache", "leyline"], "set HOME or --db")?;
            dir.join(format!("{root_hash}.sqlite"))
        };
        (root_hash, db)
    };
    // Read LEYLINE_MARAIN_FORMAT only where a Marain default is actually needed: an --orth
    // command without --format, or MCP. JSON-only commands and explicit formats never read it,
    // so a bad value cannot break them; where it is needed, a bad value still fails closed.
    let format = match &cli.command {
        Command::Find { format, .. }
        | Command::Deps { format, .. }
        | Command::Read { format, .. }
        | Command::WritMatch { format, .. }
        | Command::Strain { format, .. }
        | Command::Foil { format, .. } => match format {
            Some(f) => *f,
            None if cli.orth => default_marain_format()?,
            None => Format::Json,
        },
        // Without --orth, `aspect` defaults to the v0.3 compact `@aspect` line (`marain`),
        // whatever LEYLINE_MARAIN_FORMAT says: Summonr and Scry store that line and compare it
        // as a raw string, and it decodes as a headerless frame.
        Command::Aspect { format, .. } => match format {
            Some(f) => *f,
            None if cli.orth => default_marain_format()?,
            None => Format::Marain,
        },
        Command::GraphCheck { format, .. } => *format,
        _ => Format::Json,
    };
    let mcp_default_marain = match &cli.command {
        Command::Mcp { .. } => Some(default_marain_format()?),
        _ => None,
    };
    let mut engine = Engine::open(&cli_root, &db)?;
    let emit_with_orth = |text: &str, orth: bool| -> Result<ExitCode> {
        if orth && let Err(e) = leyline_core::marain_codec::decode_orth(text) {
            eprintln!("{e}");
            return Ok(ExitCode::from(1));
        }
        write_stdout_line(text)?;
        Ok(ExitCode::SUCCESS)
    };
    let (tool, mut args) = match cli.command {
        Command::Index { finalize } => ("index", json!({ "finalize":finalize })),
        Command::Find {
            format: _,
            query,
            kind,
            detail,
            limit,
            with_docs,
        } => (
            "find",
            json!({ "query":query,"kind":kind,"detail":detail,"limit":limit,"with_docs":with_docs }),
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
            max_peers,
        } => (
            "deps",
            json!({"symbol_id":symbol_id,"direction":direction,"edge_kinds":edge_kinds,"hops":hops,"ego":ego,"max_peers":max_peers}),
        ),
        Command::Aspect { format: _, targets } => {
            let (file_targets, stdin_diff) = split_targets_and_stdin(targets)?;
            let report = engine.aspect(&file_targets, stdin_diff.as_deref())?;
            let text = match format {
                Format::Marain => report.compact_wire,
                Format::MarainV03 => report.to_marain_v03(&cli.task_id)?,
                Format::Marain1 => report.to_marain_v1(&cli.task_id)?,
                Format::Json => report.to_json().to_string(),
            };
            return emit_with_orth(&text, cli.orth);
        }
        Command::WritMatch {
            format: _,
            writs,
            threshold,
            limit,
            targets,
        } => {
            let (file_targets, stdin_diff) = split_targets_and_stdin(targets)?;
            let writs_path = match writs {
                Some(path) => path,
                None => resolve_default_cache_dir(
                    &[".cache", "leyline", "writs"],
                    "set HOME or --writs",
                )?
                .join(format!("{root_hash}.json")),
            };
            let report = engine.writ_match(
                &file_targets,
                stdin_diff.as_deref(),
                &threshold,
                &writs_path,
                limit,
            )?;
            let text = match format {
                Format::Json => report.to_json().to_string(),
                Format::Marain | Format::MarainV03 => report.to_marain_v03(&cli.task_id)?,
                Format::Marain1 => report.to_marain_v1(&cli.task_id)?,
            };
            return emit_with_orth(&text, cli.orth);
        }
        Command::Strain {
            format: _,
            tremors,
            window,
            target,
        } => {
            let tremors_path = match tremors {
                Some(path) => path,
                None => resolve_default_cache_dir(
                    &[".cache", "leyline", "tremors"],
                    "set HOME or --tremors",
                )?
                .join(format!("{root_hash}.json")),
            };
            let report = engine.strain(&target, &tremors_path, window)?;
            let text = match format {
                Format::Json => report.to_json()?.to_string(),
                Format::Marain | Format::MarainV03 => report.to_marain_v03(&cli.task_id)?,
                Format::Marain1 => report.to_marain_v1(&cli.task_id)?,
            };
            return emit_with_orth(&text, cli.orth);
        }
        Command::Foil {
            format: _,
            count,
            target,
        } => {
            let report = engine.foil(&target, count)?;
            let text = match format {
                Format::Json => report.to_json().to_string(),
                Format::Marain | Format::MarainV03 => report.to_marain_v03(&cli.task_id)?,
                Format::Marain1 => report.to_marain_v1(&cli.task_id)?,
            };
            return emit_with_orth(&text, cli.orth);
        }
        Command::OrthCheck { .. } | Command::Taint { .. } | Command::Flow { .. } => {
            unreachable!("handled before engine open")
        }
        Command::ClaimCheck {
            action,
            claims,
            finalize,
        } => {
            let items: Value = if claims == "-" {
                let bytes = read_bounded_stdin(MAX_CLAIMS_STDIN_BYTES, "claim-check stdin")?;
                serde_json::from_slice(&bytes)?
            } else {
                ensure!(
                    claims.len() <= MAX_CLAIMS_STDIN_BYTES,
                    "claim-check input exceeds {MAX_CLAIMS_STDIN_BYTES} bytes"
                );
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
        Command::IngestScry { file } => {
            let bytes =
                read_bounded_regular_file(&file, MAX_INGEST_SCRY_BYTES, "ingest-scry input")?;
            let data: Value = serde_json::from_slice(&bytes)?;
            ("ingest-scry", json!({"data": data}))
        }
        Command::Mcp { verify_only } => {
            let default_marain = mcp_default_marain.expect("resolved for the mcp command");
            serve(&mut engine, verify_only, cli.orth, default_marain)?;
            return Ok(ExitCode::SUCCESS);
        }
    };
    args["task_id"] = json!(cli.task_id);
    let (result, text) = execute(&mut engine, tool, &args, format)?;
    let is_stale_claim = tool == "claim-check" && result["status"] != "ok";
    if cli.orth
        && let Err(e) = leyline_core::marain_codec::decode_orth(&text)
    {
        eprintln!("{e}");
        return Ok(if is_stale_claim {
            ExitCode::from(5)
        } else {
            ExitCode::from(1)
        });
    }
    write_stdout_line(&text)?;
    Ok(if is_stale_claim {
        ExitCode::from(5)
    } else if tool == "graph-check" && result["ok"] != true {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn ensure_no_symlink_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                "refusing symlink or non-directory cache path `{}`",
                path.display()
            );
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Environment variable naming the directory under which `taint`/`flow` create their private
/// scratch tree (default `~/.cache/agent-targets`). The tree is removed when the check ends.
const SCRATCH_DIR_ENV: &str = "LEYLINE_SCRATCH_DIR";

/// `leyline taint|flow --diff FILE [--root CHECKOUT] [--root-manifest MANIFEST]`: one JSON verdict on stdout, exit 0 clear,
/// 1 flag, 3 unknown, 2 usage error (nothing on stdout). There is no implicit `--root`.
fn run_diff_checker(
    kind: leyline_core::checker::CheckerKind,
    diff: &str,
    root: Option<&Path>,
    root_manifest: Option<&Path>,
    parent_tree: Option<&str>,
    external_macros_noread: Option<&Path>,
    orth: bool,
) -> Result<ExitCode> {
    use leyline_core::checker::{CheckOptions, check_diff_bytes, contract::safe_text};
    let usage = |msg: &str| -> Result<ExitCode> {
        eprintln!("{}: {}", kind.name(), safe_text(msg));
        Ok(ExitCode::from(2))
    };
    if orth {
        return usage("emits the JSON checker verdict and cannot run under --orth");
    }
    // S12: check every component of `--root` with `symlink_metadata` before canonicalising. A
    // symlinked `--root` (or symlinked parent component) is not a usage error; it flows into
    // `check_diff_bytes` and produces `unknown` (`root_not_parent`).
    let (check_root, canon_root_for_scratch): (Option<PathBuf>, Option<PathBuf>) = match root {
        None => (None, None),
        Some(r) if leyline_core::checker::root_has_symlink_component(r) => {
            let canon = r.canonicalize().ok();
            (Some(r.to_path_buf()), canon)
        }
        Some(r) => match fs::symlink_metadata(r) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let canon = r.canonicalize().ok();
                (Some(r.to_path_buf()), canon)
            }
            Ok(meta) if meta.file_type().is_dir() => match r.canonicalize() {
                Ok(c) if c.is_dir() => (Some(r.to_path_buf()), Some(c)),
                _ => return usage("--root is not a readable directory"),
            },
            _ => return usage("--root is not a readable directory"),
        },
    };
    let mut opts = CheckOptions::new(PathBuf::new());
    opts.root_manifest = root_manifest.map(Path::to_path_buf);
    opts.parent_tree = parent_tree.map(str::to_owned);
    opts.external_macros_noread = external_macros_noread.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("LEYLINE_EXTERNAL_MACROS_NOREAD")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let cap = opts.limits.max_input_bytes;
    let bytes = if diff == "-" {
        let mut buf = Vec::new();
        if io::stdin()
            .take(cap as u64 + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            return usage("could not read the diff from stdin");
        }
        buf
    } else {
        match fs::File::open(diff) {
            Ok(f) => {
                let mut buf = Vec::new();
                if f.take(cap as u64 + 1).read_to_end(&mut buf).is_err() {
                    return usage("could not read --diff");
                }
                buf
            }
            Err(_) => return usage("could not open --diff"),
        }
    };
    opts.scratch_base = match std::env::var_os(SCRATCH_DIR_ENV).filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => match resolve_default_cache_dir(
            &[".cache", "agent-targets"],
            "set HOME or LEYLINE_SCRATCH_DIR",
        ) {
            Ok(d) => d,
            Err(e) => return usage(&e.to_string()),
        },
    };
    if let Some(ref cr) = canon_root_for_scratch
        && resolve_existing_prefix(&opts.scratch_base).starts_with(cr)
    {
        return usage("the scratch directory must not be inside --root");
    }
    if fs::create_dir_all(&opts.scratch_base).is_err() {
        return usage("the scratch directory could not be created");
    }
    match leyline_core::checker::fsx::check_base(&opts.scratch_base) {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            return usage(
                "the scratch directory must belong to this user and not be writable by others (unless sticky)",
            );
        }
        Err(_) => return usage("the scratch directory is not a readable directory"),
    }
    let report = check_diff_bytes(kind, &bytes, check_root.as_deref(), &opts);
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    let _ = writeln!(
        io::stderr(),
        "{}: verdict={} findings={} rules={:?} timing_ms={}",
        kind.name(),
        report.verdict().as_str(),
        report.findings.len(),
        rules,
        report.timing_ms
    );
    // A verdict that cannot be delivered is unknown (exit 3), never read as a flag or clear.
    if !matches!(write_stdout_line(&report.to_json_string()), Ok(true)) {
        return Ok(ExitCode::from(3));
    }
    Ok(ExitCode::from(
        u8::try_from(report.exit_code()).unwrap_or(3),
    ))
}

/// Canonicalize the longest existing ancestor of `path` and append the rest, so a scratch path
/// that does not exist yet is still compared against `--root` through any symlinks.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut rest = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(c) = cur.canonicalize() {
            let mut out = c;
            for seg in rest.iter().rev() {
                out.push(seg);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                cur = parent;
            }
            _ => return abs,
        }
    }
}

fn resolve_default_cache_dir(subdirs: &[&str], missing_home_msg: &'static str) -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .context(missing_home_msg)?;
    let mut cur = PathBuf::from(home);
    ensure_no_symlink_dir(&cur)?;
    for seg in subdirs {
        cur.push(seg);
        ensure_no_symlink_dir(&cur)?;
        match fs::create_dir(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        ensure_no_symlink_dir(&cur)?;
    }
    Ok(cur)
}

fn read_bounded_stdin(max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    io::stdin()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)?;
    ensure!(buf.len() <= max_bytes, "{label} exceeds {max_bytes} bytes");
    Ok(buf)
}

fn ensure_no_symlink_ancestors(path: &Path) -> Result<()> {
    let mut cur = PathBuf::new();
    let mut components = path.components().peekable();
    while let Some(comp) = components.next() {
        cur.push(comp);
        if components.peek().is_none() {
            break;
        }
        if matches!(
            comp,
            std::path::Component::RootDir | std::path::Component::Prefix(_)
        ) {
            continue;
        }
        let meta = fs::symlink_metadata(&cur).with_context(|| {
            format!(
                "refusing symlink or inaccessible ancestor `{}`",
                cur.display()
            )
        })?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_dir(),
            "refusing symlink or non-directory ancestor `{}`",
            cur.display()
        );
    }
    Ok(())
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    ensure_no_symlink_ancestors(path)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;

        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
        const O_NOFOLLOW: i32 = 0o200000;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "sparc", target_arch = "sparc64")
        ))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(all(
            target_os = "linux",
            not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;

        #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
        const O_NONBLOCK: i32 = 0o200;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "sparc", target_arch = "sparc64")
        ))]
        const O_NONBLOCK: i32 = 0x4000;
        #[cfg(all(
            target_os = "linux",
            not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        const O_NONBLOCK: i32 = 0o4000;

        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;

        fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)
            .with_context(|| format!("refusing symlink or non-regular file `{}`", path.display()))?
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let file = {
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            !meta.file_type().is_symlink() && meta.file_type().is_file(),
            "refusing symlink or non-regular file `{}`",
            path.display()
        );
        fs::File::open(path)?
    };
    ensure!(
        file.metadata()?.file_type().is_file(),
        "refusing symlink or non-regular file `{}`",
        path.display()
    );
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= max_bytes, "{label} exceeds {max_bytes} bytes");
    Ok(buf)
}

fn read_orth_input(target: &str) -> Result<String> {
    let max_bytes = leyline_core::marain_codec::limits::MAX_FRAME_BYTES;
    let buf = if target == "-" {
        read_bounded_stdin(max_bytes, "orth input")?
    } else {
        read_bounded_regular_file(&PathBuf::from(target), max_bytes, "orth input")?
    };
    String::from_utf8(buf).context("orth input must be valid UTF-8")
}
fn tools(verify_only: bool, orth: bool, default_marain: Format) -> Value {
    let string = json!({"type":"string","minLength":1});
    let spec = |name: &str, desc: &str, mut props: Value, mut required: Vec<&str>| {
        props["task_id"] = string.clone();
        if name != "claim_check" {
            props["format"] = if orth {
                json!({"type":"string","enum":["marain-v03","marain-1"],"default":default_marain.name()})
            } else {
                json!({"type":"string","enum":["marain","marain-v03","marain-1","json"],"default":default_marain.name()})
            };
        }
        required.push("task_id");
        json!({"name":format!("leyline_{name}"),"description":desc,"annotations":{"readOnlyHint":verify_only||name!="claim_check"},"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    };
    let mut list = vec![
        spec(
            "find",
            "Search symbol IDs, signatures, files, and symbol bodies.",
            json!({"query":string,"kind":string,"detail":{"enum":["fold","preview","full"]},"limit":{"type":"integer","minimum":1},"with_docs":{"type":"boolean"}}),
            vec!["query"],
        ),
        spec(
            "deps",
            "Read one hop of typed graph edges.",
            json!({"symbol_id":string,"direction":{"enum":["in","out","both"]},"edge_kinds":{"type":"array","items":string},"hops":{"const":1},"ego":{"type":"boolean"},"max_peers":{"type":"integer","minimum":1}}),
            vec!["symbol_id"],
        ),
        spec(
            "read",
            "Read a complete source construct and its hashes.",
            json!({"symbol_id":string,"include_imports":{"type":"boolean"}}),
            vec!["symbol_id"],
        ),
    ];
    if !orth {
        list.push(spec(
            "claim_check",
            "Anchor hashes or verify existing claims by claim_id.",
            json!({"action":{"enum":if verify_only{vec!["verify"]}else{vec!["anchor","verify"]}},"claims":{"type":"array","minItems":1,"items":{"type":"object","required":["claim_id"],"properties":{"claim_id":string,"symbol_id":string,"tier":{"enum":["interface","impl","doc","ident"]},"bound_ident":string,"expected_sig_hash":string,"expected_body_hash":string,"expected_doc_hash":string,"status":{"enum":["TRUE","FALSE"]}}}}}),
            vec!["action", "claims"],
        ));
    }
    Value::Array(list)
}
fn call(
    engine: &mut Engine,
    p: &Value,
    verify_only: bool,
    orth: bool,
    default_marain: Format,
) -> Result<Value> {
    let name = p["name"].as_str().context("missing name")?;
    if orth && name == "leyline_claim_check" {
        anyhow::bail!(
            "E_ORTH_VIOLATION: leyline_claim_check only emits JSON and is forbidden under --orth"
        );
    }
    let specs = tools(verify_only, false, default_marain);
    let spec = specs
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .context("unknown tool")?;
    let a = &p["arguments"];
    ensure!(
        a["task_id"]
            .as_str()
            .is_some_and(|x| !leyline_core::marain_codec::atom::is_blank_or_invisible(x)),
        "task_id required"
    );
    let args_obj = a.as_object().context("expected arguments")?;
    if let Some(req) = spec["inputSchema"]["required"].as_array() {
        for r in req {
            if let Some(field) = r.as_str() {
                ensure!(
                    args_obj.contains_key(field),
                    "missing required argument {field}"
                );
            }
        }
    }
    for (key, val) in args_obj {
        let prop = &spec["inputSchema"]["properties"][key];
        ensure!(!prop.is_null(), "unknown argument {key}");
        validate_mcp_arg_value(key, val, prop)?;
    }
    ensure!(
        !verify_only || name != "leyline_claim_check" || a["action"] == "verify",
        "anchoring disabled"
    );
    if orth && name == "leyline_claim_check" {
        anyhow::bail!(
            "E_ORTH_VIOLATION: leyline_claim_check only emits JSON and is forbidden under --orth"
        );
    }
    // Presentation must not affect exact-repeat detection or claim checks.
    let mut args = a.clone();
    let format = match args.as_object_mut().unwrap().remove("format") {
        None if name == "leyline_claim_check" => Format::Json,
        None => default_marain,
        Some(v) if v == "json" => Format::Json,
        Some(v) if v == "marain" => Format::Marain,
        Some(v) if v == "marain-v03" => Format::MarainV03,
        Some(v) if v == "marain-1" => Format::Marain1,
        _ => anyhow::bail!("format must be marain, marain-v03, marain-1, or json"),
    };
    if orth && !matches!(format, Format::MarainV03 | Format::Marain1) {
        anyhow::bail!(
            "E_ORTH_VIOLATION: MCP tool calls under --orth require format marain-v03 or marain-1"
        );
    }
    let (value, text) = execute(engine, &name[8..].replace('_', "-"), &args, format)?;
    if orth {
        leyline_core::marain_codec::decode_orth(&text)
            .map_err(|e| anyhow::anyhow!("E_ORTH_VIOLATION: {e}"))?;
        return Ok(json!({"content":[{"type":"text","text":text}]}));
    }
    Ok(
        json!({"content":[{"type":"text","text":text}],"structuredContent":value,"_meta":value["_meta"]}),
    )
}

fn validate_mcp_arg_value(key: &str, val: &Value, schema: &Value) -> Result<()> {
    if let Some(expected_const) = schema.get("const") {
        ensure!(val == expected_const, "invalid value for {key}");
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        ensure!(allowed.contains(val), "invalid enum value for {key}");
    }
    if let Some(ty) = schema.get("type").and_then(Value::as_str) {
        match ty {
            "string" => {
                let s = val
                    .as_str()
                    .with_context(|| format!("argument {key} must be a string"))?;
                if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64) {
                    ensure!(
                        s.len() >= min_len as usize
                            && (min_len == 0
                                || !leyline_core::marain_codec::atom::is_blank_or_invisible(s)),
                        "argument {key} must be non-empty"
                    );
                }
            }
            "integer" => {
                ensure!(
                    val.is_i64() || val.is_u64(),
                    "argument {key} must be an integer"
                );
                if let Some(min_u) = schema.get("minimum").and_then(Value::as_u64) {
                    let Some(n) = val.as_u64() else {
                        anyhow::bail!("argument {key} must be >= {min_u}");
                    };
                    ensure!(n >= min_u, "argument {key} must be >= {min_u}");
                } else if let Some(min_i) = schema.get("minimum").and_then(Value::as_i64)
                    && let Some(n) = val.as_i64()
                {
                    ensure!(n >= min_i, "argument {key} must be >= {min_i}");
                }
            }
            "boolean" => {
                ensure!(val.is_boolean(), "argument {key} must be a boolean");
            }
            "array" => {
                let arr = val
                    .as_array()
                    .with_context(|| format!("argument {key} must be an array"))?;
                if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64) {
                    ensure!(
                        arr.len() >= min_items as usize,
                        "argument {key} must have at least {min_items} items"
                    );
                }
                if let Some(item_schema) = schema.get("items") {
                    for item in arr {
                        validate_mcp_arg_value(key, item, item_schema)?;
                    }
                }
            }
            "object" => {
                let obj = val
                    .as_object()
                    .with_context(|| format!("argument {key} must be an object"))?;
                if let Some(req) = schema.get("required").and_then(Value::as_array) {
                    for r in req {
                        if let Some(field) = r.as_str() {
                            ensure!(
                                obj.contains_key(field),
                                "argument {key} missing required field {field}"
                            );
                        }
                    }
                }
                if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                    for (k, v) in obj {
                        let prop_schema = props
                            .get(k)
                            .with_context(|| format!("unknown field {k} in argument {key}"))?;
                        validate_mcp_arg_value(k, v, prop_schema)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
fn drain_until_newline(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

fn serve(engine: &mut Engine, verify_only: bool, orth: bool, default_marain: Format) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let n = reader
            .by_ref()
            .take(MAX_MCP_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        let ended_with_newline = raw.ends_with(b"\n");
        if ended_with_newline {
            raw.pop();
            if raw.ends_with(b"\r") {
                raw.pop();
            }
        }
        if raw.len() > MAX_MCP_LINE_BYTES {
            if !ended_with_newline {
                drain_until_newline(&mut reader)?;
            }
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("Parse error: line exceeds {MAX_MCP_LINE_BYTES} bytes")}}).to_string(),
            )? {
                break;
            }
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw) else {
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: invalid UTF-8"}}).to_string(),
            )? {
                break;
            }
            continue;
        };
        let Ok(m) = serde_json::from_str::<Value>(line) else {
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
                    .to_string(),
            )? {
                break;
            }
            continue;
        };
        if !m.is_object() {
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}).to_string(),
            )? {
                break;
            }
            continue;
        }
        if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let id = m
                .get("id")
                .filter(|v| v.is_string() || v.is_number() || v.is_null())
                .cloned()
                .unwrap_or(Value::Null);
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"Invalid Request"}}).to_string(),
            )? {
                break;
            }
            continue;
        }
        if let Some(raw_id) = m.get("id")
            && !(raw_id.is_string() || raw_id.is_number() || raw_id.is_null())
        {
            if !write_stdout_line(
                &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request: invalid id"}}).to_string(),
            )? {
                break;
            }
            continue;
        }
        let Some(method) = m
            .get("method")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            if let Some(id) = m.get("id")
                && !write_stdout_line(
                    &json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"Invalid Request: missing or invalid method"}}).to_string(),
                )?
            {
                break;
            }
            continue;
        };
        if m.get("id").is_none() {
            continue;
        }
        let mut reply = json!({"jsonrpc":"2.0","id":m["id"]});
        let p = &m["params"];
        if !p.is_null() && !p.is_object() {
            reply["error"] = json!({"code":-32602,"message":"Invalid params: expected object"});
            if !write_stdout_line(&reply.to_string())? {
                break;
            }
            continue;
        }
        reply["result"] = match method {
            "initialize" => {
                json!({"protocolVersion":p["protocolVersion"].as_str().filter(|v|matches!(*v,"2024-11-05"|"2025-03-26"|"2025-11-25")).unwrap_or("2025-06-18"),"capabilities":{"tools":{}},"serverInfo":{"name":"leyline","version":env!("CARGO_PKG_VERSION")}})
            }
            "ping" => json!({}),
            "tools/list" => json!({"tools":tools(verify_only, orth, default_marain)}),
            "tools/call" => call(engine, p, verify_only, orth, default_marain).unwrap_or_else(
                |e| json!({"isError":true,"content":[{"type":"text","text":e.to_string()}]}),
            ),
            _ => {
                reply["error"] = json!({"code":-32601,"message":"Method not found"});
                if !write_stdout_line(&reply.to_string())? {
                    break;
                }
                continue;
            }
        };
        if !write_stdout_line(&reply.to_string())? {
            break;
        }
    }
    Ok(())
}

fn split_targets_and_stdin(targets: Vec<String>) -> Result<(Vec<String>, Option<String>)> {
    let mut file_targets = Vec::new();
    let mut read_stdin = false;
    for t in targets {
        if t == "-" {
            read_stdin = true;
        } else {
            file_targets.push(t);
        }
    }
    let stdin_diff = if read_stdin {
        let mut buf = Vec::new();
        let limit = (leyline_core::MAX_DIFF_BYTES as u64) + 1;
        io::stdin().take(limit).read_to_end(&mut buf)?;
        ensure!(
            buf.len() <= leyline_core::MAX_DIFF_BYTES,
            "stdin diff exceeds {} bytes",
            leyline_core::MAX_DIFF_BYTES
        );
        Some(String::from_utf8(buf).context("stdin diff must be valid UTF-8")?)
    } else {
        None
    };
    Ok((file_targets, stdin_diff))
}
