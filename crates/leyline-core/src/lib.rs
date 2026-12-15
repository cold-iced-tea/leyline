pub mod aspect;
pub mod checker;
mod db;
pub mod dbsp;
pub mod foil;
pub mod grade;
mod graph;
mod marain;
mod parse;
mod query;
pub mod sheaf;
mod sigil;
pub mod strain;
pub mod writ;
pub use ::marain as marain_codec;
use anyhow::{Context, Result, ensure};
pub use aspect::{AspectReport, MAX_ASPECT_SCAN_FILES, MAX_DIFF_BYTES};
pub use db::{CURRENT_SCHEMA_VERSION, Engine};
pub use foil::{FoilMutant, FoilReport, MAX_FOIL_COUNT, MAX_FOIL_FILE_BYTES};
pub use marain::{
    DEFAULT_V03_MAX_PEERS, parse_v1_illocution, parse_v03_illocution, render_ego_v1,
    render_ego_v03, render_v1, render_v03, strip_docstrings_from_signature,
};
pub use query::MAX_READ_FILE_BYTES;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value as V, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub use strain::{
    DEFAULT_STRAIN_WINDOW, MAX_STRAIN_WINDOW, MAX_TREMOR_FIELD_BYTES, MAX_TREMOR_RECORDS,
    MAX_TREMOR_STORE_BYTES, StrainReport, TremorRecord, compute_strain, load_tremors, save_tremors,
};
pub use writ::{
    MAX_RATIONALE_BYTES, MAX_WRIT_FIELD_BYTES, MAX_WRIT_MATCHES, MAX_WRIT_RECORDS,
    MAX_WRIT_STORE_BYTES, Writ, WritMatch, WritMatchReport, WritRuling, load_writs, match_writs,
    redact_secrets, save_writs,
};
/// Deterministic cryptographic cache-key hash for a canonicalized path (32 lowercase hex chars).
pub fn stable_path_hash(path: &Path) -> String {
    let hex = blake3::hash(path.as_os_str().as_encoded_bytes()).to_hex();
    hex.as_str()[..32].to_owned()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn required<'a>(v: &'a V, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("expected nonempty {key}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_accepts_nonempty_and_rejects_empty_or_missing() {
        let obj = json!({"a": "hello", "empty": "", "num": 42});
        assert_eq!(required(&obj, "a").unwrap(), "hello");
        assert!(required(&obj, "empty").is_err());
        assert!(required(&obj, "missing").is_err());
        assert!(required(&obj, "num").is_err());
    }
}
