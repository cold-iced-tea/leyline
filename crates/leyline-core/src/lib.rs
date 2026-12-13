mod db;
mod graph;
mod marain;
mod parse;
mod query;
mod sigil;
pub use ::marain as marain_codec;
use anyhow::{Context, Result, ensure};
pub use db::{CURRENT_SCHEMA_VERSION, Engine};
pub use marain::{parse_v03_illocution, render_ego_v03, render_v03};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value as V, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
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
