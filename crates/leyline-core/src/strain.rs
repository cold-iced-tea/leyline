//! Aviation FOQA near-miss precursor telemetry (`tremor`) and rolling `strain` scoring (Pitch #4).
//!
//! Plain Engineering Twins:
//! - `tremor` = near-miss precursor tag on a passing run (0-mana envelope violation that did not fail the run)
//! - `strain` = rolling precursor stress score in `[0.0, 1.0]` bound to `aspect` / symbol hashes
//!
//! Exp 20 guard: computes rolling `strain` from per-model/provider baseline-centered observables
//! `(value - mu_0).max(0.0)` so model-specific formatting habits do not inflate clean-control strain.

use super::*;
use crate::aspect::AspectReport;
use crate::writ::{
    atomic_write_private_file, read_bounded_regular_file, redact_secrets, threshold_matches,
    truncate_utf8,
};
use ::marain::{
    Frame, FrameBody, Header, Illocution, LoopSignal, Marker, Strain, StrainTrend, Tremor,
    TremorKind, decode_aspect_line, encode_aspect_compact, encode_orth,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum byte size of a tremor sidecar JSON store file (Pitch #4 Threat 3).
pub const MAX_TREMOR_STORE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of `TremorRecord` entries loaded from or saved to a store.
pub const MAX_TREMOR_RECORDS: usize = 4096;
/// Default rolling window size for `leyline strain`.
pub const DEFAULT_STRAIN_WINDOW: usize = 20;
/// Maximum rolling window size for `leyline strain`.
pub const MAX_STRAIN_WINDOW: usize = 256;
/// Maximum byte length for string fields on a `TremorRecord`.
pub const MAX_TREMOR_FIELD_BYTES: usize = 256;
/// Maximum recent `@tremor` markers attached to a `marain-v03` `@strain` frame.
const MAX_RECENT_TREMOR_MARKERS: usize = 8;

/// Stored near-miss precursor record (`tremor`) in the sidecar store.
#[derive(Debug, Clone, PartialEq)]
pub struct TremorRecord {
    pub kind: TremorKind,
    pub subject: String,
    pub aspect_digest: Option<String>,
    pub value: f64,
    pub weight: f64,
    pub run_id: Option<String>,
    pub observed_at: String,
    /// Optional model/provider identifier (Exp 20 guard).
    pub model: Option<String>,
    /// Optional per-model/provider baseline `mu_0` (defaults to `0.0` when absent; Exp 20 guard).
    pub baseline: Option<f64>,
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parse an RFC 3339 timestamp into UTC nanoseconds since Unix epoch for chronological sorting.
fn parse_observed_at_utc_nanos(s: &str) -> Result<i128> {
    let b = s.as_bytes();
    ensure!(
        b.len() >= 20,
        "tremor `observed_at` must be a valid RFC 3339 timestamp, got `{s}`"
    );
    let parse_digits = |slice: &[u8]| -> Result<u32> {
        ensure!(
            slice.iter().all(u8::is_ascii_digit),
            "tremor `observed_at` must be a valid RFC 3339 timestamp, got `{s}`"
        );
        std::str::from_utf8(slice)?
            .parse::<u32>()
            .with_context(|| format!("invalid RFC 3339 timestamp `{s}`"))
    };
    ensure!(
        b[4] == b'-'
            && b[7] == b'-'
            && matches!(b[10], b'T' | b't')
            && b[13] == b':'
            && b[16] == b':',
        "tremor `observed_at` must be a valid RFC 3339 timestamp, got `{s}`"
    );
    let year = i64::from(parse_digits(&b[0..4])?);
    let month = parse_digits(&b[5..7])?;
    let day = parse_digits(&b[8..10])?;
    let hour = parse_digits(&b[11..13])?;
    let minute = parse_digits(&b[14..16])?;
    let second = parse_digits(&b[17..19])?;
    ensure!(
        (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day)
            && hour <= 23
            && minute <= 59
            && second <= 60,
        "tremor `observed_at` has out-of-range date/time components in `{s}`"
    );

    let mut pos = 19usize;
    let mut nanos: u32 = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        ensure!(
            frac_len > 0,
            "tremor `observed_at` has empty fractional seconds in `{s}`"
        );
        let mut scale = 100_000_000u32;
        for &digit in &b[frac_start..pos] {
            if scale > 0 {
                nanos += u32::from(digit - b'0') * scale;
                scale /= 10;
            }
        }
    }

    let offset_secs: i64 = match b.get(pos) {
        Some(b'Z' | b'z') => {
            pos += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            ensure!(
                pos + 6 == b.len() && b[pos + 3] == b':',
                "tremor `observed_at` has invalid timezone offset in `{s}`"
            );
            let off_h = parse_digits(&b[pos + 1..pos + 3])?;
            let off_m = parse_digits(&b[pos + 4..pos + 6])?;
            ensure!(
                off_h <= 23 && off_m <= 59,
                "tremor `observed_at` has out-of-range timezone offset in `{s}`"
            );
            pos += 6;
            let total = i64::from(off_h) * 3600 + i64::from(off_m) * 60;
            if *sign == b'+' { total } else { -total }
        }
        _ => anyhow::bail!("tremor `observed_at` missing timezone suffix in `{s}`"),
    };
    ensure!(
        pos == b.len(),
        "tremor `observed_at` has trailing characters in `{s}`"
    );

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
        - offset_secs;
    Ok(i128::from(secs) * 1_000_000_000 + i128::from(nanos))
}

/// Decode a stored `@aspect` digest (v0.3 or Marain-1 line) and re-encode it in the canonical v0.3
/// compact form that strain frames carry. Fails instead of dropping the digest.
fn project_aspect_digest(aspect: &str) -> Result<String> {
    let digest = decode_aspect_line(aspect).map_err(|e| {
        anyhow::anyhow!("tremor aspect_digest must be a valid compact @aspect line: {e}")
    })?;
    encode_aspect_compact(&digest).map_err(|e| {
        anyhow::anyhow!(
            "tremor aspect_digest has no v0.3 compact @aspect form within {} bytes: {e}",
            ::marain::limits::MAX_ASPECT_COMPACT_BYTES
        )
    })
}

impl TremorRecord {
    /// Validate finiteness and bounds on numeric fields (Pitch #4 Threat 3).
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !::marain::atom::is_blank_or_invisible(&self.subject),
            "tremor subject must not be empty"
        );
        ensure!(
            self.value.is_finite()
                && self.value >= 0.0
                && !(self.value == 0.0 && self.value.is_sign_negative()),
            "tremor value must be a finite non-negative float, got {}",
            self.value
        );
        ensure!(
            self.weight.is_finite()
                && self.weight >= 0.0
                && !(self.weight == 0.0 && self.weight.is_sign_negative()),
            "tremor weight must be a finite non-negative float, got {}",
            self.weight
        );
        if let Some(mu0) = self.baseline {
            ensure!(
                mu0.is_finite() && mu0 >= 0.0 && !(mu0 == 0.0 && mu0.is_sign_negative()),
                "tremor baseline must be a finite non-negative float, got {mu0}"
            );
        }
        if let Some(aspect) = &self.aspect_digest {
            ensure!(
                !aspect.trim().is_empty(),
                "tremor aspect_digest must not be empty or whitespace-only"
            );
            project_aspect_digest(aspect)?;
            // Stored and projected digests are the redacted copy, re-encoded in v0.3 form (marain's
            // `validate_tremor` requires it). Reject a digest that does not survive that
            // projection here, at ingest, instead of losing it when the strain frame is built.
            self.to_marain_tremor()?;
        }
        parse_observed_at_utc_nanos(&self.observed_at)?;
        Ok(())
    }

    /// Baseline-centered FOQA observable `(value - mu_0).max(0.0)` (Exp 20 guard).
    pub fn centered_value(&self) -> f64 {
        let mu0 = self.baseline.unwrap_or(0.0);
        if !self.value.is_finite() || !mu0.is_finite() {
            return 0.0;
        }
        (self.value - mu0).max(0.0)
    }

    /// Return a copy with S7 secret redaction and length bounds applied to all text fields.
    pub fn redacted(&self) -> Self {
        Self {
            kind: self.kind,
            subject: truncate_utf8(&redact_secrets(&self.subject), MAX_TREMOR_FIELD_BYTES),
            // A blank digest is kept (not mapped to None) so it stays invalid after redaction:
            // `compute_strain` then skips and counts it instead of accepting it digest-less.
            aspect_digest: self
                .aspect_digest
                .as_deref()
                .map(|a| truncate_utf8(&redact_secrets(a), MAX_TREMOR_FIELD_BYTES)),
            value: self.value,
            weight: self.weight,
            run_id: self
                .run_id
                .as_deref()
                .map(|r| truncate_utf8(&redact_secrets(r), MAX_TREMOR_FIELD_BYTES))
                .filter(|s| !::marain::atom::is_blank_or_invisible(s)),
            observed_at: truncate_utf8(&redact_secrets(&self.observed_at), MAX_TREMOR_FIELD_BYTES),
            model: self
                .model
                .as_deref()
                .map(|m| truncate_utf8(&redact_secrets(m), MAX_TREMOR_FIELD_BYTES))
                .filter(|s| !::marain::atom::is_blank_or_invisible(s)),
            baseline: self.baseline,
        }
    }

    /// Project to a Marain [`Tremor`] wire construct. The `aspect_digest` is re-encoded in its
    /// canonical v0.3 compact form; a digest that cannot be decoded or re-encoded is an error,
    /// never silently dropped.
    pub fn to_marain_tremor(&self) -> Result<Tremor> {
        let safe = self.redacted();
        let aspect_digest = safe
            .aspect_digest
            .as_deref()
            .map(|redacted| {
                project_aspect_digest(redacted).context(
                    "tremor aspect_digest does not survive secret redaction and v0.3 re-encoding",
                )
            })
            .transpose()?;
        Ok(Tremor {
            kind: safe.kind,
            subject: safe.subject,
            value: safe.value,
            aspect_digest,
            run_id: safe.run_id,
            model: safe.model,
            baseline: safe.baseline,
        })
    }

    pub fn to_json(&self) -> Result<V> {
        self.validate()?;
        let safe = self.redacted();
        Ok(json!({
            "kind": safe.kind.as_str(),
            "subject": safe.subject,
            "aspect_digest": safe.aspect_digest,
            "value": safe.value,
            "weight": safe.weight,
            "run_id": safe.run_id,
            "observed_at": safe.observed_at,
            "model": safe.model,
            "baseline": safe.baseline,
        }))
    }

    /// Parse and validate one tremor record at ingest. Rejects any record that fails
    /// [`TremorRecord::validate`], then applies S7 redaction.
    pub fn from_json(v: &V) -> Result<Self> {
        let rec = Self::parse_json(v)?;
        rec.validate()?;
        Ok(rec.redacted())
    }

    /// Structural parse only (field presence and JSON types), without semantic validation or
    /// redaction.
    fn parse_json(v: &V) -> Result<Self> {
        let kind_str = required(v, "kind")?;
        let kind = TremorKind::parse(kind_str)
            .with_context(|| format!("invalid tremor kind `{kind_str}`"))?;
        let subject = required(v, "subject")?.to_owned();
        let value = v["value"]
            .as_f64()
            .with_context(|| "tremor `value` must be a finite number")?;
        let weight = match &v["weight"] {
            V::Null => 1.0,
            other => other
                .as_f64()
                .with_context(|| "tremor `weight` must be a finite number")?,
        };
        let baseline = match &v["baseline"] {
            V::Null => None,
            other => Some(
                other
                    .as_f64()
                    .with_context(|| "tremor `baseline` must be a finite number")?,
            ),
        };
        let aspect_digest = match v.get("aspect_digest") {
            None | Some(V::Null) => None,
            Some(other) => Some(
                other
                    .as_str()
                    .context("tremor `aspect_digest` must be a string")?
                    .to_owned(),
            ),
        };
        let run_id = match v.get("run_id") {
            None | Some(V::Null) => None,
            Some(other) => Some(
                other
                    .as_str()
                    .context("tremor `run_id` must be a string")?
                    .to_owned(),
            ),
        };
        let observed_at = match v.get("observed_at") {
            None | Some(V::Null) => {
                anyhow::bail!("tremor `observed_at` must be a non-empty RFC 3339 timestamp string")
            }
            Some(other) => other
                .as_str()
                .context("tremor `observed_at` must be a string")?
                .to_owned(),
        };
        let model = match v.get("model") {
            None | Some(V::Null) => None,
            Some(other) => Some(
                other
                    .as_str()
                    .context("tremor `model` must be a string")?
                    .to_owned(),
            ),
        };
        let rec = Self {
            kind,
            subject,
            aspect_digest,
            value,
            weight,
            run_id,
            observed_at,
            model,
            baseline,
        };
        Ok(rec)
    }
}

/// Result of `compute_strain` / `Engine::strain` (`format: "leyline-strain/1"`).
#[derive(Debug, Clone, PartialEq)]
pub struct StrainReport {
    pub subject: String,
    pub aspect: Option<AspectReport>,
    pub strain: Strain,
    pub total_tremors_scanned: usize,
    pub recent_tremors: Vec<TremorRecord>,
    pub quarantined_count: Option<u64>,
    /// Stored tremor records skipped because they failed [`TremorRecord::validate`]. Emitted in
    /// JSON as `skipped_invalid` only when non-zero, so normal output is unchanged.
    pub skipped_invalid: usize,
}

impl StrainReport {
    pub fn to_json(&self) -> Result<V> {
        let mut recent_json = Vec::with_capacity(self.recent_tremors.len());
        for t in &self.recent_tremors {
            recent_json.push(t.to_json()?);
        }
        let mut out = json!({
            "format": "leyline-strain/1",
            "status": "ok",
            "subject": self.subject,
            "aspect": self.aspect.as_ref().map(|a| a.compact_wire.as_str()),
            "strain": self.strain.score,
            "trend": self.strain.trend.as_str(),
            "window": self.strain.window,
            "tremor_count": self.strain.tremor_count,
            "top_kind": self.strain.top_kind.map(TremorKind::as_str),
            "quarantined_count": self.quarantined_count,
            "total_tremors_scanned": self.total_tremors_scanned,
            "recent_tremors": recent_json,
        });
        if self.skipped_invalid > 0 {
            out["skipped_invalid"] = json!(self.skipped_invalid);
        }
        Ok(out)
    }

    /// Project into a strict bijective Marain v0.3 `@strain` + `@tremor` frame.
    pub fn to_marain_v03(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v03(task_id))
    }

    /// Project into a strict bijective opt-in Marain-1 (`@1.0`, A6 "sigil rings") `@strain` + `@tremor` frame.
    pub fn to_marain_v1(&self, task_id: &str) -> Result<String> {
        self.to_marain_with_header(Header::v1(task_id))
    }

    fn to_marain_with_header(&self, mut header: Header) -> Result<String> {
        let q_syms: &[String] = self
            .aspect
            .as_ref()
            .map(|a| a.quarantined_symbols.as_slice())
            .unwrap_or(&[]);
        let has_quarantined = !q_syms.is_empty();
        let total_q = q_syms.len() as u64;
        header.quarantined = match self.quarantined_count {
            Some(n) if has_quarantined && n < total_q => Some(total_q),
            other => other,
        };
        header.loop_signal = LoopSignal::new("ok", 1);
        header.illocution = Some(
            if self.strain.trend == StrainTrend::Rising || has_quarantined {
                Illocution::Petition
            } else {
                Illocution::Assert
            },
        );
        header.durability = None;

        let max_markers = ::marain::limits::MAX_MARKERS;
        let q_cap = q_syms.len().min(max_markers);
        let tremor_cap = MAX_RECENT_TREMOR_MARKERS.min(max_markers.saturating_sub(q_cap));
        let mut markers: Vec<Marker> = self
            .recent_tremors
            .iter()
            .rev()
            .take(tremor_cap)
            .map(|t| t.to_marain_tremor().map(Marker::Tremor))
            .collect::<Result<_>>()?;
        for sym in q_syms.iter().take(q_cap) {
            markers.push(Marker::Quarantined {
                sym: sym.clone(),
                sig_hash: None,
                body_hash: None,
            });
        }

        let frame = Frame {
            header,
            body: FrameBody::Strain(self.strain.clone()),
            markers,
        };
        encode_orth(&frame).map_err(|e| anyhow::anyhow!("marain @strain encode failed: {e}"))
    }
}

/// Save `TremorRecord` entries to a bounded, symlink-safe `0o700`/`0o600` sidecar JSON store
/// with S7 secret redaction on write.
pub fn save_tremors(path: &Path, tremors: &[TremorRecord]) -> Result<()> {
    ensure!(
        tremors.len() <= MAX_TREMOR_RECORDS,
        "tremor count {} exceeds limit {MAX_TREMOR_RECORDS}",
        tremors.len()
    );
    let mut items = Vec::with_capacity(tremors.len());
    for t in tremors {
        items.push(t.to_json()?);
    }
    let payload = json!({
        "format": "leyline-tremors/1",
        "tremors": items,
    });
    let encoded = serde_json::to_string_pretty(&payload)?;
    ensure!(
        encoded.len() <= MAX_TREMOR_STORE_BYTES,
        "tremor store payload exceeds {MAX_TREMOR_STORE_BYTES} bytes"
    );
    atomic_write_private_file(path, encoded.as_bytes())
}

/// Load `TremorRecord` entries from a bounded, symlink-safe JSON sidecar store
/// (S7-redacting on read). A structurally malformed store or record (wrong format, missing
/// field, wrong JSON type) is an error. Records that parse but fail
/// [`TremorRecord::validate`] are returned as stored; [`compute_strain`] skips and counts them,
/// so one bad stored record cannot abort `strain` for every target.
pub fn load_tremors(path: &Path) -> Result<Vec<TremorRecord>> {
    let Some(raw) = read_bounded_regular_file(path, MAX_TREMOR_STORE_BYTES)? else {
        return Ok(Vec::new());
    };
    let parsed: V = serde_json::from_str(&raw)?;
    let arr = if let Some(list) = parsed.as_array() {
        list
    } else if let Some(obj) = parsed.as_object() {
        let fmt = obj
            .get("format")
            .and_then(V::as_str)
            .context("tremor store object must declare `format: \"leyline-tremors/1\"`")?;
        ensure!(
            fmt == "leyline-tremors/1",
            "unsupported tremor store format `{fmt}` (expected `leyline-tremors/1`)"
        );
        obj.get("tremors")
            .and_then(V::as_array)
            .context("tremor store must be a JSON array or object with `tremors` array")?
    } else {
        anyhow::bail!("tremor store must be a JSON array or object with `tremors` array");
    };
    ensure!(
        arr.len() <= MAX_TREMOR_RECORDS,
        "tremor store contains {} records (max {MAX_TREMOR_RECORDS})",
        arr.len()
    );
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(TremorRecord::parse_json(item)?.redacted());
    }
    Ok(out)
}

fn kind_scale(kind: TremorKind) -> f64 {
    match kind {
        TremorKind::ManaNearCeiling => 1.0,
        TremorKind::RetryPressure => 4.0,
        TremorKind::RecoveredAbstain => 1.0,
        TremorKind::CloseInquestSplit => 1.0,
        TremorKind::SurprisalVariance => 1.0,
    }
}

/// Deterministically compute rolling `strain` strictly in `[0.0, 1.0]` with trend
/// `rising | steady | cooling` over a bounded rolling window using baseline-centered
/// FOQA observables `(value - mu_0).max(0.0)` (Pitch #4 Threat 3 + Exp 20 guard).
pub fn compute_strain(
    subject: &str,
    aspect: Option<AspectReport>,
    tremors: &[TremorRecord],
    window: usize,
) -> Result<StrainReport> {
    let safe_subject = truncate_utf8(&redact_secrets(subject), MAX_TREMOR_FIELD_BYTES);
    ensure!(
        !::marain::atom::is_blank_or_invisible(&safe_subject),
        "strain subject cannot be empty"
    );
    ensure!(
        tremors.len() <= MAX_TREMOR_RECORDS,
        "tremor count {} exceeds limit {MAX_TREMOR_RECORDS}",
        tremors.len()
    );
    let capped_window = window.clamp(1, MAX_STRAIN_WINDOW);

    let motif_set: BTreeSet<&str> = aspect
        .as_ref()
        .map(|a| a.digest.motifs.iter().map(String::as_str).collect())
        .unwrap_or_default();
    // Compare decoded digests, never raw strings: stored tremors may hold either the v0.3 or the
    // Marain-1 `@aspect` line form, and `decode_aspect_line` accepts both.
    let fresh_digest = aspect
        .as_ref()
        .and_then(|a| decode_aspect_line(&a.compact_wire).ok());

    let mut matched_timed: Vec<(i128, usize, TremorRecord)> = Vec::new();
    let mut skipped_invalid = 0usize;
    for (orig_idx, raw) in tremors.iter().enumerate() {
        // A stored record that fails validation (for example an aspect_digest that does not
        // survive redaction and v0.3 re-encoding) is skipped and counted, never fatal: one bad
        // record must not abort strain for every target. Ingest (`from_json`) still rejects it.
        if raw.validate().is_err() {
            skipped_invalid += 1;
            continue;
        }
        let observed_ns = parse_observed_at_utc_nanos(&raw.observed_at)?;
        let t = raw.redacted();
        let subject_hit = threshold_matches(&safe_subject, &t.subject)
            || aspect.as_ref().is_some_and(|a| {
                a.thresholds
                    .iter()
                    .any(|th| threshold_matches(th, &t.subject))
            });
        let aspect_hit = match (&t.aspect_digest, &fresh_digest) {
            (Some(td), Some(fresh)) => decode_aspect_line(td).ok().is_some_and(|d| {
                d == *fresh || d.motifs.iter().any(|m| motif_set.contains(m.as_str()))
            }),
            _ => false,
        };
        if subject_hit || aspect_hit {
            matched_timed.push((observed_ns, orig_idx, t));
        }
    }
    matched_timed.sort_by_key(|(ts, orig_idx, _)| (*ts, *orig_idx));
    let matched: Vec<TremorRecord> = matched_timed.into_iter().map(|(_, _, t)| t).collect();

    let start = matched.len().saturating_sub(capped_window);
    let windowed = &matched[start..];

    let n = windowed.len();
    let mut weighted_sum = 0.0f64;
    let mut weight_denom = 1.0f64;
    let mut effective_values: Vec<f64> = Vec::with_capacity(n);
    let mut kind_totals: BTreeMap<&'static str, (TremorKind, f64)> = BTreeMap::new();

    for (idx, t) in windowed.iter().enumerate() {
        let centered = t.centered_value();
        let unit = (centered / kind_scale(t.kind)).clamp(0.0, 1.0);

        let age = (n - 1 - idx) as i32;
        let decay = 0.85_f64.powi(age);
        let eff_weight = t.weight.clamp(0.0, 10.0) * decay;
        let contrib = eff_weight * unit;

        if eff_weight > 0.0 {
            effective_values.push(unit);
        }

        weighted_sum += contrib;
        weight_denom += eff_weight;

        if contrib > 0.0 {
            let entry = kind_totals.entry(t.kind.as_str()).or_insert((t.kind, 0.0));
            entry.1 += contrib;
        }
    }

    let raw_score = if weight_denom > 0.0 {
        weighted_sum / weight_denom
    } else {
        0.0
    };
    let score = if raw_score.is_finite() {
        (raw_score.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };

    let eff_n = effective_values.len();
    let trend = if eff_n == 0 || weighted_sum == 0.0 || score == 0.0 {
        StrainTrend::Steady
    } else if eff_n == 1 {
        if effective_values[0] > 0.0 {
            StrainTrend::Rising
        } else {
            StrainTrend::Steady
        }
    } else {
        let mid = eff_n / 2;
        let older_mean = effective_values[..mid].iter().sum::<f64>() / (mid as f64);
        let recent_mean = effective_values[mid..].iter().sum::<f64>() / ((eff_n - mid) as f64);
        let delta = recent_mean - older_mean;
        if delta > 0.05 {
            StrainTrend::Rising
        } else if delta < -0.05 {
            StrainTrend::Cooling
        } else {
            StrainTrend::Steady
        }
    };

    let top_kind = if score == 0.0 {
        None
    } else {
        kind_totals
            .into_values()
            .max_by(|(ka, va), (kb, vb)| {
                va.total_cmp(vb).then_with(|| kb.as_str().cmp(ka.as_str()))
            })
            .map(|(k, _)| k)
    };

    let strain = Strain {
        subject: safe_subject.clone(),
        score,
        trend,
        window: capped_window as u32,
        tremor_count: n as u32,
        top_kind,
    };

    let quarantined_count = aspect.as_ref().and_then(|a| a.quarantined_count);
    Ok(StrainReport {
        subject: safe_subject,
        aspect,
        strain,
        total_tremors_scanned: tremors.len(),
        recent_tremors: windowed.to_vec(),
        quarantined_count,
        skipped_invalid,
    })
}

impl Engine {
    /// Compute rolling `strain` for a repository path or symbol ID against a tremor sidecar store.
    pub fn strain(
        &mut self,
        subject: &str,
        tremors_path: &Path,
        window: usize,
    ) -> Result<StrainReport> {
        let (raw_file, sym_suffix) = match subject.split_once(':') {
            Some((file_part, sym_part)) => {
                ensure!(
                    !sym_part.trim().is_empty(),
                    "strain target symbol name cannot be empty in `{subject}`"
                );
                (file_part, Some(sym_part))
            }
            None => (subject, None),
        };
        ensure!(
            !raw_file.trim().is_empty(),
            "strain target path cannot be empty"
        );
        let candidate = Path::new(raw_file);
        let rel = if candidate.is_absolute() {
            let stripped_buf = if let Ok(p) = candidate.strip_prefix(&self.root) {
                Some(p.to_path_buf())
            } else if let Ok(canon_root) = self.root.canonicalize() {
                candidate
                    .strip_prefix(&canon_root)
                    .ok()
                    .map(Path::to_path_buf)
            } else {
                None
            };
            stripped_buf.and_then(|p| crate::aspect::normalize_rel_path(&p.to_string_lossy()))
        } else {
            crate::aspect::normalize_rel_path(raw_file)
        };
        let norm = rel.ok_or_else(|| {
            anyhow::anyhow!("refusing target path outside repository root `{raw_file}`")
        })?;
        let mut walk = self.root.clone();
        for comp in Path::new(&norm).components() {
            walk.push(comp);
            match fs::symlink_metadata(&walk) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink(),
                        "refusing symlink repo path `{norm}`"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(e.into()),
            }
        }
        let disk_path = self.root.join(&norm);
        let is_in_repo_dir = match fs::symlink_metadata(&disk_path) {
            Ok(meta) if meta.file_type().is_dir() => {
                let canon_root = self.root.canonicalize()?;
                let canon_dir = disk_path.canonicalize()?;
                ensure!(
                    canon_dir.starts_with(&canon_root),
                    "refusing repo directory outside root `{norm}`"
                );
                true
            }
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let norm_subject = match sym_suffix {
            Some(sym) => format!("{norm}:{sym}"),
            None => norm.clone(),
        };
        let aspect = if is_in_repo_dir {
            None
        } else {
            Some(self.aspect(std::slice::from_ref(&norm), None)?)
        };
        let tremors = load_tremors(tremors_path)?;
        let mut report = compute_strain(&norm_subject, aspect, &tremors, window)?;
        if report.quarantined_count.is_none() {
            self.run("index", &json!({"finalize": false}))?;
            report.quarantined_count = Some(self.quarantined_count()?);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_bb_r14_0002_strain_normalizes_dot_and_absolute_subjects() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("auth.rs"),
            "pub fn verify(x: i32) -> bool {\n    x > 0\n}\n",
        )
        .unwrap();

        let tremors_path = dir.path().join("tremors.json");
        let records = vec![
            TremorRecord {
                kind: TremorKind::RetryPressure,
                subject: "src/auth.rs".to_owned(),
                aspect_digest: None,
                value: 2.0,
                weight: 1.0,
                run_id: Some("r1".to_owned()),
                observed_at: "2026-01-01T00:00:00Z".to_owned(),
                model: None,
                baseline: None,
            },
            TremorRecord {
                kind: TremorKind::ManaNearCeiling,
                subject: "src/auth.rs:verify".to_owned(),
                aspect_digest: None,
                value: 0.9,
                weight: 1.0,
                run_id: Some("r2".to_owned()),
                observed_at: "2026-01-02T00:00:00Z".to_owned(),
                model: None,
                baseline: None,
            },
        ];
        save_tremors(&tremors_path, &records).unwrap();

        let db = dir.path().join("index.db");
        let mut engine = Engine::open(dir.path(), &db).unwrap();

        // Canonical repo-relative directory subject.
        let base = engine.strain("src", &tremors_path, 20).unwrap();
        assert_eq!(base.subject, "src");
        assert_eq!(base.strain.tremor_count, 2);
        assert!(base.strain.score > 0.0);

        // `./src` and `./src/` must normalize to `src` and match identical tremors & strain.
        let dot_src = engine.strain("./src", &tremors_path, 20).unwrap();
        assert_eq!(dot_src, base);
        let dot_slash = engine.strain("./src/", &tremors_path, 20).unwrap();
        assert_eq!(dot_slash, base);

        // Repo-confined absolute directory path must normalize to `src` and match identical strain.
        let abs_src = dir.path().join("src").to_string_lossy().into_owned();
        let abs_report = engine.strain(&abs_src, &tremors_path, 20).unwrap();
        assert_eq!(abs_report, base);

        // Symbol-suffixed `./` and absolute paths must preserve `:symbol` and match identically.
        let base_sym = engine
            .strain("src/auth.rs:verify", &tremors_path, 20)
            .unwrap();
        assert_eq!(base_sym.subject, "src/auth.rs:verify");
        let dot_sym = engine
            .strain("./src/auth.rs:verify", &tremors_path, 20)
            .unwrap();
        assert_eq!(dot_sym, base_sym);
        let abs_sym_str = format!(
            "{}:verify",
            dir.path().join("src/auth.rs").to_string_lossy()
        );
        let abs_sym = engine.strain(&abs_sym_str, &tremors_path, 20).unwrap();
        assert_eq!(abs_sym, base_sym);

        // Root-escaping paths and symlinks must remain fail-closed.
        assert!(engine.strain("../outside", &tremors_path, 20).is_err());
        assert!(engine.strain("/etc/passwd", &tremors_path, 20).is_err());
        assert!(engine.strain("src/auth.rs:", &tremors_path, 20).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&src_dir, dir.path().join("linked_src")).unwrap();
            let err = engine.strain("linked_src", &tremors_path, 20).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "symlink directory must remain fail-closed: {err}"
            );
            let abs_link = dir.path().join("linked_src").to_string_lossy().into_owned();
            let abs_err = engine.strain(&abs_link, &tremors_path, 20).unwrap_err();
            assert!(
                abs_err.to_string().contains("symlink"),
                "absolute symlink directory must remain fail-closed: {abs_err}"
            );
        }
    }

    #[test]
    fn regression_bb_r18_0014_chronology_strict_json_and_quarantined_count() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

        // 1. Reject wrong format and non-string fields on load_tremors / from_json.
        let bad_fmt = dir.path().join("bad_fmt.json");
        fs::write(
            &bad_fmt,
            json!({
                "format": "totally-wrong/99",
                "tremors": []
            })
            .to_string(),
        )
        .unwrap();
        assert!(load_tremors(&bad_fmt).is_err());

        for bad_item in [
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": "2026-01-01T00:00:00Z", "aspect_digest": 12345}),
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": "2026-01-01T00:00:00Z", "aspect_digest": "   "}),
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": "2026-01-01T00:00:00Z", "run_id": 99}),
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": 12345}),
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": "not-a-timestamp"}),
            json!({"kind": "mana_near_ceiling", "subject": "src/lib.rs", "value": 0.5, "observed_at": "2026-01-01T00:00:00Z", "model": true}),
        ] {
            assert!(
                TremorRecord::from_json(&bad_item).is_err(),
                "must reject invalid tremor JSON: {bad_item}"
            );
        }

        // 2. Newest-first strictly rising series (0.05 -> 0.10 -> 0.90 -> 0.95 by observed_at)
        // must sort chronologically so trend is Rising (not Cooling), decay favors newest, and
        // Marain v0.3 emits PETITION (not ASSERT).
        let newest_first = vec![
            TremorRecord {
                kind: TremorKind::ManaNearCeiling,
                subject: "src/lib.rs".into(),
                aspect_digest: None,
                value: 0.95,
                weight: 1.0,
                run_id: Some("r4".into()),
                observed_at: "2026-12-13T04:00:00Z".into(),
                model: None,
                baseline: None,
            },
            TremorRecord {
                kind: TremorKind::ManaNearCeiling,
                subject: "src/lib.rs".into(),
                aspect_digest: None,
                value: 0.90,
                weight: 1.0,
                run_id: Some("r3".into()),
                observed_at: "2026-12-13T03:00:00Z".into(),
                model: None,
                baseline: None,
            },
            TremorRecord {
                kind: TremorKind::ManaNearCeiling,
                subject: "src/lib.rs".into(),
                aspect_digest: None,
                value: 0.10,
                weight: 1.0,
                run_id: Some("r2".into()),
                observed_at: "2026-12-13T02:00:00Z".into(),
                model: None,
                baseline: None,
            },
            TremorRecord {
                kind: TremorKind::ManaNearCeiling,
                subject: "src/lib.rs".into(),
                aspect_digest: None,
                value: 0.05,
                weight: 1.0,
                run_id: Some("r1".into()),
                observed_at: "2026-12-13T01:00:00Z".into(),
                model: None,
                baseline: None,
            },
        ];
        let oldest_first: Vec<TremorRecord> = newest_first.iter().cloned().rev().collect();

        let rep_rev = compute_strain("src/lib.rs", None, &newest_first, 20).unwrap();
        let rep_fwd = compute_strain("src/lib.rs", None, &oldest_first, 20).unwrap();
        assert_eq!(rep_rev.strain, rep_fwd.strain);
        assert_eq!(rep_rev.strain.trend, StrainTrend::Rising);
        assert!(
            rep_rev.strain.score > 0.4,
            "decay must weight newest high tremors highest, got {}",
            rep_rev.strain.score
        );
        let wire = rep_rev.to_marain_v03("bb-r18-0014").unwrap();
        assert!(
            wire.contains("act=PETITION"),
            "rising strain must emit PETITION, got:\n{wire}"
        );

        // Windowing must keep newest records, not oldest.
        let rep_win2 = compute_strain("src/lib.rs", None, &newest_first, 2).unwrap();
        assert_eq!(rep_win2.recent_tremors.len(), 2);
        assert_eq!(rep_win2.recent_tremors[0].run_id.as_deref(), Some("r3"));
        assert_eq!(rep_win2.recent_tremors[1].run_id.as_deref(), Some("r4"));

        // 3. StrainReport::to_json must expose quarantined_count and fail closed on invalid recent_tremors.
        let mut rep_q = rep_rev.clone();
        rep_q.quarantined_count = Some(2);
        let rep_json = rep_q.to_json().unwrap();
        assert_eq!(rep_json["quarantined_count"], 2);

        let mut rep_bad = rep_rev;
        rep_bad.recent_tremors[0].value = f64::NAN;
        assert!(rep_bad.to_json().is_err());
    }

    #[test]
    fn tycho_p27_kill_2c4173d7_tremor_zero_baseline_allowed() {
        let rec = TremorRecord {
            kind: TremorKind::ManaNearCeiling,
            subject: "src/lib.rs".into(),
            aspect_digest: None,
            value: 0.5,
            weight: 1.0,
            run_id: Some("r0".into()),
            observed_at: "2026-12-13T00:00:00Z".into(),
            model: Some("m0".into()),
            baseline: Some(0.0),
        };
        rec.validate().expect("baseline=Some(0.0) must be accepted");
        assert_eq!(rec.centered_value(), 0.5);
    }

    #[test]
    fn whet_r30_calendar_leap_year_and_february_civil_days() {
        // Kills foil-leyline-d541ae01 (is_leap_year: y % 4 == 0 -> y % 4 != 0).
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(2025));
        assert!(!is_leap_year(1900));
        assert!(is_leap_year(2000));
        assert!(parse_observed_at_utc_nanos("2024-02-29T00:00:00Z").is_ok());
        assert!(parse_observed_at_utc_nanos("2025-02-29T00:00:00Z").is_err());

        // Kills foil-leyline-8a06286b (days_from_civil: m <= 2 -> m < 2)
        // and foil-leyline-ec71100a (days_from_civil: m > 2 -> m >= 2).
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1970, 2, 1), 31);
        assert_eq!(days_from_civil(1970, 3, 1), 59);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(
            parse_observed_at_utc_nanos("1970-02-01T00:00:00Z").unwrap(),
            31_i128 * 86_400_i128 * 1_000_000_000_i128
        );
    }

    #[test]
    fn whet_r37_rfc3339_hour_23_and_minute_59_boundaries() {
        // Kills foil-leyline-7f5d58a4 (`hour <= 23` -> `< 23`)
        // and foil-leyline-484f3206 (`minute <= 59` -> `< 59`).
        assert!(parse_observed_at_utc_nanos("2026-06-15T23:59:00Z").is_ok());
        assert!(parse_observed_at_utc_nanos("2026-06-15T24:00:00Z").is_err());
        assert!(parse_observed_at_utc_nanos("2026-06-15T23:60:00Z").is_err());
    }

    #[test]
    fn whet_r38_rfc3339_leap_second_60_boundary() {
        // Kills foil-leyline-2a2c138c (`second <= 60` -> `second < 60`).
        assert!(parse_observed_at_utc_nanos("2026-12-31T23:59:60Z").is_ok());
        assert!(parse_observed_at_utc_nanos("2026-12-31T23:59:61Z").is_err());
    }
}
