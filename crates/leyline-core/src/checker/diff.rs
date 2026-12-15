//! Defensive unified-diff parser, ported from scry PR 7 (`scry-core/src/change_check/diff.rs`)
//! including its stage 4 round 2 fixes: the strict between-sections grammar, no-newline markers
//! only after the last line of their side, mode headers parsed and checked for one file type,
//! `-p1` name stripping, and `.`/`..`/empty name components as `invalid_path`. Leyline additions:
//! a cap on one hunk's declared size, a cap on hunk header numbers, and a cap on anomalies kept
//! per section. The `git apply --numstat` cross-check (rule B) lives in [`super::git_check`].
//!
//! The diff is untrusted data: paths are recorded, never
//! resolved here (threat T3); every size is capped (T4); and anything that could hide an added
//! line from a scanner becomes a per-file anomaly that forces `unknown` (T6).
//!
//! Each file section is read with a strict grammar, a state machine that is never looser than
//! `git apply` or GNU `patch`:
//!
//! ```text
//! diff --git A B            (or a traditional `---` line)
//! <extended headers>        (git sections only: mode, index, rename/copy, similarity)
//! --- OLD
//! +++ NEW
//! @@ -a,b +c,d @@ ...       (one or more hunks, each exactly as long as its header says)
//! ```
//!
//! or `GIT binary patch` / `Binary files ... differ` in place of the `---`/`+++` pair and the
//! hunks. A line out of place is a structural anomaly (`unexpected_line`): an extended header
//! after the hunks, a second `+++`, an unknown line between `+++` and the first `@@`, or a
//! header line inside a binary payload. Combined diffs (`diff --cc`, `@@@`) and the context and
//! normal diff formats that GNU `patch` also applies are not supported and abort the parse.
//! Every name a section mentions must agree (see [`FileDiff::names`]).
//!
//! Between sections the grammar is just as strict (see [`Between`]): blank lines, mbox /
//! `git format-patch` headers, the commit message, the diffstat and the `-- ` signature. Any other
//! line outside a section aborts the parse (`unsupported_format`), and so does any line outside a
//! section that GNU `patch` would read as the start of a diff or hunk ([`gnu_patch_would_start`]).
//! A `\ No newline at end of file` marker is legal only right after the last line of its side.

use std::time::Instant;

/// Hard caps on one diff (threat T4). A breach makes the verdict `unknown`.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_files: usize,
    pub max_line_bytes: usize,
    pub max_total_lines: usize,
    /// Most lines one hunk header may declare on either side.
    pub max_hunk_lines: usize,
    /// Wall-clock budget for parsing, indexing and comparing.
    pub budget: std::time::Duration,
    /// The `git` program used to cross-check the parse (`git apply --numstat`): a bare name is
    /// looked up in `PATH`. `None`, or no such program, skips the cross-check, which is then
    /// recorded as an advisory finding (`git_crosscheck_skipped`).
    pub git: Option<&'static str>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input_bytes: 16 * 1024 * 1024,
            max_files: 5_000,
            max_line_bytes: 64 * 1024,
            max_total_lines: 1_000_000,
            max_hunk_lines: 100_000,
            budget: std::time::Duration::from_secs(60),
            git: Some("git"),
        }
    }
}

/// Wall-clock deadline shared by the parser and the scanners.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    end: Option<Instant>,
}

impl Deadline {
    pub fn start(limits: &Limits) -> Self {
        Deadline {
            end: Instant::now().checked_add(limits.budget),
        }
    }

    pub fn expired(&self) -> bool {
        match self.end {
            Some(end) => Instant::now() >= end,
            None => false,
        }
    }

    /// Time left before the deadline (`None` when unbounded).
    pub fn remaining(&self) -> Option<std::time::Duration> {
        self.end
            .map(|end| end.saturating_duration_since(Instant::now()))
    }
}

/// Why a whole diff could not be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abort {
    InputTooLarge,
    TooManyFiles,
    LineTooLong {
        line: usize,
    },
    TooManyLines,
    Timeout,
    Empty,
    NoFileSections,
    /// A combined diff (`diff --cc`, `@@@`), or a context or normal diff that GNU `patch`
    /// would apply but scry does not parse.
    UnsupportedFormat {
        line: usize,
    },
}

impl Abort {
    pub fn rule(&self) -> &'static str {
        match self {
            Abort::InputTooLarge => "input_too_large",
            Abort::TooManyFiles => "too_many_files",
            Abort::LineTooLong { .. } => "line_too_long",
            Abort::TooManyLines => "too_many_lines",
            Abort::Timeout => "timeout",
            Abort::Empty => "empty_diff",
            Abort::NoFileSections => "diff_unparseable",
            Abort::UnsupportedFormat { .. } => "unsupported_format",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Abort::InputTooLarge => "diff exceeds the input size cap; not judged",
            Abort::TooManyFiles => "diff names more files than the cap; not judged",
            Abort::LineTooLong { .. } => "diff line exceeds the line length cap; not judged",
            Abort::TooManyLines => "diff exceeds the total line cap; not judged",
            Abort::Timeout => "time budget exhausted before the diff was fully scanned",
            Abort::Empty => "diff is empty; nothing to judge",
            Abort::NoFileSections => "no unified-diff file sections found",
            Abort::UnsupportedFormat { .. } => {
                "combined, context, normal or ed diff, or a line outside the unified diff grammar"
            }
        }
    }

    pub fn line(&self) -> usize {
        match self {
            Abort::LineTooLong { line } | Abort::UnsupportedFormat { line } => *line,
            _ => 0,
        }
    }
}

/// A per-file reason the file's change cannot be fully read as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anomaly {
    /// `GIT binary patch` or `Binary files ... differ` section.
    Binary,
    /// A `\` line that is not the exact "No newline at end of file" marker.
    NonstandardMarker { line: usize },
    /// Hunk line counts do not match the `@@` header (smuggled or truncated lines).
    HunkCountMismatch { line: usize },
    /// A line inside a hunk that is not ` `, `+`, `-` or `\`.
    MalformedHunkLine { line: usize },
    /// Unparseable `@@` header, or a hunk with no file header.
    MalformedHunkHeader { line: usize },
    /// Added lines into `/dev/null` or removed lines from `/dev/null`.
    DevNullContent { line: usize },
    /// A `---` header with no `+++` header after it.
    MissingNewHeader { line: usize },
    /// A bare carriage return inside a header line (CR-only line endings or a CR split).
    EmbeddedCarriageReturn { line: usize },
    /// A line out of place in the section grammar (an extended header after the hunks, a second
    /// `+++`, an unknown line before the first `@@`, a header inside a binary payload).
    UnexpectedLine { line: usize },
    /// The names in one section disagree (`diff --git`, `---`, `+++`, rename/copy lines).
    NameMismatch,
    /// A `\` no-newline marker that is not right after the last line of its side: `git apply`
    /// joins the next line onto the marked one, so a token can be split across the two.
    MisplacedMarker { line: usize },
    /// A name with an empty, `.` or `..` component (no applier writes it; never classified).
    InvalidPath,
    /// A new file (`--- /dev/null`) whose hunks are not exactly one `-0,0 +1,N` hunk: the
    /// new-start number of a hunk proves nothing, so no other shape is read.
    NewFileHunkShape,
    /// A gitlink (`160000`) section whose lines are not all `Subproject commit <hex>`.
    GitlinkContent,
    /// Extended headers contradict each other or the `---`/`+++` pair, or repeat.
    HeaderConflict { line: usize },
    /// A hunk header declares more lines than the per-hunk cap (threat T4).
    HunkTooLarge { line: usize },
    /// Code hunk line exceeds `Limits::max_line_bytes` (R19: keeps C3 section inventory intact).
    LineTooLong { line: usize },
}

impl Anomaly {
    pub fn rule(&self) -> &'static str {
        match self {
            Anomaly::Binary => "binary_patch",
            Anomaly::NonstandardMarker { .. } => "nonstandard_marker",
            Anomaly::HunkCountMismatch { .. } => "hunk_count_mismatch",
            Anomaly::MalformedHunkLine { .. } => "malformed_hunk_line",
            Anomaly::MalformedHunkHeader { .. } => "malformed_hunk_header",
            Anomaly::DevNullContent { .. } => "dev_null_content",
            Anomaly::MissingNewHeader { .. } => "missing_new_header",
            Anomaly::EmbeddedCarriageReturn { .. } => "embedded_carriage_return",
            Anomaly::UnexpectedLine { .. } => "unexpected_line",
            Anomaly::NameMismatch => "name_mismatch",
            Anomaly::MisplacedMarker { .. } => "misplaced_marker",
            Anomaly::InvalidPath => "invalid_path",
            Anomaly::GitlinkContent => "gitlink_content",
            Anomaly::HeaderConflict { .. } => "header_conflict",
            Anomaly::HunkTooLarge { .. } => "hunk_too_large",
            Anomaly::LineTooLong { .. } => "line_too_long",
            Anomaly::NewFileHunkShape => "new_file_hunk_shape",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Anomaly::Binary => "binary patch section cannot be scanned as text",
            Anomaly::NonstandardMarker { .. } => {
                "backslash line is not the standard no-newline marker; content may be hidden"
            }
            Anomaly::HunkCountMismatch { .. } => {
                "hunk line counts disagree with the hunk header; lines may be hidden"
            }
            Anomaly::MalformedHunkLine { .. } => "unrecognized line inside a hunk",
            Anomaly::MalformedHunkHeader { .. } => "unparseable hunk header",
            Anomaly::DevNullContent { .. } => "hunk content does not match a /dev/null side",
            Anomaly::MissingNewHeader { .. } => "old-file header without a new-file header",
            Anomaly::EmbeddedCarriageReturn { .. } => {
                "bare carriage return inside a diff header; lines may be hidden"
            }
            Anomaly::UnexpectedLine { .. } => {
                "line out of place in the diff section grammar; lines may be hidden"
            }
            Anomaly::NameMismatch => {
                "file names in one diff section disagree; the patched file is ambiguous"
            }
            Anomaly::HeaderConflict { .. } => "extended headers conflict or repeat",
            Anomaly::HunkTooLarge { .. } => "hunk header declares more lines than the cap",
            Anomaly::LineTooLong { .. } => "code diff line exceeds the line length cap; not judged",
            Anomaly::NewFileHunkShape => {
                "a new file is not exactly one hunk from line 1 (-0,0 +1,N); not read"
            }
            Anomaly::MisplacedMarker { .. } => {
                "no-newline marker is not after the last line of its side; lines may be joined"
            }
            Anomaly::InvalidPath => "file name has an empty, '.' or '..' component",
            Anomaly::GitlinkContent => {
                "submodule section holds lines other than `Subproject commit <hex>`"
            }
        }
    }

    pub fn line(&self) -> usize {
        match self {
            Anomaly::Binary
            | Anomaly::NameMismatch
            | Anomaly::InvalidPath
            | Anomaly::NewFileHunkShape
            | Anomaly::GitlinkContent => 0,
            Anomaly::NonstandardMarker { line }
            | Anomaly::HunkCountMismatch { line }
            | Anomaly::MalformedHunkLine { line }
            | Anomaly::MalformedHunkHeader { line }
            | Anomaly::DevNullContent { line }
            | Anomaly::MissingNewHeader { line }
            | Anomaly::EmbeddedCarriageReturn { line }
            | Anomaly::UnexpectedLine { line }
            | Anomaly::HeaderConflict { line }
            | Anomaly::MisplacedMarker { line }
            | Anomaly::HunkTooLarge { line }
            | Anomaly::LineTooLong { line } => *line,
        }
    }

    /// Structural anomalies mean the diff text itself may hide lines; binary does not.
    pub fn is_structural(&self) -> bool {
        !matches!(self, Anomaly::Binary)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone)]
pub struct HunkLine {
    pub kind: LineKind,
    pub text: String,
    /// True when the raw diff line ended with `\r\n` (CRLF).
    pub crlf: bool,
    /// Line number in the new file (context and added lines).
    pub new_no: usize,
    /// Line number in the old file (context and removed lines).
    pub old_no: usize,
}

#[derive(Debug, Clone)]
pub struct Hunk {
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
    /// Section text after the second `@@` (function context). Untrusted and unchecked by
    /// `git apply`: never used for any judgement.
    pub section: String,
    pub lines: Vec<HunkLine>,
}

/// A git copy or rename named by `copy from`/`copy to` or `rename from`/`rename to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transfer {
    Copy,
    Rename,
}

/// Every name one section mentions, as written (prefix-stripped). `Some(None)` is `/dev/null`.
#[derive(Debug, Clone, Default)]
pub struct SectionNames {
    pub git_old: Option<String>,
    pub git_new: Option<String>,
    pub minus: Option<Option<String>>,
    pub plus: Option<Option<String>>,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// One file section of a diff. Paths are untrusted data with any `a/` or `b/` prefix removed;
/// `None` means `/dev/null`.
#[derive(Debug, Clone, Default)]
pub struct FileDiff {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    /// A clean gitlink (submodule) section: every mode header is `160000` and every line is a
    /// `Subproject commit <hex>` line. Set by `finish`.
    pub gitlink: bool,
    /// True when any regular-file mode header carries an executable bit (e.g. `100755`).
    pub executable_mode: bool,
    /// The section carries a binary payload or a `Binary files ... differ` line.
    pub binary: bool,
    pub transfer: Option<Transfer>,
    pub hunks: Vec<Hunk>,
    pub anomalies: Vec<Anomaly>,
    pub names: SectionNames,
    /// The old blob id of an `index <old>..<new>` line (lowercase hex, possibly abbreviated).
    pub index_old: Option<String>,
    /// True when `\ No newline at end of file` closed the old side.
    pub old_no_newline: bool,
    /// True when `\ No newline at end of file` closed the new side.
    pub new_no_newline: bool,
    /// Opened by `diff --git` (else a traditional `---`/`+++` section).
    git: bool,
    new_file_mode: bool,
    deleted_file_mode: bool,
    /// Extended header kinds already seen (bit per kind), to catch repeats.
    seen: u32,
    /// File types (`mode & 0o170000`) named by every mode header in the section.
    mode_types: Vec<u32>,
    /// The `diff --git` names agreed after stripping one leading component, so every
    /// `---`/`+++` name is stripped the same way (`git apply -p1`).
    strip1: bool,
}

impl FileDiff {
    /// File types (`mode & 0o170000`) named by the section's mode headers, in order. Empty when
    /// the section has none (a plain content change).
    pub fn mode_types(&self) -> &[u32] {
        &self.mode_types
    }

    /// Best display path: the new side, else the old side.
    pub fn path(&self) -> &str {
        self.new_path
            .as_deref()
            .or(self.old_path.as_deref())
            .or(self.names.git_new.as_deref())
            .or(self.names.git_old.as_deref())
            .unwrap_or("")
    }

    /// Every distinct real name in the section (no `/dev/null`), in a stable order. The
    /// strictest class among these is what a scanner must apply.
    pub fn all_names(&self) -> Vec<&str> {
        let n = &self.names;
        let mut v: Vec<&str> = Vec::new();
        let cands = [
            n.git_old.as_deref(),
            n.git_new.as_deref(),
            n.minus.as_ref().and_then(|m| m.as_deref()),
            n.plus.as_ref().and_then(|m| m.as_deref()),
            n.from.as_deref(),
            n.to.as_deref(),
        ];
        for c in cands.into_iter().flatten() {
            if !v.contains(&c) {
                v.push(c);
            }
        }
        if v.is_empty() {
            v.push(self.path());
        }
        v
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_file_mode || matches!(self.names.plus, Some(None))
    }

    pub fn is_new(&self) -> bool {
        self.new_file_mode || matches!(self.names.minus, Some(None))
    }

    pub fn added_lines(&self) -> impl Iterator<Item = &HunkLine> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == LineKind::Added)
    }

    pub fn has_additions(&self) -> bool {
        self.added_lines().next().is_some()
    }

    /// (added, removed) line counts over all hunks.
    pub fn line_counts(&self) -> (usize, usize) {
        let mut a = 0;
        let mut r = 0;
        for l in self.hunks.iter().flat_map(|h| h.lines.iter()) {
            match l.kind {
                LineKind::Added => a += 1,
                LineKind::Removed => r += 1,
                LineKind::Context => {}
            }
        }
        (a, r)
    }

    /// Resolve paths and run the whole-section consistency checks (after every line of the
    /// section has been read, so nothing seen late can change an earlier judgement unnoticed).
    fn finish(&mut self, close_line: usize) {
        let close_line = if close_line == usize::MAX {
            0
        } else {
            close_line
        };
        let new = self.is_new();
        let deleted = self.is_deleted();
        let n = &self.names;
        let minus_name = n.minus.as_ref().and_then(|m| m.clone());
        let plus_name = n.plus.as_ref().and_then(|m| m.clone());
        self.old_path = if new {
            None
        } else {
            n.from.clone().or(minus_name).or_else(|| n.git_old.clone())
        };
        self.new_path = if deleted {
            None
        } else {
            n.to.clone().or(plus_name).or_else(|| n.git_new.clone())
        };

        let mut bad: Vec<Anomaly> = Vec::new();
        // A new file is one hunk `-0,0 +1,N` (or no hunk at all for an empty file).
        if new
            && !deleted
            && !(self.hunks.is_empty()
                || (self.hunks.len() == 1 && {
                    let h = &self.hunks[0];
                    h.old_start == 0 && h.old_len == 0 && h.new_start == 1 && h.new_len > 0
                }))
        {
            bad.push(Anomaly::NewFileHunkShape);
        }
        // /dev/null sides against hunk content and against the mode headers.
        for h in &self.hunks {
            if (new && h.old_len > 0) || (deleted && h.new_len > 0) {
                bad.push(Anomaly::DevNullContent { line: close_line });
                break;
            }
        }
        if new && deleted {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if self.new_file_mode && matches!(&self.names.minus, Some(Some(_))) {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if self.deleted_file_mode && matches!(&self.names.plus, Some(Some(_))) {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if self.git && matches!(&self.names.minus, Some(None)) && !self.new_file_mode {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if self.git && matches!(&self.names.plus, Some(None)) && !self.deleted_file_mode {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        // rename/copy: both ends present, and never together with new/deleted.
        let n = &self.names;
        if n.from.is_some() != n.to.is_some()
            || (self.transfer.is_some() && (self.new_file_mode || self.deleted_file_mode))
        {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if !self.names_agree() {
            bad.push(Anomaly::NameMismatch);
        }
        if self
            .all_names()
            .iter()
            .any(|n| n.split('/').any(|c| c.is_empty() || c == "." || c == ".."))
        {
            bad.push(Anomaly::InvalidPath);
        }
        // Every mode header must name one file type: the type git writes is the one that wins
        // last, so a mix means scry and the applier can disagree on what the file is.
        if self.mode_types.windows(2).any(|w| w[0] != w[1]) {
            bad.push(Anomaly::HeaderConflict { line: close_line });
        }
        if self.mode_types.first() == Some(&GITLINK_TYPE) {
            let clean = self
                .hunks
                .iter()
                .flat_map(|h| h.lines.iter())
                .all(|l| l.kind != LineKind::Context && is_subproject_line(&l.text));
            if clean && !self.binary {
                self.gitlink = true;
            } else {
                bad.push(Anomaly::GitlinkContent);
            }
        }
        self.anomalies.extend(bad);
    }

    /// Every name in the section must agree: the old-side names with each other, the new-side
    /// names with each other, and the two sides with each other unless the section is an
    /// explicit rename or copy. `/dev/null` sides are exempt.
    fn names_agree(&self) -> bool {
        let n = &self.names;
        let minus = n.minus.as_ref().and_then(|m| m.as_deref());
        let plus = n.plus.as_ref().and_then(|m| m.as_deref());
        let old_side: Vec<&str> = [n.git_old.as_deref(), minus, n.from.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let new_side: Vec<&str> = [n.git_new.as_deref(), plus, n.to.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let same = |v: &[&str]| v.windows(2).all(|w| w[0] == w[1]);
        if !same(&old_side) || !same(&new_side) {
            return false;
        }
        if self.transfer.is_some() {
            return true;
        }
        // Not a rename or copy: one name throughout. A /dev/null header side still has its
        // `diff --git` name, which must match the other side.
        match (old_side.first(), new_side.first()) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedDiff {
    pub files: Vec<FileDiff>,
    /// Anomalies outside any file section (a hunk or `+++` line with no section open).
    pub stray: Vec<Anomaly>,
}

const NO_NEWLINE_MARKER: &str = "\\ No newline at end of file";

/// Decode a git C-quoted path (`"a/x\tb\303\251.rs"`). Returns `None` on malformed quoting.
pub fn unquote_c_path(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            if b == b'"' {
                return None;
            }
            out.push(b);
            i += 1;
            continue;
        }
        let next = *bytes.get(i + 1)?;
        match next {
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'0'..=b'7' => {
                let digits = bytes.get(i + 1..i + 4)?;
                if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                    return None;
                }
                let v = (u32::from(digits[0] - b'0') << 6)
                    | (u32::from(digits[1] - b'0') << 3)
                    | u32::from(digits[2] - b'0');
                out.push(u8::try_from(v).ok()?);
                i += 4;
                continue;
            }
            _ => return None,
        }
        i += 2;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Parse a `---`/`+++` header path. Returns `Ok(None)` for `/dev/null`.
fn parse_header_path(raw: &str) -> Option<String> {
    let raw = raw.trim_end();
    let path = if raw.starts_with('"') {
        // Quoted path, possibly followed by a tab and timestamp.
        let end = find_closing_quote(raw)?;
        unquote_c_path(&raw[..=end])?
    } else {
        // Unquoted: a tab separates an optional timestamp (GNU diff).
        raw.split('\t').next().unwrap_or("").to_string()
    };
    Some(path)
}

fn find_closing_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Strip one known git prefix: `a/`, `b/`, or a mnemonic prefix (`c/`, `i/`, `o/`, `w/`).
fn strip_known_prefix(p: &str) -> String {
    ["a/", "b/", "c/", "i/", "o/", "w/"]
        .iter()
        .find_map(|pre| p.strip_prefix(pre))
        .unwrap_or(p)
        .to_string()
}

/// Strip exactly one leading path component, as `git apply -p1` does. `None` when the name has
/// no component to strip.
fn strip_one_component(p: &str) -> Option<String> {
    let (_, rest) = p.split_once('/')?;
    (!rest.is_empty()).then(|| rest.to_string())
}

/// `diff --git` names whose two halves agree after one component is stripped (git `-p1`).
fn strip1_pair(a: Option<&str>, b: Option<&str>) -> Option<String> {
    let a = strip_one_component(a?)?;
    let b = strip_one_component(b?)?;
    (a == b).then_some(a)
}

pub(crate) const GITLINK_TYPE: u32 = 0o160000;

/// A file mode as git writes it: exactly six octal digits.
fn parse_mode(s: &str) -> Option<u32> {
    if s.len() != 6 || !s.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok()
}

fn is_hex_id(s: &str) -> bool {
    (4..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `index <hex>..<hex>` with an optional single-space mode. `Some(None)` when there is no mode,
/// `None` when the line is malformed.
fn parse_index_line(rest: &str) -> Option<(String, Option<u32>)> {
    let (ids, mode) = match rest.split_once(' ') {
        Some((ids, mode)) => (ids, Some(parse_mode(mode)?)),
        None => (rest, None),
    };
    let (a, b) = ids.split_once("..")?;
    (is_hex_id(a) && is_hex_id(b)).then(|| (a.to_ascii_lowercase(), mode))
}

/// `Subproject commit <hex>`, the only line a gitlink diff holds.
fn is_subproject_line(text: &str) -> bool {
    text.strip_prefix("Subproject commit ")
        .is_some_and(|h| matches!(h.len(), 40 | 64) && h.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Parse the two raw (unstripped) paths of `diff --git A B`.
fn parse_git_header_paths(rest: &str) -> (Option<String>, Option<String>) {
    let rest = rest.trim_end();
    if rest.starts_with('"') {
        let Some(end) = find_closing_quote(rest) else {
            return (None, None);
        };
        let a = unquote_c_path(&rest[..=end]);
        let tail = rest[end + 1..].trim_start();
        let b = if tail.starts_with('"') {
            unquote_c_path(tail)
        } else {
            Some(tail.to_string())
        };
        return (a, b);
    }
    if let Some(pos) = rest.rfind(" \"") {
        let a = &rest[..pos];
        let b = unquote_c_path(&rest[pos + 1..]);
        return (Some(a.to_string()), b);
    }
    // Unquoted: `a/X b/X`. With spaces in names, split at " b/" when unambiguous.
    if let Some(pos) = rest.find(" b/")
        && !rest[pos + 1..].contains(" b/")
    {
        return (
            Some(rest[..pos].to_string()),
            Some(rest[pos + 1..].to_string()),
        );
    }
    let mut parts = rest.splitn(2, ' ');
    let a = parts.next().map(str::to_string);
    let b = parts.next().map(str::to_string);
    (a, b)
}

/// Largest start or count accepted in a hunk header (as in summonr PR 169).
const MAX_HUNK_NUMBER: usize = 1_000_000_000;

fn parse_range(s: &str) -> Option<(usize, usize)> {
    let (start, len) = match s.split_once(',') {
        Some((a, b)) => (a, b),
        None => (s, "1"),
    };
    if !start.bytes().all(|b| b.is_ascii_digit()) || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let start = start.parse::<usize>().ok()?;
    let len = len.parse::<usize>().ok()?;
    (start <= MAX_HUNK_NUMBER && len <= MAX_HUNK_NUMBER).then_some((start, len))
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize, String)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old, rest) = rest.split_once(" +")?;
    let (new, rest) = rest.split_once(" @@")?;
    let (os, ol) = parse_range(old)?;
    let (ns, nl) = parse_range(new)?;
    Some((os, ol, ns, nl, rest.trim().to_string()))
}

/// `diff --git A B` with unquoted halves that agree after one component is stripped (the
/// only shape git writes for a section that is not a rename or copy). Handles names containing
/// spaces exactly. Returns the stripped name.
fn split_equal_git_header(rest: &str) -> Option<String> {
    let len = rest.len();
    if len < 3 || len.is_multiple_of(2) || rest.contains('"') {
        return None;
    }
    let mid = (len - 1) / 2;
    if !rest.is_char_boundary(mid) || rest.as_bytes()[mid] != b' ' {
        return None;
    }
    strip1_pair(Some(&rest[..mid]), Some(&rest[mid + 1..]))
}

/// Base85 payload of a `GIT binary patch`: `literal N` / `delta N`, a length byte (`A`-`Z`,
/// `a`-`z`) followed by base85 groups of five, or a blank separator line.
fn is_binary_payload_line(line: &str) -> bool {
    if line.is_empty() {
        return true;
    }
    if let Some(n) = line
        .strip_prefix("literal ")
        .or_else(|| line.strip_prefix("delta "))
    {
        return !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit());
    }
    let b = line.as_bytes();
    if !b[0].is_ascii_alphabetic() {
        return false;
    }
    let rest = &b[1..];
    !rest.is_empty()
        && rest.len().is_multiple_of(5)
        && rest.iter().all(|&c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b'-'
                        | b';'
                        | b'<'
                        | b'='
                        | b'>'
                        | b'?'
                        | b'@'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                )
        })
}

/// A normal-diff (`diff` without `-u`) command line such as `12a13` or `3,5c3,4`, which GNU
/// `patch` would apply.
fn is_normal_diff_command(line: &str) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    let range = |i: &mut usize| -> bool {
        let s = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        if *i == s {
            return false;
        }
        if *i < b.len() && b[*i] == b',' {
            *i += 1;
            let s2 = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            return *i > s2;
        }
        true
    };
    if !range(&mut i) {
        return false;
    }
    if i >= b.len() || !matches!(b[i], b'a' | b'c' | b'd') {
        return false;
    }
    i += 1;
    range(&mut i) && i == b.len()
}

/// GNU `patch` (`get_ed_command_letter`): an ed command such as `12a`, `3,5d`, `c` or `s/.//`
/// alone on its line.
fn is_ed_command(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let mut pair = false;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i < b.len() && b[i] == b',' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        pair = true;
    }
    let Some(&letter) = b.get(i) else {
        return false;
    };
    i += 1;
    match letter {
        b'a' | b'i' if !pair => {}
        b'c' | b'd' => {}
        b's' if b[i..].starts_with(b"/.//") => i += 4,
        _ => return false,
    }
    b[i..].iter().all(|c| matches!(c, b' ' | b'\t'))
}

/// True when GNU `patch` would read `line` (outside any section) as the start of a diff, a
/// hunk, or a file name for one. GNU `patch` skips leading spaces, tabs and `X` before it looks,
/// so the check is made on the line without them.
pub fn gnu_patch_would_start(line: &str) -> bool {
    let s = line.trim_start_matches([' ', '\t', 'X']);
    let b = s.as_bytes();
    // Normal diff command (`intuit_diff_type`: digits and commas, then a, c or d).
    let digits = b
        .iter()
        .take_while(|c| c.is_ascii_digit() || **c == b',')
        .count();
    let normal = digits > 0
        && b.first().is_some_and(u8::is_ascii_digit)
        && matches!(b.get(digits), Some(b'a' | b'c' | b'd'));
    normal
        || is_ed_command(s)
        || s.starts_with("*** ")
        || s.starts_with("********")
        || s.starts_with("@@ -")
        || s.starts_with("--- ")
        || s.starts_with("+++ ")
        || s.starts_with("Index:")
        || s.starts_with("Prereq:")
        || s.starts_with("diff ")
}

/// A line of a `git diff --stat` / `git format-patch` diffstat block.
fn is_diffstat_line(line: &str) -> bool {
    let Some(s) = line.strip_prefix(' ') else {
        return false;
    };
    let s = s.trim_start();
    if s.is_empty() {
        return false;
    }
    let lead = s.bytes().take_while(u8::is_ascii_digit).count();
    if lead > 0
        && (s[lead..].starts_with(" file changed") || s[lead..].starts_with(" files changed"))
    {
        return true;
    }
    if [
        "create mode ",
        "delete mode ",
        "mode change ",
        "rename ",
        "copy ",
    ]
    .iter()
    .any(|p| s.starts_with(p))
    {
        return true;
    }
    s.split_once(" | ").is_some_and(|(_, right)| {
        let r = right.trim_start();
        r.starts_with("Bin") || r.bytes().next().is_some_and(|c| c.is_ascii_digit())
    })
}

/// Header lines `git format-patch` writes at the top of a message.
fn is_mbox_header(line: &str) -> bool {
    [
        "From: ",
        "Date: ",
        "Subject: ",
        "MIME-Version: ",
        "Content-Type: ",
        "Content-Transfer-Encoding: ",
    ]
    .iter()
    .any(|p| line.starts_with(p))
}

/// `Some(ok)` for a `Content-Type` / `Content-Transfer-Encoding` header, `None` for any other.
/// Allowed: `Content-Transfer-Encoding: 7bit | 8bit | binary`, and `Content-Type: text/plain`
/// with at most a `charset` of UTF-8 or US-ASCII and `format=fixed`. A message in any other
/// encoding or type (quoted-printable, base64, multipart, another charset) is not read as the
/// patch an applier would see.
fn mime_header_ok(line: &str) -> Option<bool> {
    if let Some(v) = line.strip_prefix("Content-Transfer-Encoding: ") {
        let v = v.trim().to_ascii_lowercase();
        return Some(matches!(v.as_str(), "7bit" | "8bit" | "binary"));
    }
    let v = line.strip_prefix("Content-Type: ")?;
    let mut parts = v.split(';').map(|p| p.trim().to_ascii_lowercase());
    if parts.next().as_deref() != Some("text/plain") {
        return Some(false);
    }
    Some(parts.all(|p| {
        let p = p.replace('"', "");
        matches!(
            p.as_str(),
            "charset=utf-8" | "charset=us-ascii" | "format=fixed"
        )
    }))
}

/// Lines that abort the parse wherever they appear outside hunk content.
fn is_unsupported_format(line: &str) -> bool {
    line.starts_with("diff --cc ")
        || line.starts_with("diff --combined ")
        || line.starts_with("@@@")
        || line == "***************"
        || is_normal_diff_command(line)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// No section open: preamble, commit message, trailers between patches.
    Outside,
    /// After `diff --git`, reading extended headers.
    Header,
    /// After `---`, expecting `+++`.
    AfterOld,
    /// After `+++`, expecting the first `@@`.
    AfterNew,
    /// Inside a hunk with lines still owed to its header.
    Hunk,
    /// A hunk is complete: another `@@`, a no-newline marker, or the end of the section.
    AfterHunk,
    /// Inside a `GIT binary patch` payload.
    Binary,
    /// After `Binary files ... differ`.
    BinaryDone,
}

/// Where the parser is between file sections. Each mode allows only its own lines; anything else
/// outside a section aborts the parse (`unsupported_format`).
///
/// ```text
/// Free       blank | `From ` (-> MboxHeaders) | `-- ` (-> Signature) | diffstat line
/// MboxHeaders  From:/Date:/Subject:/MIME headers | folded continuation | blank (-> MboxBody)
/// MboxBody     any commit-message line | `---` (-> Diffstat)
/// Diffstat     blank | diffstat line | `-- ` (-> Signature)
/// Signature    exactly one line (the signature), then Free
/// ```
///
/// In every mode, a line that GNU `patch` would read as a diff or hunk start also aborts, and
/// `diff --git` / `--- ` open a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Between {
    Free,
    MboxHeaders,
    MboxBody,
    Diffstat,
    Signature,
}

/// Extended header kinds (bit positions in `FileDiff::seen`).
const H_OLD_MODE: u32 = 1;
const H_NEW_MODE: u32 = 1 << 1;
const H_NEW_FILE: u32 = 1 << 2;
const H_DELETED: u32 = 1 << 3;
const H_INDEX: u32 = 1 << 4;
const H_SIMILARITY: u32 = 1 << 5;
const H_FROM: u32 = 1 << 6;
const H_TO: u32 = 1 << 7;
/// An `index` line that carries a mode.
const H_INDEX_MODE: u32 = 1 << 8;

/// Anomalies kept per section (and outside sections); the rest only repeat the verdict.
const MAX_ANOMALIES_PER_SECTION: usize = 64;

struct Parser {
    files: Vec<FileDiff>,
    stray: Vec<Anomaly>,
    cur: Option<FileDiff>,
    state: State,
    /// Remaining (old, new) lines of the open hunk.
    hunk_left: (usize, usize),
    old_no: usize,
    new_no: usize,
    max_files: usize,
    between: Between,
    /// The last content line of the open hunk (for no-newline markers).
    last_kind: Option<LineKind>,
    /// The previous line was a no-newline marker.
    marker_last: bool,
    /// A no-newline marker has ended the old / new side of the open section.
    eof_old: bool,
    eof_new: bool,
    max_hunk_lines: usize,
    /// The last mbox header was a checked MIME header: no folded continuation may follow.
    mime_header_last: bool,
}

impl Parser {
    fn anomaly(&mut self, a: Anomaly) {
        // One anomaly already makes the section unjudgeable; keep a bounded sample (T4).
        let list = match self.cur.as_mut() {
            Some(f) => &mut f.anomalies,
            None => &mut self.stray,
        };
        if list.len() < MAX_ANOMALIES_PER_SECTION {
            list.push(a);
        }
    }

    fn close_file(&mut self, line_no: usize) {
        if self.state == State::Hunk {
            self.anomaly(Anomaly::HunkCountMismatch { line: line_no });
        }
        if self.state == State::AfterOld {
            self.anomaly(Anomaly::MissingNewHeader { line: line_no });
        }
        if self.state == State::AfterNew {
            // `---`/`+++` with no hunk: git would refuse it.
            self.anomaly(Anomaly::UnexpectedLine { line: line_no });
        }
        if let Some(mut f) = self.cur.take() {
            f.old_no_newline = self.eof_old;
            f.new_no_newline = self.eof_new;
            f.finish(line_no);
            self.files.push(f);
        }
        self.state = State::Outside;
        self.between = Between::Free;
    }

    fn open_file(&mut self, line_no: usize, f: FileDiff) -> Result<(), Abort> {
        self.close_file(line_no);
        if self.files.len() >= self.max_files {
            return Err(Abort::TooManyFiles);
        }
        self.cur = Some(f);
        self.eof_old = false;
        self.eof_new = false;
        self.last_kind = None;
        self.marker_last = false;
        Ok(())
    }

    fn open_git(&mut self, line_no: usize, rest: &str) -> Result<(), Abort> {
        let (a, b, strip1) = match split_equal_git_header(rest.trim_end()) {
            Some(n) => (Some(n.clone()), Some(n), true),
            None => {
                let (a, b) = parse_git_header_paths(rest);
                match strip1_pair(a.as_deref(), b.as_deref()) {
                    Some(n) => (Some(n.clone()), Some(n), true),
                    None => (
                        a.map(|s| strip_known_prefix(&s)),
                        b.map(|s| strip_known_prefix(&s)),
                        false,
                    ),
                }
            }
        };
        let f = FileDiff {
            git: true,
            strip1,
            names: SectionNames {
                git_old: a,
                git_new: b,
                ..SectionNames::default()
            },
            ..FileDiff::default()
        };
        self.open_file(line_no, f)?;
        self.state = State::Header;
        Ok(())
    }

    /// Strip a `---`/`+++` name the way the section's `diff --git` names were stripped.
    fn strip_name(&self, s: &str) -> String {
        match self.cur.as_ref() {
            Some(f) if f.strip1 => strip_one_component(s).unwrap_or_else(|| s.to_string()),
            _ => strip_known_prefix(s),
        }
    }

    /// `--- NAME`. An unparseable name is recorded as an anomaly.
    fn take_minus(&mut self, line_no: usize, rest: &str) {
        let name = if rest.trim_end() == "/dev/null" {
            Some(None)
        } else {
            parse_header_path(rest).map(|s| Some(self.strip_name(&s)))
        };
        match name {
            Some(n) => {
                if let Some(f) = self.cur.as_mut() {
                    f.names.minus = Some(n);
                }
            }
            None => self.anomaly(Anomaly::MalformedHunkHeader { line: line_no }),
        }
        self.state = State::AfterOld;
    }

    fn take_plus(&mut self, line_no: usize, rest: &str) {
        let name = if rest.trim_end() == "/dev/null" {
            Some(None)
        } else {
            parse_header_path(rest).map(|s| Some(self.strip_name(&s)))
        };
        match name {
            Some(n) => {
                if let Some(f) = self.cur.as_mut() {
                    f.names.plus = Some(n);
                }
            }
            None => self.anomaly(Anomaly::MalformedHunkHeader { line: line_no }),
        }
        self.state = State::AfterNew;
    }

    fn open_hunk(&mut self, line_no: usize, line: &str) {
        match parse_hunk_header(line) {
            Some((_, ol, _, nl, _)) if ol > self.max_hunk_lines || nl > self.max_hunk_lines => {
                // Never read a hunk past the cap: its lines are not attributed to any file, so
                // the section is unjudgeable (and stays so).
                self.anomaly(Anomaly::HunkTooLarge { line: line_no });
                self.state = State::AfterHunk;
            }
            Some((os, ol, ns, nl, section)) => {
                if let Some(f) = self.cur.as_mut() {
                    f.hunks.push(Hunk {
                        old_start: os,
                        old_len: ol,
                        new_start: ns,
                        new_len: nl,
                        section,
                        lines: Vec::new(),
                    });
                }
                self.old_no = os.max(1);
                self.new_no = ns.max(1);
                self.hunk_left = (ol, nl);
                if self.eof_old || self.eof_new {
                    // A hunk after the end of a file side that a marker already closed.
                    self.anomaly(Anomaly::MisplacedMarker { line: line_no });
                }
                self.last_kind = None;
                self.marker_last = false;
                self.state = if ol == 0 && nl == 0 {
                    State::AfterHunk
                } else {
                    State::Hunk
                };
            }
            None => self.anomaly(Anomaly::MalformedHunkHeader { line: line_no }),
        }
    }

    /// One extended git header. Returns false when `line` is not an extended header.
    fn extended_header(&mut self, line_no: usize, line: &str) -> bool {
        let Some(f) = self.cur.as_mut() else {
            return false;
        };
        let mut kind = 0u32;
        // The mode text of a mode header, and whether the line is well formed.
        let mut mode: Option<&str> = None;
        let mut ok = true;
        if let Some(rest) = line.strip_prefix("old mode ") {
            kind = H_OLD_MODE;
            mode = Some(rest);
        } else if let Some(rest) = line.strip_prefix("new mode ") {
            kind = H_NEW_MODE;
            mode = Some(rest);
        } else if let Some(rest) = line.strip_prefix("new file mode ") {
            kind = H_NEW_FILE;
            mode = Some(rest);
            f.new_file_mode = true;
        } else if let Some(rest) = line.strip_prefix("deleted file mode ") {
            kind = H_DELETED;
            mode = Some(rest);
            f.deleted_file_mode = true;
        } else if let Some(rest) = line.strip_prefix("index ") {
            kind = H_INDEX;
            match parse_index_line(rest) {
                Some((old, mode)) => {
                    f.index_old = Some(old);
                    if let Some(m) = mode {
                        f.mode_types.push(m & 0o170000);
                        if m & 0o170000 == 0o100000 && m & 0o111 != 0 {
                            f.executable_mode = true;
                        }
                    }
                }
                None => ok = false,
            }
        } else if line.starts_with("similarity index ") || line.starts_with("dissimilarity index ")
        {
            kind = H_SIMILARITY;
        } else {
            for (prefix, transfer, to) in [
                ("rename from ", Transfer::Rename, false),
                ("rename to ", Transfer::Rename, true),
                ("copy from ", Transfer::Copy, false),
                ("copy to ", Transfer::Copy, true),
            ] {
                if let Some(rest) = line.strip_prefix(prefix) {
                    kind = if to { H_TO } else { H_FROM };
                    let path = if rest.starts_with('"') {
                        unquote_c_path(rest)
                    } else {
                        Some(rest.to_string())
                    };
                    if f.transfer.is_some_and(|t| t != transfer) {
                        f.anomalies.push(Anomaly::HeaderConflict { line: line_no });
                    }
                    f.transfer = Some(transfer);
                    match path {
                        Some(p) if to => f.names.to = Some(p),
                        Some(p) => f.names.from = Some(p),
                        None => f.anomalies.push(Anomaly::HeaderConflict { line: line_no }),
                    }
                    break;
                }
            }
        }
        if kind == 0 {
            return false;
        }
        if let Some(m) = mode {
            match parse_mode(m) {
                Some(m) => {
                    f.mode_types.push(m & 0o170000);
                    if m & 0o170000 == 0o100000 && m & 0o111 != 0 {
                        f.executable_mode = true;
                    }
                }
                None => ok = false,
            }
        }
        // Repeats, a malformed mode, and pairs git never writes together: an `index` mode with
        // `old mode`/`new mode`, `new mode` with `new file mode`, `old mode` with
        // `deleted file mode`.
        let index_mode = kind == H_INDEX && line.trim_end().matches(' ').count() >= 2;
        let clash = f.seen & kind != 0
            || !ok
            || (kind & (H_OLD_MODE | H_NEW_MODE) != 0 && f.seen & H_INDEX_MODE != 0)
            || (index_mode && f.seen & (H_OLD_MODE | H_NEW_MODE) != 0)
            || (kind == H_NEW_MODE && f.seen & H_NEW_FILE != 0)
            || (kind == H_NEW_FILE && f.seen & H_NEW_MODE != 0)
            || (kind == H_OLD_MODE && f.seen & H_DELETED != 0)
            || (kind == H_DELETED && f.seen & H_OLD_MODE != 0);
        if clash {
            f.anomalies.push(Anomaly::HeaderConflict { line: line_no });
        }
        f.seen |= kind;
        if index_mode {
            f.seen |= H_INDEX_MODE;
        }
        true
    }

    /// Lines git and GNU patch read as extended headers or binary markers.
    fn looks_like_header(line: &str) -> bool {
        [
            "old mode ",
            "new mode ",
            "new file mode ",
            "deleted file mode ",
            "index ",
            "similarity index ",
            "dissimilarity index ",
            "rename from ",
            "rename to ",
            "copy from ",
            "copy to ",
            "GIT binary patch",
            "Binary files ",
        ]
        .iter()
        .any(|p| line.starts_with(p))
    }

    /// A `\ No newline at end of file` marker: legal only right after a content line, and it
    /// ends that line's side (both sides after a context line).
    fn marker(&mut self, line_no: usize) {
        match (self.last_kind, self.marker_last) {
            (Some(LineKind::Removed), false) => self.eof_old = true,
            (Some(LineKind::Added), false) => self.eof_new = true,
            (Some(LineKind::Context), false) => {
                self.eof_old = true;
                self.eof_new = true;
            }
            _ => self.anomaly(Anomaly::MisplacedMarker { line: line_no }),
        }
        self.marker_last = true;
    }

    /// A content line of an open hunk.
    fn hunk_line(&mut self, line_no: usize, line: &str, crlf: bool) -> bool {
        let first = line.as_bytes().first().copied();
        let (kind, text) = match first {
            Some(b' ') => (LineKind::Context, &line[1..]),
            Some(b'+') => (LineKind::Added, &line[1..]),
            Some(b'-') => (LineKind::Removed, &line[1..]),
            // Some tools strip the single space of an empty context line.
            None => (LineKind::Context, ""),
            Some(b'\\') => {
                if line != NO_NEWLINE_MARKER {
                    self.anomaly(Anomaly::NonstandardMarker { line: line_no });
                } else {
                    self.marker(line_no);
                }
                return true;
            }
            _ => return false,
        };
        // After a marker, its side has ended: no further line of that side may follow.
        let past_end = match kind {
            LineKind::Removed => self.eof_old,
            LineKind::Added => self.eof_new,
            LineKind::Context => self.eof_old || self.eof_new,
        };
        if past_end {
            self.anomaly(Anomaly::MisplacedMarker { line: line_no });
        }
        self.last_kind = Some(kind);
        self.marker_last = false;
        let (mut o, mut n) = self.hunk_left;
        let ok = match kind {
            LineKind::Context => o > 0 && n > 0,
            LineKind::Added => n > 0,
            LineKind::Removed => o > 0,
        };
        if !ok {
            self.anomaly(Anomaly::HunkCountMismatch { line: line_no });
            self.state = State::AfterHunk;
            return true;
        }
        let hl = HunkLine {
            kind,
            text: text.to_string(),
            crlf,
            new_no: if kind == LineKind::Removed {
                0
            } else {
                self.new_no
            },
            old_no: if kind == LineKind::Added {
                0
            } else {
                self.old_no
            },
        };
        match kind {
            LineKind::Context => {
                o -= 1;
                n -= 1;
                self.old_no += 1;
                self.new_no += 1;
            }
            LineKind::Added => {
                n -= 1;
                self.new_no += 1;
            }
            LineKind::Removed => {
                o -= 1;
                self.old_no += 1;
            }
        }
        self.hunk_left = (o, n);
        if let Some(h) = self.cur.as_mut().and_then(|f| f.hunks.last_mut()) {
            h.lines.push(hl);
        }
        if o == 0 && n == 0 {
            self.state = State::AfterHunk;
        }
        true
    }

    /// One line between sections (see [`Between`]).
    fn outside(&mut self, line_no: usize, line: &str) -> Result<(), Abort> {
        let unsupported = Err(Abort::UnsupportedFormat { line: line_no });
        if self.between == Between::MboxBody && line == "---" {
            self.between = Between::Diffstat;
            return Ok(());
        }
        if line.starts_with("+++ ") {
            self.stray.push(Anomaly::UnexpectedLine { line: line_no });
            return Ok(());
        }
        if line.starts_with("@@ ") || line == "@@" {
            // A hunk with no file header: nothing to attribute it to.
            self.stray
                .push(Anomaly::MalformedHunkHeader { line: line_no });
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            if self.between == Between::MboxHeaders {
                return unsupported;
            }
            self.open_file(line_no, FileDiff::default())?;
            self.take_minus(line_no, rest);
            return Ok(());
        }
        if gnu_patch_would_start(line) {
            return unsupported;
        }
        let next = match self.between {
            Between::Free | Between::Diffstat if line.is_empty() || is_diffstat_line(line) => {
                if line.is_empty() {
                    self.between
                } else {
                    Between::Diffstat
                }
            }
            Between::Free if line.starts_with("From ") => Between::MboxHeaders,
            Between::Free | Between::Diffstat if line == "-- " => Between::Signature,
            Between::MboxHeaders if line.is_empty() => Between::MboxBody,
            Between::MboxHeaders if is_mbox_header(line) => {
                // Only plain text, in an identity transfer encoding, is read as a patch.
                let mime = mime_header_ok(line);
                if mime == Some(false) {
                    return unsupported;
                }
                self.mime_header_last = mime.is_some();
                Between::MboxHeaders
            }
            Between::MboxHeaders if line.starts_with(' ') || line.starts_with('\t') => {
                if self.mime_header_last {
                    return unsupported;
                }
                Between::MboxHeaders
            }
            Between::MboxBody => Between::MboxBody,
            Between::Signature => Between::Free,
            _ => return unsupported,
        };
        self.between = next;
        Ok(())
    }

    /// Process one line. Returns `Ok(true)` when the line must be processed again in the new
    /// state (it ended the previous construct and may begin the next).
    fn step(&mut self, line_no: usize, line: &str, crlf: bool) -> Result<bool, Abort> {
        if self.state == State::Hunk {
            if self.hunk_line(line_no, line, crlf) {
                return Ok(false);
            }
            // A non-content line before the header's counts are met: the hunk is short.
            self.anomaly(Anomaly::MalformedHunkLine { line: line_no });
            self.state = State::AfterHunk;
            return Ok(true);
        }

        if is_unsupported_format(line) {
            return Err(Abort::UnsupportedFormat { line: line_no });
        }
        // Outside hunk content, a bare CR can only hide structure (threat T6).
        if line.contains('\r') {
            self.anomaly(Anomaly::EmbeddedCarriageReturn { line: line_no });
            return Ok(false);
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            self.open_git(line_no, rest)?;
            return Ok(false);
        }

        match self.state {
            State::Hunk => unreachable!("handled above"),
            State::Outside => return self.outside(line_no, line).map(|()| false),
            State::Header => {
                if self.extended_header(line_no, line) {
                    return Ok(false);
                }
                if line.starts_with("GIT binary patch") {
                    if let Some(f) = self.cur.as_mut() {
                        f.binary = true;
                        f.anomalies.push(Anomaly::Binary);
                    }
                    self.state = State::Binary;
                } else if line.starts_with("Binary files ") {
                    if let Some(f) = self.cur.as_mut() {
                        f.binary = true;
                        f.anomalies.push(Anomaly::Binary);
                    }
                    self.state = State::BinaryDone;
                } else if let Some(rest) = line.strip_prefix("--- ") {
                    self.take_minus(line_no, rest);
                } else if line == "-- " || line.is_empty() {
                    // End of a header-only section (pure rename or mode change). The line is
                    // read again between sections.
                    self.close_file(line_no);
                    return Ok(true);
                } else if line.starts_with("@@ ") || line == "@@" {
                    // Hunks without the `---`/`+++` pair: judge them, but not as clear.
                    self.anomaly(Anomaly::MissingNewHeader { line: line_no });
                    self.state = State::AfterNew;
                    return Ok(true);
                } else {
                    self.anomaly(Anomaly::UnexpectedLine { line: line_no });
                }
            }
            State::AfterOld => {
                if let Some(rest) = line.strip_prefix("+++ ") {
                    self.take_plus(line_no, rest);
                } else {
                    self.anomaly(Anomaly::MissingNewHeader { line: line_no });
                    if self.cur.as_ref().is_some_and(|f| f.git) {
                        self.state = State::Header;
                    } else {
                        self.state = State::Outside;
                        if let Some(mut f) = self.cur.take() {
                            f.finish(line_no);
                            self.files.push(f);
                        }
                    }
                    return Ok(true);
                }
            }
            State::AfterNew => {
                if line.starts_with("@@ ") || line == "@@" {
                    self.open_hunk(line_no, line);
                } else if line.starts_with("--- ") {
                    self.close_file(line_no);
                    return Ok(true);
                } else {
                    // A second `+++`, an extended header, or any unknown line before `@@`.
                    self.anomaly(Anomaly::UnexpectedLine { line: line_no });
                }
            }
            State::AfterHunk => {
                if line.starts_with("@@ ") || line == "@@" {
                    self.open_hunk(line_no, line);
                } else if line.starts_with('\\') {
                    // A `\` marker right after a finished hunk: legal after its side's last line.
                    if line != NO_NEWLINE_MARKER {
                        self.anomaly(Anomaly::NonstandardMarker { line: line_no });
                    } else {
                        self.marker(line_no);
                    }
                } else if line.starts_with("--- ") || line == "-- " {
                    // A traditional section, or the `git format-patch` signature separator.
                    self.close_file(line_no);
                    return Ok(true);
                } else if matches!(line.as_bytes().first(), Some(b'+' | b' ' | b'-')) {
                    // Content-looking lines after a hunk's counts are exhausted were not
                    // declared by the header: a crafted diff could smuggle lines there.
                    self.anomaly(Anomaly::HunkCountMismatch { line: line_no });
                } else if Self::looks_like_header(line) {
                    // An extended header after the hunks would re-judge the file.
                    self.anomaly(Anomaly::UnexpectedLine { line: line_no });
                } else {
                    // Any other line ends the section and is judged by the between-sections
                    // grammar.
                    self.close_file(line_no);
                    return Ok(true);
                }
            }
            State::Binary => {
                if line == "-- " {
                    self.close_file(line_no);
                    return Ok(true);
                }
                if !is_binary_payload_line(line) {
                    // The payload ends at the first non-payload line, which is out of place.
                    // A line that could begin something else (a traditional section, the next
                    // mbox message, a GNU `patch` diff) closes the section and is parsed afresh,
                    // so a following patch is still read and judged; any other line is more of
                    // the broken payload.
                    self.anomaly(Anomaly::UnexpectedLine { line: line_no });
                    if line.starts_with("--- ")
                        || line.starts_with("From ")
                        || gnu_patch_would_start(line)
                    {
                        self.close_file(line_no);
                        return Ok(true);
                    }
                }
            }
            State::BinaryDone => {
                if line.starts_with("--- ") || line == "-- " || line.is_empty() {
                    self.close_file(line_no);
                    return Ok(true);
                } else {
                    self.anomaly(Anomaly::UnexpectedLine { line: line_no });
                }
            }
        }
        Ok(false)
    }
}

/// Parse a unified diff. Returns `Err(Abort)` when the whole diff cannot be judged.
pub fn parse_unified_diff(
    input: &str,
    limits: &Limits,
    deadline: &Deadline,
) -> Result<ParsedDiff, Abort> {
    if input.len() > limits.max_input_bytes {
        return Err(Abort::InputTooLarge);
    }
    if input.trim().is_empty() {
        return Err(Abort::Empty);
    }
    let mut p = Parser {
        files: Vec::new(),
        stray: Vec::new(),
        cur: None,
        state: State::Outside,
        hunk_left: (0, 0),
        old_no: 0,
        new_no: 0,
        max_files: limits.max_files,
        between: Between::Free,
        last_kind: None,
        marker_last: false,
        eof_old: false,
        eof_new: false,
        max_hunk_lines: limits.max_hunk_lines,
        mime_header_last: false,
    };
    let body = input.strip_suffix('\n').unwrap_or(input);
    for (idx, raw_line) in body.split('\n').enumerate() {
        let line_no = idx + 1;
        if line_no > limits.max_total_lines {
            return Err(Abort::TooManyLines);
        }
        if raw_line.len() > limits.max_line_bytes {
            // R19: the line cap applies only to bytes scanned as code (and diff headers/framing).
            // A hunk body line inside a non-code section is bounded by `max_input_bytes`, and S9
            // decides whether it is unreachable or gives `code_reach_unproven`. A hunk body line
            // inside a code section records a structural `LineTooLong` anomaly on that section so
            // C3 section inventory and Stage 1 precedence remain intact.
            let in_hunk_body = matches!(p.state, State::Hunk)
                && matches!(raw_line.as_bytes().first(), Some(b'+' | b'-' | b' '))
                && p.cur.is_some();
            if in_hunk_body {
                let is_noncode = p.cur.as_ref().is_some_and(|c| {
                    let names = c.all_names();
                    !names.is_empty() && names.iter().all(|n| super::scope::lang_of(n).is_none())
                });
                if !is_noncode {
                    p.anomaly(Anomaly::LineTooLong { line: line_no });
                }
            } else {
                return Err(Abort::LineTooLong { line: line_no });
            }
        }
        if line_no.is_multiple_of(4096) && deadline.expired() {
            return Err(Abort::Timeout);
        }
        // CRLF: strip exactly one trailing `\r`. Any other `\r` stays in the text and the
        // scanners split on it (threat T6: CR-split lines are scanned in every segment).
        let (line, crlf) = match raw_line.strip_suffix('\r') {
            Some(stripped) => (stripped, true),
            None => (raw_line, false),
        };
        // A line is re-processed at most a few times (each pass changes the state).
        let mut passes = 0;
        while p.step(line_no, line, crlf)? {
            passes += 1;
            if passes > 4 {
                p.anomaly(Anomaly::UnexpectedLine { line: line_no });
                break;
            }
        }
    }
    p.close_file(usize::MAX);
    if p.files.is_empty() && p.stray.is_empty() {
        return Err(Abort::NoFileSections);
    }
    if p.files.len() > limits.max_files {
        return Err(Abort::TooManyFiles);
    }
    Ok(ParsedDiff {
        files: p.files,
        stray: p.stray,
    })
}

/// Apply a file's hunks to `pre` (forward), producing exact post-image bytes matching
/// `git apply` (preserving CRLF and `\ No newline at end of file`). `None` when context or
/// removed lines disagree.
pub fn apply_forward(pre: &str, file: &FileDiff) -> Option<String> {
    let pre_has_nl = pre.ends_with('\n');
    let pre_raw: Vec<&str> = if pre.is_empty() {
        Vec::new()
    } else {
        pre.strip_suffix('\n').unwrap_or(pre).split('\n').collect()
    };
    let mut out: Vec<String> = Vec::with_capacity(pre_raw.len() + 16);
    let mut cursor = 0usize; // index into pre_raw
    for h in &file.hunks {
        let start = if h.old_len == 0 {
            h.old_start
        } else {
            h.old_start.checked_sub(1)?
        };
        if start < cursor || start > pre_raw.len() {
            return None;
        }
        out.extend(pre_raw[cursor..start].iter().map(|s| (*s).to_string()));
        cursor = start;
        for l in &h.lines {
            match l.kind {
                LineKind::Context | LineKind::Removed => {
                    let raw = *pre_raw.get(cursor)?;
                    if raw.strip_suffix('\r').unwrap_or(raw) != l.text {
                        return None;
                    }
                    if l.kind == LineKind::Context {
                        out.push(raw.to_string());
                    }
                    cursor += 1;
                }
                LineKind::Added => {
                    if l.crlf {
                        out.push(format!("{}\r", l.text));
                    } else {
                        out.push(l.text.clone());
                    }
                }
            }
        }
    }
    let touched_eof = cursor == pre_raw.len();
    out.extend(pre_raw[cursor..].iter().map(|s| (*s).to_string()));
    if out.is_empty() {
        return Some(String::new());
    }
    let has_nl = if !touched_eof {
        pre_has_nl
    } else {
        !file.new_no_newline
    };
    let mut joined = out.join("\n");
    if has_nl {
        joined.push('\n');
    }
    Some(joined)
}

/// True when `post` already contains every hunk's new side at its stated position (the
/// checkout root is the post-change tree).
pub fn matches_post_image(post: &str, file: &FileDiff) -> bool {
    let post_lines: Vec<&str> = split_text_lines(post);
    file.hunks.iter().all(|h| {
        h.lines
            .iter()
            .filter(|l| l.kind != LineKind::Removed)
            .all(|l| {
                l.new_no
                    .checked_sub(1)
                    .and_then(|i| post_lines.get(i))
                    .is_some_and(|s| *s == l.text)
            })
    })
}

/// Lines of a file, with a trailing CR stripped from each (so CRLF checkouts compare equal).
pub fn split_text_lines(text: &str) -> Vec<&str> {
    let mut v: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if text.ends_with('\n') {
        v.pop();
    }
    v
}
