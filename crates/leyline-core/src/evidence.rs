//! Shared retrieval evidence model for `find` abstention (PR #11) and ranking (PR #12).
//!
//! Extracts query concepts, polarity qualifiers, predicate phrases, and requested symbol kind
//! once using a single canonical Unicode NFD normalizer and conservative English inflectional
//! root analyzer. Each candidate symbol is scored by per-concept evidence tier:
//!
//! `IdentSig > ExecCode > DocComment > Path > None`
//!
//! Only `IdentSig` and `ExecCode` can qualify a relaxed candidate or recover an empty FTS
//! result; `DocComment` (docstrings, comments, string literals) and `Path` can only break ties
//! among candidates that already qualify.

use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;

/// Combining diacritical mark (kept attached to its base letter during tokenization,
/// and dropped during prose normalization to match Unicode canonical decomposition).
pub(crate) fn is_combining_mark(c: char) -> bool {
    unicode_normalization::char::is_combining_mark(c)
}

pub(crate) fn is_token_char(c: char, keep_colon: bool) -> bool {
    c.is_alphanumeric() || c == '_' || is_combining_mark(c) || (keep_colon && c == ':')
}

pub(crate) fn split_lexical_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_token_char(c, false))
        .filter(|s| !s.is_empty())
}

/// Strip combining marks from a token before quoting it for SQLite FTS5, so NFC (`café`)
/// and NFD (`cafe\u{0301}`) reach `unicode61` consistently.
pub(crate) fn strip_combining_marks(s: &str) -> String {
    s.chars().filter(|&c| !is_combining_mark(c)).collect()
}

/// Shared canonical prose normalizer: applies Unicode NFD canonical decomposition, folds
/// German `ß`/`ẞ` to `ss`, drops all combining marks (including stacked accents such as
/// Vietnamese `ế` and case-conversion marks such as Turkish `İ` -> `i\u{0307}` -> `i`), and
/// lowercases while keeping distinct base letters such as Turkish dotless `ı` (`U+0131`)
/// separate from `i`. Never used for verbatim code-identifier matching.
pub(crate) fn normalize_prose(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.nfd() {
        if matches!(c, 'ß' | 'ẞ') {
            out.push_str("ss");
        } else if !is_combining_mark(c) {
            for lc in c.to_lowercase() {
                if !is_combining_mark(lc) {
                    out.push(lc);
                }
            }
        }
    }
    out
}

pub(crate) fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "of"
            | "with"
            | "by"
            | "from"
            | "into"
            | "onto"
            | "when"
            | "where"
            | "which"
            | "that"
            | "this"
            | "these"
            | "those"
            | "and"
            | "or"
            | "not"
            | "no"
            | "if"
            | "can"
            | "may"
            | "will"
            | "does"
            | "do"
            | "did"
            | "has"
            | "have"
            | "had"
            | "it"
            | "its"
            | "as"
            | "via"
            | "over"
            | "under"
            | "after"
            | "before"
            | "during"
            | "without"
            | "within"
            | "than"
            | "then"
            | "also"
            | "only"
            | "more"
            | "most"
            | "some"
            | "any"
            | "all"
            | "each"
            | "every"
            | "both"
            | "either"
            | "neither"
            | "but"
            | "so"
            | "yet"
            | "because"
            | "while"
            | "until"
            | "unless"
    )
}

/// Language-construct nouns that name what kind of symbol is wanted rather than what it does.
pub(crate) fn is_code_meta_word(w: &str) -> bool {
    matches!(
        w,
        "function"
            | "functions"
            | "method"
            | "methods"
            | "class"
            | "classes"
            | "struct"
            | "structs"
            | "trait"
            | "traits"
            | "enum"
            | "enums"
            | "type"
            | "types"
            | "interface"
            | "interfaces"
            | "module"
            | "symbol"
            | "code"
            | "helper"
            | "helpers"
            | "routine"
    )
}

/// Negative presence polarity qualifiers that must remain required concepts so neutral names
/// cannot displace negative-polarity matches.
pub(crate) fn is_negative_presence_word(w: &str) -> bool {
    matches!(
        w,
        "without" | "not" | "no" | "non" | "never" | "neither" | "unless" | "except" | "excluding"
    )
}

/// A code-shaped query token (`snake_case`, `CamelCase`, `HTTPResponse`, digits inside a word)
/// names one identifier rather than an English word, so finding it verbatim as a standalone
/// identifier in executable code or the symbol name is evidence on its own.
pub(crate) fn is_code_shaped(tok: &str) -> bool {
    let b = tok.as_bytes();
    tok.trim_matches('_').contains('_')
        || b.windows(2).any(|w| {
            (w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
                || (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
        })
        || b.windows(3).any(|w| {
            w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase() && w[2].is_ascii_lowercase()
        })
}

/// Split one identifier token (`snake_case`, `CamelCase`, `parseHTTPResponse`, `sha256`)
/// into prose-normalized pieces at `_`, camel humps, acronym ends, and letter/digit boundaries.
pub(crate) fn ident_pieces(tok: &str) -> Vec<String> {
    let chars: Vec<char> = tok.chars().filter(|&c| !is_combining_mark(c)).collect();
    let mut pieces = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if !cur.is_empty() {
                pieces.push(normalize_prose(&std::mem::take(&mut cur)));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let boundary = prev.is_some_and(|p| {
            p != '_'
                && ((p.is_lowercase() && c.is_uppercase())
                    || (p.is_uppercase()
                        && c.is_uppercase()
                        && next.is_some_and(char::is_lowercase))
                    || (p.is_alphabetic() && c.is_ascii_digit())
                    || (p.is_ascii_digit() && c.is_alphabetic()))
        });
        if boundary && !cur.is_empty() {
            pieces.push(normalize_prose(&std::mem::take(&mut cur)));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        pieces.push(normalize_prose(&cur));
    }
    pieces
}

fn undouble_consonant(stem: &str) -> Option<String> {
    let b = stem.as_bytes();
    if b.len() >= 4 {
        let last = b[b.len() - 1];
        if b[b.len() - 2] == last
            && matches!(last, b'b' | b'd' | b'g' | b'm' | b'n' | b'p' | b'r' | b't')
        {
            return Some(stem[..stem.len() - 1].to_owned());
        }
    }
    None
}

/// Conservative English inflectional roots of a prose-normalized word.
///
/// Always retains the bare normalized word and only strips a suffix when that suffix explains
/// an inflectional variation (`-ies`/`-ied` -> `-y`, `-ing`/`-ed` -> base or base+`e` or
/// undoubled consonant, sibilant `-es`, non-sibilant `-s`). Bare words never drop a final `e`,
/// so distinct roots such as `rate` vs `rat` or `write` vs `writ` are never conflated.
pub(crate) fn inflection_roots(norm: &str) -> Vec<String> {
    let mut roots = vec![norm.to_owned()];
    let mut push = |s: String| {
        if !roots.contains(&s) {
            roots.push(s);
        }
    };
    if let Some(base) = norm
        .strip_suffix("ies")
        .or_else(|| norm.strip_suffix("ied"))
        && base.chars().count() >= 3
    {
        push(format!("{base}y"));
    }
    if let Some(stem) = norm.strip_suffix("ing")
        && stem.chars().count() >= 3
    {
        push(stem.to_owned());
        push(format!("{stem}e"));
        if let Some(undoubled) = undouble_consonant(stem) {
            push(undoubled);
        }
    }
    if let Some(stem) = norm.strip_suffix("ed")
        && stem.chars().count() >= 3
    {
        push(stem.to_owned());
        push(format!("{stem}e"));
        if let Some(undoubled) = undouble_consonant(stem) {
            push(undoubled);
        }
    }
    if let Some(stem) = norm.strip_suffix("es")
        && stem.chars().count() >= 3
        && (stem.ends_with('s')
            || stem.ends_with('x')
            || stem.ends_with('z')
            || stem.ends_with("sh")
            || stem.ends_with("ch")
            || stem.ends_with('o'))
    {
        push(stem.to_owned());
    }
    if let Some(stem) = norm.strip_suffix('s')
        && stem.chars().count() >= 3
        && !stem.ends_with('s')
        && !stem.ends_with('u')
        && !stem.ends_with('i')
    {
        push(stem.to_owned());
    }
    roots
}

/// Requested symbol kind extracted from code-construct nouns in the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestedKind {
    Type(&'static str),
    Callable(&'static str),
    Module,
}

impl RequestedKind {
    pub(crate) fn from_meta_word(w: &str) -> Option<Self> {
        match w {
            "type" | "types" | "enum" | "enums" => Some(Self::Type("type")),
            "struct" | "structs" => Some(Self::Type("struct")),
            "class" | "classes" => Some(Self::Type("class")),
            "trait" | "traits" => Some(Self::Type("trait")),
            "interface" | "interfaces" => Some(Self::Type("interface")),
            "module" => Some(Self::Module),
            "method" | "methods" => Some(Self::Callable("method")),
            "function" | "functions" | "helper" | "helpers" | "routine" => {
                Some(Self::Callable("function"))
            }
            _ => None,
        }
    }

    /// 0 = exact kind match, 1 = compatible kind family, 2 = mismatch.
    pub(crate) fn mismatch_rank(self, sym_kind: &str) -> u8 {
        match self {
            Self::Type(exact) => {
                if sym_kind == exact {
                    0
                } else if matches!(
                    sym_kind,
                    "type" | "struct" | "class" | "trait" | "interface"
                ) {
                    1
                } else {
                    2
                }
            }
            Self::Callable(exact) => {
                if sym_kind == exact {
                    0
                } else if matches!(sym_kind, "function" | "method") {
                    1
                } else {
                    2
                }
            }
            Self::Module => {
                if sym_kind == "module" {
                    0
                } else {
                    2
                }
            }
        }
    }
}

/// Polarity and state-predicate qualifiers extracted from the query.
#[derive(Clone, Debug, Default)]
pub(crate) struct QueryPolarity {
    /// `Some(true)` for `with`; `Some(false)` for `without`/`no`/`non`/`not`/`never`/`neither`/`unless`/`except`/`excluding`.
    pub(crate) presence: Option<bool>,
    /// `Some(true)` for `enable*`; `Some(false)` for `disable*`.
    pub(crate) toggle: Option<bool>,
    /// `Some(true)` for `include*`; `Some(false)` for `exclude*`.
    pub(crate) inclusion: Option<bool>,
    /// `Some(true)` for `allow*`; `Some(false)` for `disallow*`/`deny*`.
    pub(crate) access: Option<bool>,
    /// Explicit state predicate phrases in the query, e.g. `("is", "closed")` from `"is closed"`.
    pub(crate) predicates: Vec<(String, String)>,
    /// Whether the query has a boolean/state-check cue (`is`, `has`, `can`, `whether`, `if`, `check`).
    pub(crate) has_predicate_cue: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct QueryConcept {
    /// Surface normalized forms collapsed into this concept (for exact-word tie-breaking).
    pub(crate) norms: Vec<String>,
    /// Conservative inflectional roots matching this concept.
    pub(crate) roots: Vec<String>,
    /// Whether this concept names an explicit toggle action (`enable`/`disable`) that must be
    /// backed by code evidence (words in documentation alone never back the action).
    pub(crate) is_polarity_action: bool,
}

impl QueryConcept {
    fn is_negative_toggle(&self, query: &QueryModel) -> bool {
        query.polarity.toggle == Some(false) && self.roots.iter().any(|r| r == "disable")
    }

    fn is_positive_toggle(&self, query: &QueryModel) -> bool {
        query.polarity.toggle == Some(true) && self.roots.iter().any(|r| r == "enable")
    }
}

/// Extracted query concepts, verbatim code tokens, polarity, and kind affinity — parsed once
/// and shared by both the relaxed abstain gate and candidate ranking.
#[derive(Clone, Debug)]
pub(crate) struct QueryModel {
    pub(crate) verbatim_code_tokens: Vec<String>,
    pub(crate) concepts: Vec<QueryConcept>,
    pub(crate) polarity: QueryPolarity,
    pub(crate) requested_kind: Option<RequestedKind>,
    pub(crate) wants_test: bool,
}

impl QueryModel {
    pub(crate) fn from_query(q: &str) -> Self {
        let raw_tokens: Vec<&str> = split_lexical_tokens(q).collect();
        let verbatim_code_tokens: Vec<String> = raw_tokens
            .iter()
            .copied()
            .filter(|tok| is_code_shaped(tok))
            .map(str::to_owned)
            .collect();

        let wants_test = raw_tokens
            .iter()
            .flat_map(|t| ident_pieces(t))
            .any(|p| matches!(p.as_str(), "test" | "tests" | "testing"));

        let raw_norms: Vec<(&str, String)> = raw_tokens
            .iter()
            .map(|&t| (t, normalize_prose(t)))
            .filter(|(_, n)| !n.is_empty())
            .collect();

        // Extract requested kind affinity from code-meta words (first wins if multiple).
        let mut requested_kind = None;
        for (_, norm) in &raw_norms {
            if let Some(rk) = RequestedKind::from_meta_word(norm) {
                requested_kind = Some(rk);
                break;
            }
        }

        // Extract polarity qualifiers and explicit predicate phrases (`is closed`, `has key`, ...).
        let mut presence_pos = false;
        let mut presence_neg = false;
        let mut toggle_pos = false;
        let mut toggle_neg = false;
        let mut inclusion_pos = false;
        let mut inclusion_neg = false;
        let mut access_pos = false;
        let mut access_neg = false;
        let mut predicates: Vec<(String, String)> = Vec::new();
        let mut has_predicate_cue = false;

        for (i, (_, norm)) in raw_norms.iter().enumerate() {
            let prev = i.checked_sub(1).map(|j| raw_norms[j].1.as_str());
            let next = raw_norms.get(i + 1).map(|(_, n)| n.as_str());
            if norm == "with" {
                presence_pos = true;
            } else if is_negative_presence_word(norm) {
                presence_neg = true;
            }
            let roots = inflection_roots(norm);
            if roots.iter().any(|r| r == "enable") {
                toggle_pos = true;
            }
            if roots.iter().any(|r| r == "disable") {
                toggle_neg = true;
            }
            if roots.iter().any(|r| r == "include") {
                inclusion_pos = true;
            }
            if roots.iter().any(|r| r == "exclude") {
                inclusion_neg = true;
            }
            if roots.iter().any(|r| r == "allow") {
                access_pos = true;
            }
            if roots.iter().any(|r| r == "disallow" || r == "deny") {
                access_neg = true;
            }
            let wh_before = matches!(prev, Some("where" | "what" | "which" | "when" | "who"));
            if matches!(
                norm.as_str(),
                "are" | "was" | "were" | "has" | "have" | "can" | "whether" | "if" | "check"
            ) || (norm == "is" && !wh_before)
            {
                has_predicate_cue = true;
            }
            if matches!(norm.as_str(), "is" | "has" | "can")
                && !wh_before
                && let Some(nxt) = next
                && !is_stopword(nxt)
                && !is_code_meta_word(nxt)
            {
                let pair = (norm.clone(), nxt.to_owned());
                if !predicates.contains(&pair) {
                    predicates.push(pair);
                }
            }
        }

        let polarity = QueryPolarity {
            presence: match (presence_pos, presence_neg) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            },
            toggle: match (toggle_pos, toggle_neg) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            },
            inclusion: match (inclusion_pos, inclusion_neg) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            },
            access: match (access_pos, access_neg) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            },
            predicates,
            has_predicate_cue,
        };

        // Extract deduplicated content concepts (meta-words dropped unless every eligible token is meta).
        let eligible: Vec<(&str, &str)> = raw_norms
            .iter()
            .filter_map(|(raw, norm)| {
                let neg_pol = is_negative_presence_word(norm);
                if neg_pol || (raw.len() >= 3 && !is_stopword(norm)) {
                    Some((*raw, norm.as_str()))
                } else {
                    None
                }
            })
            .collect();

        let non_meta: Vec<&str> = eligible
            .iter()
            .filter(|(_, norm)| !is_code_meta_word(norm))
            .map(|(_, norm)| *norm)
            .collect();

        let chosen_norms: Vec<&str> = if non_meta.is_empty() {
            // If all eligible tokens were meta words (e.g. "find function"), keep them as concepts
            // and do not apply meta-kind bias.
            requested_kind = None;
            eligible.iter().map(|(_, norm)| *norm).collect()
        } else {
            non_meta
        };

        let mut concepts: Vec<QueryConcept> = Vec::new();
        for norm in chosen_norms {
            let roots = inflection_roots(norm);
            if let Some(existing) = concepts
                .iter_mut()
                .find(|c| c.roots.iter().any(|r| roots.contains(r)))
            {
                if !existing.norms.iter().any(|n| n == norm) {
                    existing.norms.push(norm.to_owned());
                }
                for r in roots {
                    if !existing.roots.contains(&r) {
                        existing.roots.push(r);
                    }
                }
            } else {
                concepts.push(QueryConcept {
                    norms: vec![norm.to_owned()],
                    roots,
                    is_polarity_action: false,
                });
            }
        }

        for c in &mut concepts {
            c.is_polarity_action = (polarity.toggle == Some(true)
                && c.roots.iter().any(|r| r == "enable"))
                || (polarity.toggle == Some(false) && c.roots.iter().any(|r| r == "disable"));
        }

        Self {
            verbatim_code_tokens,
            concepts,
            polarity,
            requested_kind,
            wants_test,
        }
    }

    /// Fast superset check on a normalized symbol name before full candidate evaluation.
    pub(crate) fn name_might_match(&self, norm_name: &str) -> bool {
        self.concepts.iter().any(|c| {
            c.roots.iter().any(|r| {
                if norm_name.contains(r.as_str()) {
                    return true;
                }
                if (r.ends_with('e') || r.ends_with('y')) && r.len() >= 4 {
                    return norm_name.contains(&r[..r.len() - 1]);
                }
                false
            })
        })
    }
}

/// Source tier of evidence for a query concept within a candidate symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum EvidenceTier {
    /// Symbol name, owner scope, or masked signature.
    IdentSig = 0,
    /// Masked executable body code (or matched arithmetic operator for numeric operands).
    ExecCode = 1,
    /// Docstrings, comments, or string literals (tie-breaking only; never qualifies).
    DocComment = 2,
    /// File path stem/segments (tie-breaking only; never qualifies).
    Path = 3,
    /// No evidence for this concept.
    None = 4,
}

impl EvidenceTier {
    pub(crate) fn is_code_backed(self) -> bool {
        matches!(self, Self::IdentSig | Self::ExecCode)
    }
}

/// Candidate fields needed by the shared evidence evaluator.
pub(crate) struct CandidateInput<'a> {
    pub(crate) id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) path: &'a str,
    pub(crate) sig: &'a str,
    pub(crate) body: &'a str,
}

/// Word/root index extracted from one text channel of a candidate.
#[derive(Default)]
struct ChannelWords {
    exact: HashSet<String>,
    roots: HashSet<String>,
}

impl ChannelWords {
    fn add_text(&mut self, text: &str) {
        self.add_text_excluding_tokens(text, &HashSet::new());
    }

    fn add_text_excluding_tokens(&mut self, text: &str, excluded: &HashSet<&str>) {
        for tok in split_lexical_tokens(text) {
            if excluded.contains(tok) {
                continue;
            }
            let norm = normalize_prose(tok);
            self.add_norm(&norm);
            for seg in tok.split('_') {
                if !seg.is_empty() {
                    let seg_norm = normalize_prose(seg);
                    self.add_norm(&seg_norm);
                }
            }
            for piece in ident_pieces(tok) {
                self.add_norm(&piece);
            }
        }
    }

    fn add_norm(&mut self, norm: &str) {
        if norm.is_empty() {
            return;
        }
        self.exact.insert(norm.to_owned());
        for r in inflection_roots(norm) {
            self.roots.insert(r);
        }
    }

    fn matches(&self, concept: &QueryConcept) -> bool {
        concept.roots.iter().any(|r| self.roots.contains(r))
    }
}

fn extract_non_code(raw: &str, masked: &str) -> String {
    let rb = raw.as_bytes();
    let mb = masked.as_bytes();
    let len = rb.len().min(mb.len());
    let mut out = vec![b' '; len];
    for i in 0..len {
        if rb[i] != mb[i] {
            out[i] = rb[i];
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn body_has_arith_op(body_code: &str, op: u8) -> bool {
    let bytes = body_code.as_bytes();
    bytes.iter().enumerate().any(|(i, &b)| {
        if b != op {
            return false;
        }
        let prev = i.checked_sub(1).map(|j| bytes[j]);
        let next = bytes.get(i + 1).copied();
        match op {
            b'-' => next != Some(b'>') && prev != Some(b'-') && next != Some(b'-'),
            b'+' => prev != Some(b'+') && next != Some(b'+'),
            _ => true,
        }
    })
}

fn has_matched_arith_op(matched_ident_roots: &HashSet<String>, body_code: &str) -> bool {
    let has = |words: &[&str], op: u8| {
        words.iter().any(|w| matched_ident_roots.contains(*w)) && body_has_arith_op(body_code, op)
    };
    has(&["add", "sum", "plus"], b'+')
        || has(&["sub", "subtract", "minus"], b'-')
        || has(&["mul", "multiply", "product"], b'*')
        || has(&["div", "divide", "quotient"], b'/')
        || has(&["mod", "modulo", "remainder"], b'%')
}

/// Generic numeric operand concepts implied by a binary arithmetic operator (`+`, `-`, `*`, `/`, `%`).
/// Domain objects such as `user`, `invoice`, or `payroll` are never in this set.
fn is_numeric_operand_concept(concept: &QueryConcept) -> bool {
    concept.roots.iter().any(|r| {
        matches!(
            r.as_str(),
            "number"
                | "operand"
                | "factor"
                | "value"
                | "integer"
                | "int"
                | "float"
                | "digit"
                | "numeric"
                | "num"
        )
    })
}

fn is_negative_toggle_name_piece(p: &str) -> bool {
    matches!(
        p,
        "no" | "without" | "non" | "unset" | "clear" | "remove" | "off" | "disable" | "suppress"
    )
}

fn is_clearing_method(m: &str) -> bool {
    matches!(
        m,
        "take" | "clear" | "disable" | "unset" | "remove" | "reset" | "off"
    )
}

fn is_enabling_method(m: &str) -> bool {
    matches!(m, "enable" | "on")
}

fn text_matches_roots(text: &str, roots: &HashSet<String>) -> bool {
    for tok in split_lexical_tokens(text) {
        for piece in ident_pieces(tok) {
            if inflection_roots(&piece).iter().any(|r| roots.contains(r)) {
                return true;
            }
        }
    }
    false
}

/// Detect executable mutations in masked `body_code` that disable/clear (`want_pos == false`,
/// e.g. `self.budget = None`, `self.cache = false`, `self.budget.take()`, `self.cache.clear()`,
/// `del self.cache`) or enable (`want_pos == true`, e.g. `self.cache = true`, `self.cache.enable()`)
/// a field or variable matching one of `target_roots`.
fn body_has_toggle_mutation(
    body_code: &str,
    target_roots: &HashSet<String>,
    want_pos: bool,
) -> bool {
    if target_roots.is_empty() {
        return false;
    }
    for raw_seg in body_code.split(['\n', ';', '{', '}']) {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            continue;
        }
        // 1. Python `del <target>`
        if !want_pos
            && let Some(rest) = seg
                .strip_prefix("del ")
                .or_else(|| seg.strip_prefix("del\t"))
            && text_matches_roots(rest.trim(), target_roots)
        {
            return true;
        }
        // 2. Clearing or enabling method call `<receiver>.<method>(...)`
        let bytes = seg.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b != b'.' {
                continue;
            }
            let after_dot = seg[idx + 1..].trim_start();
            let meth_len = after_dot
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            if meth_len == 0 {
                continue;
            }
            let meth = &after_dot[..meth_len];
            let meth_matches = if want_pos {
                is_enabling_method(meth)
            } else {
                is_clearing_method(meth)
            };
            if !meth_matches {
                continue;
            }
            if !after_dot[meth_len..].trim_start().starts_with('(') {
                continue;
            }
            // Walk back over the receiver expression immediately preceding `.`.
            let before = seg[..idx].trim_end();
            let recv_start = before
                .rfind(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                .map_or(0, |p| p + 1);
            let receiver = &before[recv_start..];
            if text_matches_roots(receiver, target_roots) {
                return true;
            }
        }
        // 3. Mutating assignment `<lhs> = <None|false|False|null|true|True>` (excluding
        //    declarations/bindings like `let budget = None` and control-flow `if let`).
        let first_word = split_lexical_tokens(seg).next().unwrap_or("");
        if matches!(
            first_word,
            "let" | "const" | "static" | "fn" | "def" | "if" | "while" | "for" | "match" | "return"
        ) {
            continue;
        }
        for (i, &b) in bytes.iter().enumerate() {
            if b != b'=' {
                continue;
            }
            let prev = i.checked_sub(1).map(|j| bytes[j]);
            let next = bytes.get(i + 1).copied();
            if matches!(
                prev,
                Some(
                    b'=' | b'!'
                        | b'<'
                        | b'>'
                        | b'+'
                        | b'-'
                        | b'*'
                        | b'/'
                        | b'%'
                        | b'&'
                        | b'|'
                        | b'^'
                )
            ) || matches!(next, Some(b'=' | b'>'))
            {
                continue;
            }
            let lhs = seg[..i].trim();
            let rhs = seg[i + 1..].trim_start();
            if lhs.is_empty() || rhs.is_empty() || !text_matches_roots(lhs, target_roots) {
                continue;
            }
            let tok_len = rhs
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b':')
                .count();
            if tok_len == 0 {
                continue;
            }
            let tok = &rhs[..tok_len];
            let tail = rhs[tok_len..].trim_start();
            if tail.starts_with('(') || tail.starts_with('.') {
                continue;
            }
            let leaf = tok.rsplit("::").next().unwrap_or(tok);
            let rhs_matches = if want_pos {
                matches!(leaf, "true" | "True")
            } else {
                matches!(leaf, "None" | "false" | "False" | "null")
            };
            if rhs_matches {
                return true;
            }
        }
    }
    false
}

/// Check whether a candidate asserts the opposite polarity of any query qualifier, in either
/// direction (`with`/`without`, `enable`/`disable`, `include`/`exclude`, `allow`/`disallow|deny`,
/// and `is_<state>` vs `<action>`).
fn has_opposite_polarity(
    query: &QueryModel,
    cand_kind: &str,
    name_pieces: &[String],
    body_code: &str,
) -> bool {
    let pol = &query.polarity;

    let name_roots: HashSet<String> = name_pieces
        .iter()
        .flat_map(|p| inflection_roots(p))
        .collect();

    // Compound-identifier pieces from executable body code (excludes bare Python `with` / `not` keywords).
    let mut body_compound_pieces: HashSet<String> = HashSet::new();
    let mut body_roots: HashSet<String> = HashSet::new();
    for tok in split_lexical_tokens(body_code) {
        let pieces = ident_pieces(tok);
        if pieces.len() >= 2 {
            for p in &pieces {
                body_compound_pieces.insert(p.clone());
            }
        }
        for p in pieces {
            for r in inflection_roots(&p) {
                body_roots.insert(r);
            }
        }
    }

    // 1. Presence (`with` vs `without`/`no`/`non`/`not`/`exclude`/`excluding`).
    if let Some(want_pos) = pol.presence {
        let name_pos = name_pieces.iter().any(|p| p == "with");
        let name_neg = name_pieces.iter().any(|p| {
            matches!(
                p.as_str(),
                "without" | "no" | "non" | "not" | "exclude" | "excluding"
            )
        });
        if want_pos && name_neg && !name_pos {
            return true;
        }
        if !want_pos && name_pos && !name_neg {
            return true;
        }
        if !name_pos && !name_neg {
            let code_pos = body_compound_pieces.contains("with");
            let code_neg = body_roots.contains("without") || body_roots.contains("exclude");
            if want_pos && code_neg && !code_pos {
                return true;
            }
            if !want_pos && code_pos && !code_neg {
                return true;
            }
        }
    }

    // 2. Toggle (`enable` vs `disable`), Inclusion (`include` vs `exclude`), Access (`allow` vs `disallow`/`deny`).
    let check_pair = |want: Option<bool>, pos: &[&str], neg: &[&str]| -> bool {
        let Some(want_pos) = want else {
            return false;
        };
        let n_pos = pos.iter().any(|w| name_roots.contains(*w));
        let n_neg = neg.iter().any(|w| name_roots.contains(*w));
        if want_pos && n_neg && !n_pos {
            return true;
        }
        if !want_pos && n_pos && !n_neg {
            return true;
        }
        if !n_pos && !n_neg {
            let b_pos = pos.iter().any(|w| body_roots.contains(*w));
            let b_neg = neg.iter().any(|w| body_roots.contains(*w));
            if want_pos && b_neg && !b_pos {
                return true;
            }
            if !want_pos && b_pos && !b_neg {
                return true;
            }
        }
        false
    };
    if check_pair(pol.toggle, &["enable"], &["disable"])
        || check_pair(pol.inclusion, &["include"], &["exclude"])
        || check_pair(pol.access, &["allow"], &["disallow", "deny"])
    {
        return true;
    }

    // 3. State predicate vs mutating action (`is_closed` vs `close`), checked both directions.
    let is_callable = matches!(cand_kind, "function" | "method");
    if is_callable {
        // Direction A: query explicitly asks for state predicate `is <W>` / `has <W>` / `can <W>`,
        // but candidate is a callable matching `<W>`'s root without a predicate prefix (`is`/`has`/`can`/`check`/`get`).
        for (pred_prefix, pred_word) in &pol.predicates {
            let pred_roots = inflection_roots(pred_word);
            let name_matches_word = pred_roots.iter().any(|r| name_roots.contains(r));
            let has_pred_prefix = name_pieces.iter().any(|p| {
                p == pred_prefix || matches!(p.as_str(), "is" | "has" | "can" | "check" | "get")
            });
            if name_matches_word && !has_pred_prefix {
                return true;
            }
        }

        // Direction B: query asks for an action (no predicate cue), but candidate is a `is_<state>`
        // predicate whose `<state>` matches a query concept (as a past-participle inflection like
        // `closed` vs `close`, or as a 2-piece `is_<action>` matching the leading query concept).
        if !pol.has_predicate_cue
            && name_pieces.first().is_some_and(|p| p == "is")
            && let Some(rest) = name_pieces.get(1)
        {
            let rest_roots = inflection_roots(rest);
            for (idx, c) in query.concepts.iter().enumerate() {
                if c.roots.iter().any(|r| rest_roots.contains(r)) {
                    let inflected_mismatch = !c.norms.iter().any(|n| n == rest);
                    let leading_action_pred = idx == 0 && name_pieces.len() == 2;
                    if inflected_mismatch || leading_action_pred {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Consistent prefix match between an unmatched query concept and an unmatched candidate
/// identifier/signature piece (minimum 4 characters, e.g. `coord` <-> `coordinate`).
fn is_consistent_prefix(a: &str, b: &str) -> bool {
    let min_chars = a.chars().count().min(b.chars().count());
    min_chars >= 4 && (a.starts_with(b) || b.starts_with(a))
}

/// Strip Python `# ...` comments outside string literals and split into logical top-level
/// statements (respecting `()`, `[]`, `{}` nesting and string literals), filtering out empty
/// statements and standalone docstring literals.
fn python_body_statements(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut stmts = Vec::new();
    let mut cur = String::new();
    let mut depth: usize = 0;
    let mut i = 0;

    while i < n {
        let b = bytes[i];
        // Triple-quoted string literal
        if i + 2 < n && (&bytes[i..i + 3] == b"\"\"\"" || &bytes[i..i + 3] == b"'''") {
            let quote = &bytes[i..i + 3];
            cur.push_str(std::str::from_utf8(quote).unwrap_or(""));
            i += 3;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    let ch_len = body[i + 1..].chars().next().map_or(1, char::len_utf8);
                    cur.push_str(&body[i..i + 1 + ch_len]);
                    i += 1 + ch_len;
                } else if i + 2 < n && &bytes[i..i + 3] == quote {
                    cur.push_str(std::str::from_utf8(quote).unwrap_or(""));
                    i += 3;
                    break;
                } else {
                    let ch = body[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        // Single-line string literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            cur.push(b as char);
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    let ch_len = body[i + 1..].chars().next().map_or(1, char::len_utf8);
                    cur.push_str(&body[i..i + 1 + ch_len]);
                    i += 1 + ch_len;
                } else if bytes[i] == quote {
                    cur.push(quote as char);
                    i += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    break;
                } else {
                    let ch = body[i..].chars().next().unwrap();
                    cur.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        // Line comment
        if b == b'#' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => {
                depth += 1;
                cur.push(b as char);
                i += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                cur.push(b as char);
                i += 1;
            }
            b'\n' | b';' if depth == 0 => {
                let trimmed = cur.trim();
                if !trimmed.is_empty() && !is_standalone_py_string(trimmed) {
                    stmts.push(trimmed.to_owned());
                }
                cur.clear();
                i += 1;
            }
            b'\n' => {
                cur.push(' ');
                i += 1;
            }
            _ => {
                let ch = body[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() && !is_standalone_py_string(trimmed) {
        stmts.push(trimmed.to_owned());
    }
    stmts
}

fn is_standalone_py_string(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len()
        && matches!(
            bytes[i],
            b'r' | b'R' | b'u' | b'U' | b'f' | b'F' | b'b' | b'B'
        )
    {
        i += 1;
    }
    let rest = &bytes[i..];
    if rest.len() >= 6 && (&rest[..3] == b"\"\"\"" || &rest[..3] == b"'''") {
        let quote = &rest[..3];
        let mut j = 3;
        while j < rest.len() {
            if rest[j] == b'\\' && j + 1 < rest.len() {
                j += 2;
            } else if j + 2 < rest.len() && &rest[j..j + 3] == quote {
                return j + 3 == rest.len();
            } else {
                j += 1;
            }
        }
        return false;
    }
    if rest.len() >= 2 && (rest[0] == b'"' || rest[0] == b'\'') {
        let quote = rest[0];
        let mut j = 1;
        while j < rest.len() {
            if rest[j] == b'\\' && j + 1 < rest.len() {
                j += 2;
            } else if rest[j] == quote {
                return j + 1 == rest.len();
            } else {
                j += 1;
            }
        }
        return false;
    }
    false
}

/// True when `stmt` is a sole `raise NotImplementedError` / `raise NotImplemented` statement,
/// with any arguments (`(...)`) and any exception chaining (`from ...`).
fn is_sole_py_not_implemented_raise(stmt: &str) -> bool {
    let Some(after_raise) = stmt.strip_prefix("raise") else {
        return false;
    };
    if !after_raise.starts_with(char::is_whitespace) {
        return false;
    }
    let rest = after_raise.trim_start();
    let Some(mut after_exc) = rest
        .strip_prefix("NotImplementedError")
        .or_else(|| rest.strip_prefix("NotImplemented"))
    else {
        return false;
    };
    if after_exc
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return false;
    }
    after_exc = after_exc.trim_start();
    // Optional call arguments `(...)` with balanced parens and string awareness.
    if after_exc.starts_with('(') {
        let b = after_exc.as_bytes();
        let mut depth = 0usize;
        let mut i = 0;
        let mut in_quote: Option<u8> = None;
        while i < b.len() {
            if let Some(q) = in_quote {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }
            match b[i] {
                b'"' | b'\'' => {
                    in_quote = Some(b[i]);
                    i += 1;
                }
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        after_exc = &after_exc[i..];
                        break;
                    }
                }
                _ => i += 1,
            }
        }
        if depth != 0 {
            return false;
        }
    }
    after_exc = after_exc.trim_start();
    if after_exc.is_empty() {
        return true;
    }
    // Optional exception chaining `from <expr>`
    after_exc
        .strip_prefix("from")
        .is_some_and(|tail| tail.starts_with(char::is_whitespace) && !tail.trim().is_empty())
}

/// Strip Rust `//` and nested `/* ... */` comments while preserving string and char literals.
fn strip_rust_comments_keep_literals(body: &str) -> String {
    let b = body.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        // Line comment
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Rust raw string literal `r"..."`, `r#"..."#`, `br#"..."#`
        if (b[i] == b'r' || (b[i] == b'b' && i + 1 < n && b[i + 1] == b'r'))
            && i.checked_sub(1)
                .is_none_or(|p| !b[p].is_ascii_alphanumeric() && b[p] != b'_')
        {
            let start = i;
            let mut j = if b[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < n && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && b[j] == b'"' {
                j += 1;
                while j < n {
                    if b[j] == b'"'
                        && j + 1 + hashes <= n
                        && b[j + 1..j + 1 + hashes].iter().all(|&h| h == b'#')
                    {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                out.push_str(&body[start..j]);
                i = j;
                continue;
            }
        }
        // Normal double-quoted string literal
        if b[i] == b'"' {
            out.push('"');
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    let ch_len = body[i + 1..].chars().next().map_or(1, char::len_utf8);
                    out.push_str(&body[i..i + 1 + ch_len]);
                    i += 1 + ch_len;
                } else if b[i] == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                } else {
                    let ch = body[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            continue;
        }
        let ch = body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sole_rust_placeholder_macro(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("todo!")
        .or_else(|| s.strip_prefix("unimplemented!"))
        .or_else(|| s.strip_prefix("panic!"))
    else {
        return false;
    };
    let rest = rest.trim_start();
    let Some((open, close)) = rest.as_bytes().first().and_then(|&c| match c {
        b'(' => Some((b'(', b')')),
        b'[' => Some((b'[', b']')),
        b'{' => Some((b'{', b'}')),
        _ => None,
    }) else {
        return false;
    };
    let b = rest.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0;
    while i < b.len() {
        if in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            in_str = true;
            i += 1;
        } else if b[i] == open {
            depth += 1;
            i += 1;
        } else if b[i] == close {
            depth -= 1;
            i += 1;
            if depth == 0 {
                return rest[i..].trim().is_empty();
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Whether a callable's body is an empty or unimplemented stub.
///
/// Stubs: `pass`, `...`, empty / docstring-only / comment-or-TODO-only bodies, bare `return`,
/// `return None`, sole `raise NotImplementedError` / `NotImplemented` (any args, any chaining),
/// and Rust `{}` / comment-only / `todo!(...)` / `unimplemented!(...)` / `panic!(...)`.
///
/// Literal returns (`return "us-east-1"`, `return 0`, `"us-east-1"`) are NOT stubs.
/// Non-callable types (`class`, `struct`, `trait`, `type`, `module`) are NOT stubs.
pub(crate) fn is_stub_callable(kind: &str, path: &str, body: &str) -> bool {
    if !matches!(kind, "function" | "method") {
        return false;
    }
    if path.ends_with(".py") {
        let stmts = python_body_statements(body);
        if stmts.is_empty() {
            return true;
        }
        if stmts.len() > 1 {
            return false;
        }
        let s = stmts[0].as_str();
        matches!(s, "pass" | "..." | "return" | "return None")
            || is_sole_py_not_implemented_raise(s)
    } else {
        let stripped = strip_rust_comments_keep_literals(body);
        let mut s = stripped.trim();
        if let Some(inner) = s.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            s = inner.trim();
        }
        let s = s.strip_suffix(';').map_or(s, str::trim);
        s.is_empty() || is_sole_rust_placeholder_macro(s)
    }
}

/// Per-candidate evaluation produced by the shared evidence model.
#[derive(Clone, Debug)]
pub(crate) struct CandidateEvidence {
    #[allow(dead_code)]
    pub(crate) tiers: Vec<EvidenceTier>,
    pub(crate) code_cov: usize,
    pub(crate) ident_sig_cov: usize,
    pub(crate) name_cov: usize,
    pub(crate) exec_only_cov: usize,
    pub(crate) doc_cov: usize,
    pub(crate) path_cov: usize,
    pub(crate) exact_name_word_cov: usize,
    pub(crate) prefix_unmatched_cov: usize,
    pub(crate) exact_predicate_match: bool,
    pub(crate) kind_mismatch: u8,
    pub(crate) extra_name_pieces: usize,
    pub(crate) strong_name: bool,
    pub(crate) is_callable: bool,
    pub(crate) is_stub: bool,
    pub(crate) opposite_polarity: bool,
    pub(crate) missing_polarity_action: bool,
    pub(crate) verbatim_code_hit: bool,
}

impl CandidateEvidence {
    /// Whether this candidate qualifies as a relaxed answer under the shared evidence model.
    ///
    /// Only `IdentSig` and `ExecCode` evidence count; `DocComment` and `Path` never qualify a
    /// candidate. Opposite-polarity candidates and hits lacking code-backed evidence for an
    /// explicit requested polarity action are disqualified.
    pub(crate) fn qualifies_relaxed(&self, query: &QueryModel) -> bool {
        if self.opposite_polarity {
            return false;
        }
        if self.verbatim_code_hit {
            return true;
        }
        if self.missing_polarity_action {
            return false;
        }
        let n = query.concepts.len();
        if n == 0 || self.code_cov == 0 {
            return false;
        }
        let kind_ok = query.requested_kind.is_some() && self.kind_mismatch < 2;
        if self.code_cov * 2 > n && (self.is_callable || kind_ok || self.code_cov == n) {
            return true;
        }
        if self.is_callable
            && self.strong_name
            && self.code_cov * 2 >= n
            && (self.name_cov >= 2 || (self.name_cov >= 1 && self.exec_only_cov >= 1))
        {
            return true;
        }
        false
    }

    /// Deterministic ranking key for ordering candidates that already qualify (smaller is better).
    pub(crate) fn rank_key(
        &self,
        penalize_test: bool,
        not_existing: bool,
        id: String,
    ) -> CandidateRankKey {
        CandidateRankKey {
            penalize_test,
            is_stub: self.is_stub,
            code_cov: self.code_cov,
            ident_sig_cov: self.ident_sig_cov,
            name_cov: self.name_cov,
            kind_mismatch: self.kind_mismatch,
            exact_predicate_match: self.exact_predicate_match,
            prefix_unmatched_cov: self.prefix_unmatched_cov,
            exact_name_word_cov: self.exact_name_word_cov,
            extra_name_pieces: self.extra_name_pieces,
            doc_cov: self.doc_cov,
            path_cov: self.path_cov,
            not_existing,
            id,
        }
    }
}

/// Ordered tie-breaking key for qualified candidates:
/// production > substantive > code coverage > identifier/signature > name coverage >
/// requested kind > exact predicate wording > consistent unmatched prefix > exact word >
/// fewer extra name pieces > docstring/comment corroboration > path corroboration >
/// existing FTS evidence > lexical symbol ID last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CandidateRankKey {
    pub(crate) penalize_test: bool,
    pub(crate) is_stub: bool,
    pub(crate) code_cov: usize,
    pub(crate) ident_sig_cov: usize,
    pub(crate) name_cov: usize,
    pub(crate) kind_mismatch: u8,
    pub(crate) exact_predicate_match: bool,
    pub(crate) prefix_unmatched_cov: usize,
    pub(crate) exact_name_word_cov: usize,
    pub(crate) extra_name_pieces: usize,
    pub(crate) doc_cov: usize,
    pub(crate) path_cov: usize,
    pub(crate) not_existing: bool,
    pub(crate) id: String,
}

impl Ord for CandidateRankKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.penalize_test
            .cmp(&other.penalize_test)
            .then(self.is_stub.cmp(&other.is_stub))
            .then(other.code_cov.cmp(&self.code_cov))
            .then(other.ident_sig_cov.cmp(&self.ident_sig_cov))
            .then(other.name_cov.cmp(&self.name_cov))
            .then(self.kind_mismatch.cmp(&other.kind_mismatch))
            .then(other.exact_predicate_match.cmp(&self.exact_predicate_match))
            .then(other.prefix_unmatched_cov.cmp(&self.prefix_unmatched_cov))
            .then(other.exact_name_word_cov.cmp(&self.exact_name_word_cov))
            .then(self.extra_name_pieces.cmp(&other.extra_name_pieces))
            .then(other.doc_cov.cmp(&self.doc_cov))
            .then(other.path_cov.cmp(&self.path_cov))
            .then(self.not_existing.cmp(&other.not_existing))
            .then(self.id.cmp(&other.id))
    }
}

impl PartialOrd for CandidateRankKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Standalone lexical tokens appearing in a candidate's masked executable body.
pub(crate) fn executable_body_tokens(path: &str, body: &str) -> HashSet<String> {
    if body.is_empty() {
        return HashSet::new();
    }
    let is_python = path.ends_with(".py");
    let lines: Vec<&str> = body.lines().collect();
    let body_code = crate::foil::mask_non_code_per_line(&lines, is_python).join("\n");
    split_lexical_tokens(&body_code)
        .map(str::to_owned)
        .collect()
}

/// Evaluate a candidate symbol against the extracted `QueryModel`.
pub(crate) fn evaluate_candidate(
    query: &QueryModel,
    cand: &CandidateInput<'_>,
) -> CandidateEvidence {
    evaluate_candidate_excluding_callees(query, cand, &HashSet::new())
}

/// Evaluate a candidate symbol after discounting `ExecCode` tokens supplied solely by
/// calling or referencing stronger matching definitions (`excluded_callees`).
///
/// Only the executable body word channel omits tokens in `excluded_callees`; the candidate's
/// own `IdentSig`, `DocComment`, and `Path` channels stay unchanged.
pub(crate) fn evaluate_candidate_excluding_callees(
    query: &QueryModel,
    cand: &CandidateInput<'_>,
    excluded_callees: &HashSet<&str>,
) -> CandidateEvidence {
    let is_python = cand.path.ends_with(".py");
    let owner_scope = cand
        .id
        .split_once(':')
        .and_then(|(_, scope)| scope.rsplit_once("::").map(|(owner, _)| owner))
        .unwrap_or("");

    let sig_trimmed = cand.sig.trim();
    let sig_stripped = crate::marain::strip_docstrings_from_signature(sig_trimmed);
    let sig_doc = if sig_trimmed.len() > sig_stripped.len() {
        &sig_trimmed[..sig_trimmed.len() - sig_stripped.len()]
    } else {
        ""
    };
    let sig_lines: Vec<&str> = sig_stripped.lines().collect();
    let sig_joined = sig_lines.join("\n");
    let sig_code = crate::foil::mask_non_code_per_line(&sig_lines, is_python).join("\n");
    let sig_non_code = extract_non_code(&sig_joined, &sig_code);

    let body_lines: Vec<&str> = cand.body.lines().collect();
    let body_joined = body_lines.join("\n");
    let body_code = crate::foil::mask_non_code_per_line(&body_lines, is_python).join("\n");
    let body_non_code = extract_non_code(&body_joined, &body_code);

    // 1. Standalone, case-preserving verbatim code-token escape (IdentSig + ExecCode only).
    let mut exact_code_idents: HashSet<&str> = HashSet::new();
    for text in [
        cand.name,
        owner_scope,
        sig_code.as_str(),
        body_code.as_str(),
    ] {
        for tok in split_lexical_tokens(text) {
            exact_code_idents.insert(tok);
        }
    }
    let verbatim_code_hit = query
        .verbatim_code_tokens
        .iter()
        .any(|tok| exact_code_idents.contains(tok.as_str()));

    // 2. Build tiered candidate channels.
    let name_pieces: Vec<String> = ident_pieces(cand.name)
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let mut name_ch = ChannelWords::default();
    name_ch.add_text(cand.name);

    let mut ident_sig_ch = ChannelWords::default();
    ident_sig_ch.add_text(cand.name);
    ident_sig_ch.add_text(owner_scope);
    ident_sig_ch.add_text(&sig_code);

    let mut exec_ch = ChannelWords::default();
    exec_ch.add_text_excluding_tokens(&body_code, excluded_callees);

    let mut doc_ch = ChannelWords::default();
    doc_ch.add_text(sig_doc);
    doc_ch.add_text(&sig_non_code);
    doc_ch.add_text(&body_non_code);

    let mut path_ch = ChannelWords::default();
    for seg in cand.path.split('/') {
        let stem = seg.split('.').next().unwrap_or(seg);
        path_ch.add_text(stem);
    }

    // Check arithmetic operator support (only when an arithmetic action matched in IdentSig
    // and its corresponding binary operator appears in executable body code).
    let mut matched_ident_roots: HashSet<String> = HashSet::new();
    for c in &query.concepts {
        if ident_sig_ch.matches(c) {
            for r in &c.roots {
                if ident_sig_ch.roots.contains(r) {
                    matched_ident_roots.insert(r.clone());
                }
            }
        }
    }
    let arith_op_supported = has_matched_arith_op(&matched_ident_roots, &body_code);

    // Check code-backed toggle evidence (setter name like `no_<target>` or executable mutation
    // like `self.<target> = None` / `false` / `.clear()` / `.take()`).
    let target_roots: HashSet<String> = query
        .concepts
        .iter()
        .filter(|c| !c.is_polarity_action)
        .flat_map(|c| c.roots.iter().cloned())
        .collect();
    let has_target_in_name = query
        .concepts
        .iter()
        .any(|c| !c.is_polarity_action && name_ch.matches(c));
    let name_neg_toggle = query.polarity.toggle == Some(false)
        && has_target_in_name
        && name_pieces.iter().any(|p| is_negative_toggle_name_piece(p));
    let body_neg_toggle = query.polarity.toggle == Some(false)
        && body_has_toggle_mutation(&body_code, &target_roots, false);
    let body_pos_toggle = query.polarity.toggle == Some(true)
        && body_has_toggle_mutation(&body_code, &target_roots, true);

    // 3. Record per-concept evidence tier and channel counts.
    let mut tiers = Vec::with_capacity(query.concepts.len());
    let mut code_cov = 0usize;
    let mut ident_sig_cov = 0usize;
    let mut name_cov = 0usize;
    let mut exec_only_cov = 0usize;
    let mut doc_cov = 0usize;
    let mut path_cov = 0usize;
    let mut exact_name_word_cov = 0usize;

    for c in &query.concepts {
        let neg_toggle_name = c.is_negative_toggle(query) && name_neg_toggle;
        let neg_toggle_exec = c.is_negative_toggle(query) && body_neg_toggle;
        let pos_toggle_exec = c.is_positive_toggle(query) && body_pos_toggle;
        let in_name = name_ch.matches(c) || neg_toggle_name;
        let in_ident_sig = ident_sig_ch.matches(c) || neg_toggle_name;
        let in_exec = exec_ch.matches(c)
            || (arith_op_supported && is_numeric_operand_concept(c))
            || neg_toggle_exec
            || pos_toggle_exec;
        let in_doc = doc_ch.matches(c);
        let in_path = path_ch.matches(c);

        let tier = if in_ident_sig {
            EvidenceTier::IdentSig
        } else if in_exec {
            EvidenceTier::ExecCode
        } else if in_doc {
            EvidenceTier::DocComment
        } else if in_path {
            EvidenceTier::Path
        } else {
            EvidenceTier::None
        };
        tiers.push(tier);

        if in_name {
            name_cov += 1;
            if c.norms.iter().any(|n| name_ch.exact.contains(n)) {
                exact_name_word_cov += 1;
            }
        }
        if tier == EvidenceTier::IdentSig {
            ident_sig_cov += 1;
        }
        if tier == EvidenceTier::ExecCode {
            exec_only_cov += 1;
        }
        if tier.is_code_backed() {
            code_cov += 1;
        }
        if in_doc {
            doc_cov += 1;
        }
        if in_path {
            path_cov += 1;
        }
    }

    // 4. Exact predicate wording match (`is_closed` for `"is closed"`).
    let exact_predicate_match = query.polarity.predicates.iter().any(|(pref, word)| {
        name_pieces
            .windows(2)
            .any(|w| w[0] == *pref && w[1] == *word)
    });

    // 5. Consistent prefix match on unmatched concepts against unmatched IdentSig pieces.
    let mut unmatched_ident_pieces: Vec<String> = Vec::new();
    for piece in name_pieces.iter().cloned().chain(
        ident_pieces(owner_scope)
            .into_iter()
            .filter(|p| !p.is_empty()),
    ) {
        let p_roots = inflection_roots(&piece);
        let already_matched = query.concepts.iter().zip(&tiers).any(|(c, t)| {
            *t == EvidenceTier::IdentSig && c.roots.iter().any(|r| p_roots.contains(r))
        });
        if !already_matched && !unmatched_ident_pieces.contains(&piece) {
            unmatched_ident_pieces.push(piece);
        }
    }
    let mut prefix_unmatched_cov = 0usize;
    for (c, tier) in query.concepts.iter().zip(&tiers) {
        if tier.is_code_backed() {
            continue;
        }
        let has_prefix = c.roots.iter().any(|qr| {
            unmatched_ident_pieces.iter().any(|cp| {
                inflection_roots(cp)
                    .iter()
                    .any(|cr| is_consistent_prefix(qr, cr))
            })
        });
        if has_prefix {
            prefix_unmatched_cov += 1;
        }
    }

    // 6. Distinct name pieces & extra unrequested name pieces.
    let mut distinct_name_pieces: Vec<String> = Vec::new();
    for p in &name_pieces {
        let p_roots = inflection_roots(p);
        if !distinct_name_pieces.iter().any(|existing| {
            inflection_roots(existing)
                .iter()
                .any(|r| p_roots.contains(r))
        }) {
            distinct_name_pieces.push(p.clone());
        }
    }
    let matched_piece_count = distinct_name_pieces
        .iter()
        .filter(|p| {
            let p_roots = inflection_roots(p);
            let in_concept = query
                .concepts
                .iter()
                .any(|c| c.roots.iter().any(|r| p_roots.contains(r)));
            let in_pred_prefix = query
                .polarity
                .predicates
                .iter()
                .any(|(pref, _)| **p == *pref);
            let in_neg_toggle = name_neg_toggle && is_negative_toggle_name_piece(p);
            in_concept || in_pred_prefix || in_neg_toggle
        })
        .count();
    let name_piece_count = distinct_name_pieces.len();
    let extra_name_pieces = name_piece_count.saturating_sub(matched_piece_count);
    let strong_name = name_piece_count > 0 && name_cov * 2 > name_piece_count;

    let kind_mismatch = query
        .requested_kind
        .map_or(0, |rk| rk.mismatch_rank(cand.kind));
    let is_callable = matches!(cand.kind, "function" | "method");
    let is_stub = is_stub_callable(cand.kind, cand.path, cand.body);
    let opposite_polarity = has_opposite_polarity(query, cand.kind, &name_pieces, &body_code);
    let missing_polarity_action = query
        .concepts
        .iter()
        .zip(&tiers)
        .any(|(c, t)| c.is_polarity_action && !t.is_code_backed());

    CandidateEvidence {
        tiers,
        code_cov,
        ident_sig_cov,
        name_cov,
        exec_only_cov,
        doc_cov,
        path_cov,
        exact_name_word_cov,
        prefix_unmatched_cov,
        exact_predicate_match,
        kind_mismatch,
        extra_name_pieces,
        strong_name,
        is_callable,
        is_stub,
        opposite_polarity,
        missing_polarity_action,
        verbatim_code_hit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfd_normalizer_handles_stacked_accents_turkish_and_german() {
        assert_eq!(normalize_prose("café"), "cafe");
        assert_eq!(normalize_prose("cafe\u{0301}"), "cafe");
        assert_eq!(normalize_prose("tiếng"), "tieng");
        assert_eq!(normalize_prose("tie\u{0302}\u{0301}ng"), "tieng");
        assert_eq!(normalize_prose("résumer"), "resumer");
        assert_eq!(normalize_prose("re\u{0301}sumer"), "resumer");
        assert_eq!(normalize_prose("İSİM"), "isim");
        assert_ne!(normalize_prose("ısım"), "isim");
        assert_eq!(normalize_prose("straße"), "strasse");
        assert_eq!(normalize_prose("STRAẞE"), "strasse");
    }

    #[test]
    fn conservative_inflection_preserves_bare_roots() {
        let intersects = |a: &str, b: &str| {
            let ra = inflection_roots(a);
            let rb = inflection_roots(b);
            ra.iter().any(|x| rb.contains(x))
        };
        assert!(!intersects("rate", "rat"));
        assert!(!intersects("write", "writ"));
        assert!(intersects("parse", "parses"));
        assert!(intersects("parse", "parsed"));
        assert!(intersects("parse", "parsing"));
        assert!(intersects("file", "files"));
        assert!(intersects("flush", "flushes"));
        assert!(intersects("flushing", "flushes"));
        assert!(intersects("query", "queries"));
        assert!(intersects("wrap", "wrapped"));
    }

    #[test]
    fn stub_classifier_distinguishes_stubs_from_literal_returns() {
        // Python stubs
        for body in [
            "pass",
            "...",
            "\"\"\"Docstring only.\"\"\"",
            "# TODO implement later\n",
            "\"\"\"Doc.\"\"\"\n    pass",
            "return",
            "return None",
            "raise NotImplementedError",
            "raise NotImplementedError(\"Abstract API\") from None",
            "raise NotImplementedError(user)",
            "raise NotImplemented(\n    \"pending\",\n) from err",
        ] {
            assert!(
                is_stub_callable("function", "a.py", body),
                "expected stub for py body: {body:?}"
            );
        }
        // Python non-stubs (literal returns, other raises, multi-statement)
        for body in [
            "return \"us-east-1\"",
            "return 0",
            "return True",
            "return []",
            "raise ValueError(\"bad\")",
            "if x:\n    return x\nraise NotImplementedError(\"fallback\")",
        ] {
            assert!(
                !is_stub_callable("function", "a.py", body),
                "expected substantive for py body: {body:?}"
            );
        }
        // Rust stubs vs literal returns
        for body in [
            "{}",
            "{ // TODO\n }",
            "{ todo!(\"later\"); }",
            "{ unimplemented!() }",
            "",
        ] {
            assert!(
                is_stub_callable("function", "a.rs", body),
                "expected stub for rs body: {body:?}"
            );
        }
        for body in [
            "{ \"us-east-1\" }",
            "{ r#\"http://example.com\"# }",
            "{ 1 }",
            "{ if x { todo!() } else { 1 } }",
        ] {
            assert!(
                !is_stub_callable("function", "a.rs", body),
                "expected substantive for rs body: {body:?}"
            );
        }
        // Non-callables are not stubs
        assert!(!is_stub_callable("class", "a.py", "pass"));
        assert!(!is_stub_callable("struct", "a.rs", ""));
    }

    #[test]
    fn rust_signature_masking_preserves_fields_and_lifetimes_without_comment_credit() {
        let q = QueryModel::from_query("current number of threads");
        let cand = CandidateInput {
            id: "lib.rs:PoolBuilder",
            name: "PoolBuilder",
            kind: "struct",
            path: "lib.rs",
            sig: "pub struct PoolBuilder<'a> {\n    /// The number of threads.\n    num_threads: usize,\n    current: &'a str,\n}",
            body: "",
        };
        let ev = evaluate_candidate(&q, &cand);
        // `current` and `threads` come from real fields (`IdentSig`), while `number` is ONLY
        // in the field doc comment (`DocComment`), never `IdentSig`.
        assert_eq!(ev.ident_sig_cov, 2);
        assert_eq!(ev.code_cov, 2);
        assert_eq!(ev.doc_cov, 2); // `number` and `threads` in field doc comment
        assert_eq!(
            ev.tiers,
            vec![
                EvidenceTier::IdentSig,
                EvidenceTier::DocComment,
                EvidenceTier::IdentSig
            ]
        );
    }

    #[test]
    fn toggle_mutation_detects_negative_assignment_and_excludes_let_binding() {
        let q = QueryModel::from_query("disable retry budget");
        let setter = CandidateInput {
            id: "retry.rs:Builder::no_budget",
            name: "no_budget",
            kind: "method",
            path: "src/retry.rs",
            sig: "/// Set no retry budget.\npub fn no_budget(mut self) -> Self",
            body: "{\n    self.budget = None;\n    self\n}",
        };
        let consumer = CandidateInput {
            id: "retry.rs:Policy::retry",
            name: "retry",
            kind: "method",
            path: "src/retry.rs",
            sig: "/// Does not disable retry budget.\nfn retry(&mut self)",
            body: "{\n    let budget: Option<u32> = None;\n    if let Some(ref b) = self.budget { b.withdraw(); }\n}",
        };
        let ev_setter = evaluate_candidate(&q, &setter);
        assert!(!ev_setter.missing_polarity_action);
        assert!(ev_setter.qualifies_relaxed(&q));
        let ev_consumer = evaluate_candidate(&q, &consumer);
        assert!(ev_consumer.missing_polarity_action);
        assert!(!ev_consumer.qualifies_relaxed(&q));
    }

    #[test]
    fn discounting_called_definition_only_removes_body_tokens() {
        let q = QueryModel::from_query("detect dumb terminal");
        let caller = CandidateInput {
            id: "console.py:Console::_detect_color_system",
            name: "_detect_color_system",
            kind: "method",
            path: "rich/console.py",
            sig: "def _detect_color_system(self):",
            body: "if not self.is_terminal or self.is_dumb_terminal:\n    return None\nreturn 1",
        };
        let raw = evaluate_candidate(&q, &caller);
        assert_eq!(raw.code_cov, 3);
        let mut excl = HashSet::new();
        excl.insert("is_dumb_terminal");
        let discounted = evaluate_candidate_excluding_callees(&q, &caller, &excl);
        // `detect` stays IdentSig, `terminal` stays ExecCode via `is_terminal`, `dumb` is gone.
        assert_eq!(discounted.code_cov, 2);
        assert_eq!(discounted.ident_sig_cov, 1);
    }

    #[test]
    fn rank_key_tie_breakers_follow_evidence_hierarchy() {
        // Reversed insertion order confirms lexical ID tie-break bites.
        let base = CandidateRankKey {
            penalize_test: false,
            is_stub: false,
            code_cov: 2,
            ident_sig_cov: 2,
            name_cov: 2,
            kind_mismatch: 0,
            exact_predicate_match: false,
            prefix_unmatched_cov: 0,
            exact_name_word_cov: 2,
            extra_name_pieces: 0,
            doc_cov: 0,
            path_cov: 0,
            not_existing: true,
            id: "z.py:build_index".into(),
        };
        let mut a = base.clone();
        a.id = "a.py:build_index".into();
        let mut keys = [base, a];
        keys.sort();
        assert_eq!(keys[0].id, "a.py:build_index");
    }
}
