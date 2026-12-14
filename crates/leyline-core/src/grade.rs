//! Bridges from Leyline's stored edge metadata into the shared `marain` algebra:
//! the epistemic-grade semiring and the Biba integrity lattice.
//!
//! Leyline stores an edge's evidential basis as a `confidence` string
//! (`static_exact`, `static_heuristic`, `git_cochange`, `dynamic_cov`, …). This is the
//! single place that string is interpreted; everything downstream composes grades with
//! `⊗` along a path and `⊕` across alternate paths instead of re-deriving precedence
//! rules by hand.

use ::marain::{
    Durability, EpistemicGrade, EvidenceBasis, IntegrityEnvelope, IntegrityLevel, PathGrade,
    Provenance, Semiring,
};

/// Interpret a stored edge `confidence` string as a Marain provenance tier.
pub fn provenance_from_confidence(confidence: &str) -> Provenance {
    match confidence {
        "static_exact" | "exact" => Provenance::StaticExact,
        "static_heuristic" | "heuristic" | "git_cochange" => Provenance::StaticHeuristic,
        "dynamic_cov" | "dynamic" => Provenance::Dynamic,
        _ => Provenance::Unknown,
    }
}

/// The grade of one hop along an edge: confidence from its stored `confidence` string,
/// taint from its labels, durable and tally-backed (an indexed structural fact).
pub fn edge_grade<I, S>(confidence: &str, taint: I, quarantined: bool) -> EpistemicGrade
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    EpistemicGrade::Present(
        PathGrade::new(
            provenance_from_confidence(confidence).to_confidence(),
            Durability::Durable,
            EvidenceBasis::Tally,
        )
        .with_quarantined(quarantined)
        .with_taint(taint),
    )
}

/// Series composition `⊗` of the hops of one path: the weakest link wins, taint
/// accumulates, and any quarantined hop quarantines the path. An empty path is `1`.
pub fn compose_path_grade<I: IntoIterator<Item = EpistemicGrade>>(hops: I) -> EpistemicGrade {
    EpistemicGrade::product(hops)
}

/// Parallel aggregation `⊕` of alternate paths to the same fact: the strongest
/// evidence wins, only taint common to every path survives, and one unquarantined
/// path clears quarantine. No paths at all is `0` (no derivation).
pub fn aggregate_parallel_grades<I: IntoIterator<Item = EpistemicGrade>>(
    paths: I,
) -> EpistemicGrade {
    EpistemicGrade::sum(paths)
}

/// Biba integrity of an indexed node, by its `kind`.
///
/// * Symbols the parser extracted from the AST (`function`, `struct`, `file`, …) are
///   `CompilerAst`.
/// * Documentation and comment text (`doc`, `docstring`, `comment`) is `CodeComment`:
///   the compiler ignores it, so it can say anything.
/// * Any other kind is `RepoCode`.
pub fn node_integrity(kind: &str) -> IntegrityLevel {
    match kind {
        "doc" | "docstring" | "comment" => IntegrityLevel::CodeComment,
        "function" | "method" | "struct" | "enum" | "trait" | "class" | "impl" | "module"
        | "const" | "static" | "type_alias" | "file" => IntegrityLevel::CompilerAst,
        _ => IntegrityLevel::RepoCode,
    }
}

/// Biba integrity of an indexed edge, by its stored `confidence`.
///
/// Only a statically exact link is `CompilerAst`. Heuristic name resolution, git
/// co-change coupling, and runtime coverage are facts about the repository but not
/// compiler-verified, so they are `RepoCode`. An unrecognized basis is `UntrustedProse`.
pub fn edge_integrity(confidence: &str) -> IntegrityLevel {
    match provenance_from_confidence(confidence) {
        Provenance::StaticExact => IntegrityLevel::CompilerAst,
        Provenance::StaticHeuristic | Provenance::Dynamic => IntegrityLevel::RepoCode,
        Provenance::Unknown => IntegrityLevel::UntrustedProse,
    }
}

/// Wrap a payload derived from one node as an unendorsed integrity envelope.
pub fn node_envelope<T>(payload: T, kind: &str, quarantined: bool) -> IntegrityEnvelope<T> {
    IntegrityEnvelope::new(
        payload,
        node_integrity(kind),
        edge_grade("static_exact", Vec::<String>::new(), quarantined),
    )
}

/// Wrap a payload derived from one edge as an unendorsed integrity envelope.
pub fn edge_envelope<T, I, S>(
    payload: T,
    confidence: &str,
    taint: I,
    quarantined: bool,
) -> IntegrityEnvelope<T>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    IntegrityEnvelope::new(
        payload,
        edge_integrity(confidence),
        edge_grade(confidence, taint, quarantined),
    )
}
