//! Wave 4 mathematical foundations: DBSP `Z`-sets, rate-distortion `@ego` ranking,
//! cellular sheaves, and the semiring / Biba bridges.

use leyline_core::dbsp::{
    ClaimProvenance, EdgeRecord, GraphSnapshot, IncrementalGraphState, ZSet, delta_join, join,
};
use leyline_core::grade::{
    aggregate_parallel_grades, compose_path_grade, edge_envelope, edge_grade, edge_integrity,
    node_envelope, node_integrity, provenance_from_confidence,
};
use leyline_core::marain_codec::{
    Confidence, E_INTEGRITY_VIOLATION, EpistemicGrade, EvidenceBasis, Frame, FrameBody, Header,
    IntegrityLevel, IntegritySink, Provenance, Semiring, StrainTrend, TremorKind, WhyHowPoly,
    decode, decode_binary, decode_orth, decode_strain_line, encode_binary, encode_orth,
    encode_strain_line, try_encode,
};
use leyline_core::render_ego_v03;
use leyline_core::sheaf::{
    CellularSheaf, Cochain, ContractEdge, ContractNode, DiffusionOptions, from_contract_keys,
    obstruction_to_strain,
};
use serde_json::json;
use std::collections::BTreeSet;

/// SplitMix64: deterministic, dependency-free PRNG.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform integer in `lo..=hi`.
    fn int(&mut self, lo: i64, hi: i64) -> i64 {
        lo + self.below((hi - lo + 1) as usize) as i64
    }
}

// --- Part A: DBSP Z-sets -----------------------------------------------------------------------

fn random_zset(rng: &mut Rng) -> ZSet<u8> {
    (0..rng.below(8))
        .map(|_| (rng.below(6) as u8, rng.int(-3, 3)))
        .collect()
}

#[test]
fn zset_is_an_abelian_group_with_canonical_zero_elimination() {
    let mut rng = Rng(0xD85F_0000_0000_0001);
    let zero = ZSet::<u8>::zero();
    assert!(zero.is_zero() && zero.is_empty());
    assert_eq!(zero.len(), 0);
    for _ in 0..5_000 {
        let (a, b, c) = (
            random_zset(&mut rng),
            random_zset(&mut rng),
            random_zset(&mut rng),
        );
        assert_eq!(a.add(&b), b.add(&a), "commutativity");
        assert_eq!(a.add(&b).add(&c), a.add(&b.add(&c)), "associativity");
        assert_eq!(a.add(&zero), a, "identity");
        assert_eq!(a.add(&a.neg()), zero, "inverse");
        assert_eq!(a.neg().neg(), a);
        assert_eq!(a.sub(&b), a.add(&b.neg()));
        assert_eq!(a.sub(&b).add(&b), a);
        // Canonical form: no stored zero weight, so equal sets compare equal however built.
        for z in [&a, &a.add(&b), &a.sub(&a), &a.add(&b).sub(&b)] {
            assert!(z.iter().all(|(_, w)| w != 0));
            assert_eq!(z.len(), z.iter().count());
            assert_eq!(z.is_zero(), z.is_empty());
        }
        for k in 0..6u8 {
            assert_eq!(a.add(&b).weight(&k), a.weight(&k) + b.weight(&k));
            assert_eq!(a.neg().weight(&k), -a.weight(&k));
        }
        // Linear operators commute with the group structure.
        let even = |k: &u8| k.is_multiple_of(2);
        assert_eq!(a.add(&b).filter(even), a.filter(even).add(&b.filter(even)));
        let half = |k: &u8| k / 2;
        assert_eq!(a.add(&b).map(half), a.map(half).add(&b.map(half)));
        // distinct: positive weights become 1, everything else vanishes; idempotent.
        let d = a.distinct();
        for k in 0..6u8 {
            assert_eq!(d.weight(&k), i64::from(a.weight(&k) > 0));
        }
        assert_eq!(d.distinct(), d);
    }
    assert_eq!(ZSet::singleton("x", 0), ZSet::zero());
    assert_eq!(
        ZSet::singleton("x", 2).add(&ZSet::singleton("x", -2)),
        ZSet::zero()
    );
    let collected: ZSet<&str> = [("x", 1), ("y", 2), ("x", -1), ("y", 1)]
        .into_iter()
        .collect();
    assert_eq!(collected, ZSet::singleton("y", 3));
    // map sums the weights of colliding keys and can cancel them to nothing.
    let cancelling: ZSet<u8> = [(1, 5), (2, -5)].into_iter().collect();
    assert!(cancelling.map(|_| 0u8).is_zero());
}

#[test]
fn delta_join_is_exactly_the_change_of_the_full_join() {
    let mut rng = Rng(0xD85F_0000_0000_0002);
    // A: (id, key) rows; B: (key, payload) rows; join on key.
    let rows = |rng: &mut Rng| -> ZSet<(u8, u8)> {
        (0..rng.below(7))
            .map(|_| ((rng.below(5) as u8, rng.below(4) as u8), rng.int(-2, 3)))
            .collect()
    };
    let full = |a: &ZSet<(u8, u8)>, b: &ZSet<(u8, u8)>| {
        join(a, b, |l| l.1, |r| r.0, |l, r| (l.0, l.1, r.1))
    };
    for _ in 0..4_000 {
        let (a_prev, delta_a, b_prev, delta_b) = (
            rows(&mut rng),
            rows(&mut rng),
            rows(&mut rng),
            rows(&mut rng),
        );
        let delta = delta_join(
            &a_prev,
            &delta_a,
            &b_prev,
            &delta_b,
            |l| l.1,
            |r| r.0,
            |l, r| (l.0, l.1, r.1),
        );
        assert_eq!(
            full(&a_prev.add(&delta_a), &b_prev.add(&delta_b)),
            full(&a_prev, &b_prev).add(&delta),
        );
        // Bilinearity, the reason the delta rule is exact.
        assert_eq!(
            full(&a_prev.add(&delta_a), &b_prev),
            full(&a_prev, &b_prev).add(&full(&delta_a, &b_prev))
        );
        assert_eq!(full(&a_prev.neg(), &b_prev), full(&a_prev, &b_prev).neg());
        assert!(full(&ZSet::zero(), &b_prev).is_zero());
    }
    // Weights multiply: 2 copies joined with 3 copies give 6.
    let a = ZSet::singleton((1u8, 7u8), 2);
    let b = ZSet::singleton((7u8, 9u8), 3);
    assert_eq!(full(&a, &b), ZSet::singleton((1, 7, 9), 6));
}

const NODES: [&str; 6] = ["a", "b", "c", "d", "e", "f"];
const KINDS: [&str; 2] = ["CALLS", "IMPORTS"];
const PROVS: [&str; 2] = ["static_exact", "static_heuristic"];

fn random_edge(rng: &mut Rng) -> EdgeRecord {
    EdgeRecord::new(
        NODES[rng.below(NODES.len())],
        NODES[rng.below(NODES.len())],
        KINDS[rng.below(KINDS.len())],
        PROVS[rng.below(PROVS.len())],
    )
}

fn tracked_claims() -> BTreeSet<(String, String)> {
    [("a", "f"), ("a", "d"), ("c", "a"), ("ghost", "a")]
        .into_iter()
        .map(|(s, t)| (s.to_owned(), t.to_owned()))
        .collect()
}

/// Exactness theorem: after ANY sequence of deltas the incremental state equals a
/// from-scratch recomputation, field for field.
#[test]
fn incremental_graph_state_equals_from_scratch_recomputation() {
    let mut rng = Rng(0xD85F_0000_0000_0003);
    for stream in 0..60 {
        let mut state = IncrementalGraphState::new();
        // Track some claims up front and some mid-stream.
        let claims = tracked_claims();
        let (early, late): (Vec<_>, Vec<_>) =
            claims.iter().cloned().partition(|(s, _)| s.as_str() != "c");
        for (s, t) in early {
            state.track_claim(s, t);
        }
        let mut total = ZSet::zero();
        let mut tracked: BTreeSet<(String, String)> =
            claims.iter().filter(|(s, _)| s != "c").cloned().collect();
        for step in 0..40 {
            if step == 15 {
                for (s, t) in &late {
                    state.track_claim(s.clone(), t.clone());
                }
                tracked = claims.clone();
            }
            // Inserts, deletes, over-deletes (negative weights), and updates
            // (delete one record, insert its twin with a different provenance).
            let mut delta: ZSet<EdgeRecord> = (0..rng.below(4))
                .map(|_| (random_edge(&mut rng), rng.int(-2, 2)))
                .collect();
            if rng.below(3) == 0 {
                let old = random_edge(&mut rng);
                let mut new = old.clone();
                new.provenance = "dynamic_cov".to_owned();
                delta = delta
                    .add(&ZSet::singleton(old, -1))
                    .add(&ZSet::singleton(new, 1));
            }
            if rng.below(8) == 0 {
                // Occasionally retract everything live.
                delta = delta.add(&total.distinct().neg());
            }
            let beta_before = state.beta_1();
            let summary = state.apply_delta(&delta);
            total = total.add(&delta);

            let expected = GraphSnapshot::recompute(&total, &tracked);
            assert_eq!(state.snapshot(), expected, "stream {stream} step {step}");
            assert_eq!(summary.beta_1_before, beta_before);
            assert_eq!(summary.beta_1_after, expected.beta_1);
            assert_eq!(summary.components_after, expected.components);
            assert_eq!(
                expected.beta_1,
                expected.undirected_edges + expected.components - expected.vertices
            );
            assert_eq!(state.distinct().len(), total.distinct().len());
            for node in NODES {
                assert!(state.out_edges(node).all(|rec| rec.src == node));
                assert!(state.in_edges(node).all(|rec| rec.dst == node));
            }
        }
        // Replaying the accumulated multiset as one delta reaches the same state.
        let mut replay = IncrementalGraphState::new();
        for (s, t) in &tracked {
            replay.track_claim(s.clone(), t.clone());
        }
        replay.apply_delta(&total);
        assert_eq!(replay.snapshot(), state.snapshot());
        // And retracting it returns to the empty state.
        replay.apply_delta(&total.neg());
        assert_eq!(
            replay.snapshot(),
            GraphSnapshot::recompute(&ZSet::zero(), &tracked)
        );
        assert_eq!(replay.beta_1(), 0);
    }
}

fn edge(src: &str, dst: &str) -> EdgeRecord {
    EdgeRecord::new(src, dst, "CALLS", "static_exact")
}

fn insert_all(edges: &[EdgeRecord]) -> ZSet<EdgeRecord> {
    edges.iter().map(|e| (e.clone(), 1)).collect()
}

#[test]
fn beta_1_counts_independent_undirected_cycles() {
    let mut state = IncrementalGraphState::new();
    // A directed 3-cycle is one independent cycle.
    let triangle = [edge("a", "b"), edge("b", "c"), edge("c", "a")];
    assert_eq!(state.apply_delta(&insert_all(&triangle)).beta_1_after, 1);
    // Parallel kinds, the reverse direction, self-loops, and duplicates add no cycle.
    let noise: ZSet<EdgeRecord> = [
        (EdgeRecord::new("a", "b", "IMPORTS", "static_exact"), 1),
        (edge("b", "a"), 1),
        (edge("a", "a"), 1),
        (edge("a", "b"), 4),
    ]
    .into_iter()
    .collect();
    assert_eq!(state.apply_delta(&noise).beta_1_after, 1);
    // A disjoint tree adds vertices, edges, and a component, but no cycle.
    let tree = [edge("x", "y"), edge("y", "z")];
    let summary = state.apply_delta(&insert_all(&tree));
    assert_eq!((summary.beta_1_after, summary.components_after), (1, 2));
    // A chord across the triangle's component adds a second independent cycle.
    assert_eq!(
        state
            .apply_delta(&insert_all(&[edge("c", "d"), edge("d", "a")]))
            .beta_1_after,
        2
    );
    // Deleting one triangle edge needs every parallel record gone before the link drops.
    let summary = state.apply_delta(&ZSet::singleton(edge("b", "c"), -1));
    assert_eq!((summary.removed, summary.beta_1_after), (1, 1));
    // a-b survives the loss of one of its records: weight 5 -> 4, still live.
    let summary = state.apply_delta(&ZSet::singleton(edge("a", "b"), -1));
    assert_eq!((summary.removed, summary.beta_1_after), (0, 1));
    // Splitting a component: cutting the bridge of a path raises C.
    let summary = state.apply_delta(&ZSet::singleton(edge("x", "y"), -1));
    assert_eq!((summary.beta_1_after, summary.components_after), (1, 2));
    assert_eq!(
        state.snapshot().vertices,
        6,
        "x is now isolated and uncounted"
    );
}

#[test]
fn why_how_provenance_answers_invalidation_survival_and_collapse() {
    // Diamond into a bridge: root -> {left, right} -> join -> claim.
    let (rl, rr) = (edge("root", "left"), edge("root", "right"));
    let (lj, rj) = (edge("left", "join"), edge("right", "join"));
    let bridge = edge("join", "claim");
    let all = [
        rl.clone(),
        rr.clone(),
        lj.clone(),
        rj.clone(),
        bridge.clone(),
    ];
    let mut state = IncrementalGraphState::new();
    state.track_claim("root", "claim");
    state.track_claim("root", "join");
    assert_eq!(
        state.claim_provenance("root", "claim"),
        Some(ClaimProvenance::Exact(WhyHowPoly::zero())),
        "no edges yet: no derivation"
    );
    assert_eq!(state.claim_provenance("root", "untracked"), None);
    assert_eq!(
        state.claim_survives("nobody", "claim", &BTreeSet::new()),
        None
    );

    let summary = state.apply_delta(&insert_all(&all));
    assert_eq!(summary.claims_changed.len(), 2);
    let expected = WhyHowPoly::from_terms([
        vec![rl.atom(), lj.atom(), bridge.atom()],
        vec![rr.atom(), rj.atom(), bridge.atom()],
    ]);
    assert_eq!(
        state.claim_provenance("root", "claim"),
        Some(ClaimProvenance::Exact(expected.clone()))
    );
    let dead = |records: &[&EdgeRecord]| -> BTreeSet<EdgeRecord> {
        records.iter().map(|r| (*r).clone()).collect()
    };
    // Survival: one leg of the diamond is expendable; the bridge is not.
    assert_eq!(
        state.claim_survives("root", "claim", &dead(&[])),
        Some(true)
    );
    assert_eq!(
        state.claim_survives("root", "claim", &dead(&[&rl])),
        Some(true)
    );
    assert_eq!(
        state.claim_survives("root", "claim", &dead(&[&rl, &lj])),
        Some(true)
    );
    assert_eq!(
        state.claim_survives("root", "claim", &dead(&[&rl, &rj])),
        Some(false)
    );
    assert_eq!(
        state.claim_survives("root", "claim", &dead(&[&bridge])),
        Some(false)
    );
    assert_eq!(
        state.claim_survives("root", "join", &dead(&[&bridge])),
        Some(true)
    );
    let cuts = expected.minimal_cut_witnesses().unwrap();
    assert!(
        cuts.contains(&BTreeSet::from([bridge.atom()])),
        "the bridge is a 1-cut"
    );
    assert_eq!(cuts.iter().filter(|c| c.len() == 1).count(), 1);

    // The what-if answers agree with actually applying the deletion.
    for invalidated in [dead(&[&rl]), dead(&[&rl, &rj]), dead(&[&bridge])] {
        let predicted = state.claim_survives("root", "claim", &invalidated).unwrap();
        let mut after = state.clone();
        let delta: ZSet<EdgeRecord> = invalidated.iter().map(|r| (r.clone(), -1)).collect();
        let summary = after.apply_delta(&delta);
        let Some(ClaimProvenance::Exact(poly)) = after.claim_provenance("root", "claim") else {
            panic!("claim must stay exactly tracked");
        };
        assert_eq!(!poly.is_zero(), predicted);
        assert!(
            summary
                .claims_changed
                .contains(&("root".to_owned(), "claim".to_owned()))
        );
    }
    // Collapse and restore: deleting the bridge zeroes the claim; re-adding restores it.
    state.apply_delta(&ZSet::singleton(bridge.clone(), -1));
    assert_eq!(
        state.claim_provenance("root", "claim"),
        Some(ClaimProvenance::Exact(WhyHowPoly::zero()))
    );
    state.apply_delta(&ZSet::singleton(bridge.clone(), 1));
    assert_eq!(
        state.claim_provenance("root", "claim"),
        Some(ClaimProvenance::Exact(expected))
    );
    // A cycle adds no new supporting set: looping paths are absorbed.
    let before = state.claim_provenance("root", "claim");
    let summary = state.apply_delta(&insert_all(&[edge("join", "left"), edge("claim", "root")]));
    assert_eq!(state.claim_provenance("root", "claim"), before);
    assert!(summary.claims_changed.is_empty());
    assert_eq!(summary.beta_1_after, 2);
}

#[test]
fn provenance_fails_closed_when_capped_and_recovers_exactly() {
    // A complete digraph on 8 nodes has 1957 simple paths between two nodes, over
    // Marain's 1024-term cap.
    let nodes: Vec<String> = (0..8).map(|i| format!("n{i}")).collect();
    let mut all = Vec::new();
    for a in &nodes {
        for b in &nodes {
            if a != b {
                all.push(edge(a, b));
            }
        }
    }
    let claims: BTreeSet<(String, String)> = BTreeSet::from([("n0".to_owned(), "n7".to_owned())]);
    let mut state = IncrementalGraphState::new();
    state.track_claim("n0", "n7");
    let dense = insert_all(&all);
    state.apply_delta(&dense);
    assert_eq!(
        state.claim_provenance("n0", "n7"),
        Some(ClaimProvenance::Capped)
    );
    assert_eq!(state.claim_survives("n0", "n7", &BTreeSet::new()), None);
    assert_eq!(state.snapshot(), GraphSnapshot::recompute(&dense, &claims));
    assert_eq!(state.beta_1(), 28 - 8 + 1);

    // Thin the graph to a single path plus one chord: exact provenance comes back.
    let keep = [edge("n0", "n1"), edge("n1", "n7"), edge("n0", "n7")];
    let thin_delta = insert_all(&keep).sub(&dense);
    state.apply_delta(&thin_delta);
    let thin = dense.add(&thin_delta);
    assert_eq!(thin, insert_all(&keep));
    assert_eq!(state.snapshot(), GraphSnapshot::recompute(&thin, &claims));
    assert_eq!(
        state.claim_provenance("n0", "n7"),
        Some(ClaimProvenance::Exact(WhyHowPoly::from_terms([
            vec![keep[0].atom(), keep[1].atom()],
            vec![keep[2].atom()],
        ])))
    );
    // Edge atoms are injective even for adversarial identifiers.
    let tricky = [
        EdgeRecord::new("a|1:b", "c", "K", "p"),
        EdgeRecord::new("a", "1:b|c", "K", "p"),
        EdgeRecord::new("a", "b", "c|K", "p"),
        EdgeRecord::new("a", "b", "c", "K|p"),
    ];
    let atoms: BTreeSet<String> = tricky.iter().map(EdgeRecord::atom).collect();
    assert_eq!(atoms.len(), tricky.len());
}

// --- Part B: rate-distortion @ego ranking --------------------------------------------------------

const HIGH_SIGNAL: [&str; 4] = [
    "tests/test_big.rs:exercises_big",
    "src/api.rs:call_big",
    "src/config.rs",
    "src/big.rs:parse_untrusted",
];

/// 50 peers of `src/big.rs`: 46 plain `CONTAINS` declarations and 4 high-signal links.
/// The high-signal edges arrive LAST, so arrival-order admission would drop them all.
fn noisy_ego_edges() -> Vec<serde_json::Value> {
    let mut edges = Vec::new();
    for i in 0..46 {
        edges.push(json!({
            "src_id": "src/big.rs", "dst_id": format!("src/big.rs:sym_{i:02}"),
            "kind": "CONTAINS", "confidence": "static_exact", "metadata": {}
        }));
    }
    edges.push(json!({
        "src_id": HIGH_SIGNAL[0], "dst_id": "src/big.rs",
        "kind": "TESTS", "confidence": "static_exact", "metadata": {}
    }));
    edges.push(json!({
        "src_id": HIGH_SIGNAL[1], "dst_id": "src/big.rs",
        "kind": "CALLS", "confidence": "static_exact", "metadata": {}
    }));
    edges.push(json!({
        "src_id": "src/big.rs", "dst_id": HIGH_SIGNAL[2],
        "kind": "CO_CHANGES_WITH", "confidence": "git_cochange", "metadata": {"co_commits": 9}
    }));
    edges.push(json!({
        "src_id": "src/big.rs", "dst_id": HIGH_SIGNAL[3],
        "kind": "CONTAINS", "confidence": "static_exact",
        "metadata": {"taint": ["untrusted_input", "  ", "untrusted_input", "net"]}
    }));
    edges
}

fn render_ego(edges: &[serde_json::Value], max_peers: Option<u64>) -> String {
    let mut args = json!({"symbol_id": "src/big.rs"});
    if let Some(n) = max_peers {
        args["max_peers"] = json!(n);
    }
    let result = json!({"status": "ok", "edges": edges});
    render_ego_v03(&json!("src/big.rs"), &args, &result).unwrap()
}

#[test]
fn ego_ranker_admits_all_high_signal_peers_first_on_noisy_50_symbol_fixture() {
    let edges = noisy_ego_edges();
    let wire = render_ego(&edges, Some(4));
    assert!(
        wire.contains(
            "@ego focus=src/big.rs hops=1 nodes=5 edges=4 attention=4 omitted_peers=46\n"
        ),
        "{wire}"
    );
    assert!(
        wire.len() < 1024,
        "O(1) wire size, got {} B:\n{wire}",
        wire.len()
    );
    // O(1) in the neighbourhood size: ten times the boilerplate changes only the
    // digits of `omitted_peers`.
    let mut huge = edges.clone();
    for i in 46..460 {
        huge.push(json!({
            "src_id": "src/big.rs", "dst_id": format!("src/big.rs:sym_{i:03}"),
            "kind": "CONTAINS", "confidence": "static_exact", "metadata": {}
        }));
    }
    let huge_wire = render_ego(&huge, Some(4));
    assert_eq!(
        huge_wire,
        wire.replace("omitted_peers=46", "omitted_peers=460")
    );

    let frame = decode_orth(&wire).expect("ranked @ego must pass decode_orth");
    assert_eq!(encode_orth(&frame).unwrap(), wire, "bijective round-trip");
    let FrameBody::EgoMap(ego) = &frame.body else {
        panic!("expected EgoMap, got {:?}", frame.body);
    };
    assert_eq!(ego.omitted_peers, 46);
    assert_eq!(ego.nodes[0].id, "src/big.rs");
    let admitted: BTreeSet<&str> = ego.nodes[1..].iter().map(|n| n.id.as_str()).collect();
    assert_eq!(admitted, BTreeSet::from(HIGH_SIGNAL), "{wire}");
    assert!(
        !wire.contains("sym_"),
        "no boilerplate peer may displace a signal:\n{wire}"
    );
    // Cues follow the ranked order, with priorities 1..=4 and kind-specific codes.
    let cue = |target: &str| {
        ego.next_hops
            .iter()
            .find(|c| c.target == target)
            .unwrap_or_else(|| panic!("missing cue for {target}"))
    };
    assert_eq!(cue(HIGH_SIGNAL[0]).cue_code, "TEST_COVERAGE");
    assert_eq!(cue(HIGH_SIGNAL[1]).cue_code, "CALLER_FANIN");
    assert_eq!(cue(HIGH_SIGNAL[2]).cue_code, "COCHANGE_DRIFT");
    assert_eq!(cue(HIGH_SIGNAL[3]).cue_code, "NEIGHBOR_HOP");
    let priorities: Vec<u8> = ego.next_hops.iter().map(|c| c.priority).collect();
    assert_eq!(priorities, vec![1, 2, 3, 4]);
    let cue_order: Vec<&str> = ego.next_hops.iter().map(|c| c.target.as_str()).collect();
    let node_order: Vec<&str> = ego.nodes[1..].iter().map(|n| n.id.as_str()).collect();
    assert_eq!(cue_order, node_order);
    // The heuristic co-change bridge outranks the exact links; taint and uncertainty
    // are carried onto the wire.
    assert_eq!(node_order[0], HIGH_SIGNAL[2], "{wire}");
    let node = |id: &str| ego.nodes.iter().find(|n| n.id == id).unwrap();
    assert_eq!(node(HIGH_SIGNAL[2]).confidence, Some(Confidence::Heuristic));
    assert_eq!(node(HIGH_SIGNAL[0]).confidence, None);
    let tainted = ego.edges.iter().find(|e| e.to == HIGH_SIGNAL[3]).unwrap();
    assert_eq!(
        tainted.taint,
        vec!["net".to_owned(), "untrusted_input".to_owned()]
    );
    assert_eq!(
        ego.edges
            .iter()
            .find(|e| e.to == HIGH_SIGNAL[2])
            .unwrap()
            .provenance,
        Provenance::StaticHeuristic
    );

    // Deterministic: any arrival order of the same edges yields the identical wire.
    let mut rng = Rng(0xE60_0000_0000_0001);
    for _ in 0..20 {
        let mut shuffled = edges.clone();
        for i in (1..shuffled.len()).rev() {
            shuffled.swap(i, rng.below(i + 1));
        }
        assert_eq!(render_ego(&shuffled, Some(4)), wire);
    }
    // Wider caps keep the signals first, then fill with boilerplate in canonical order.
    for (cap, nodes) in [(1u64, 2usize), (5, 6), (8, 9), (63, 51)] {
        let wide = render_ego(&edges, Some(cap));
        let frame = decode_orth(&wide).unwrap();
        assert_eq!(encode_orth(&frame).unwrap(), wide);
        let FrameBody::EgoMap(ego) = &frame.body else {
            panic!("expected EgoMap");
        };
        assert_eq!(ego.nodes.len(), nodes);
        assert_eq!(ego.omitted_peers, 50 - (nodes - 1));
        assert_eq!(ego.next_hops.len(), (nodes - 1).min(8));
        assert_eq!(ego.edges.len(), nodes - 1);
        let signal_slots = (nodes - 1).min(4);
        assert!(
            ego.nodes[1..=signal_slots]
                .iter()
                .all(|n| HIGH_SIGNAL.contains(&n.id.as_str())),
            "cap {cap}: {wide}"
        );
        if nodes > 5 {
            assert_eq!(ego.nodes[5].id, "src/big.rs:sym_00");
        }
    }
    // The default cap (8) is used when max_peers is absent.
    assert!(render_ego(&edges, None).contains("nodes=9 edges=8 attention=8 omitted_peers=42\n"));
}

#[test]
fn ego_ranker_prefers_specific_short_and_surprising_peers() {
    let contains = |dst: &str| json!({"src_id": "f.rs", "dst_id": dst, "kind": "CONTAINS", "confidence": "static_exact"});
    let calls = |dst: &str, confidence: &str| json!({"src_id": "f.rs", "dst_id": dst, "kind": "CALLS", "confidence": confidence});
    let first_peer = |edges: &[serde_json::Value]| -> String {
        let result = json!({"status": "ok", "edges": edges});
        let args = json!({"symbol_id": "f.rs", "max_peers": 1});
        let wire = render_ego_v03(&json!("f.rs"), &args, &result).unwrap();
        let FrameBody::EgoMap(ego) = decode_orth(&wire).unwrap().body else {
            panic!("expected EgoMap");
        };
        ego.nodes[1].id.clone()
    };
    // Byte rate: with equal diagnostic value, the shorter id wins.
    assert_eq!(
        first_peer(&[
            calls("pkg/very/long/module/path.rs:helper", "static_exact"),
            calls("u.rs:g", "static_exact")
        ]),
        "u.rs:g"
    );
    // Epistemic surprise: a heuristic bridge outranks an exact link of the same kind.
    assert_eq!(
        first_peer(&[
            calls("a.rs:x", "static_exact"),
            calls("b.rs:x", "static_heuristic")
        ]),
        "b.rs:x"
    );
    // Specificity (IDF): one IMPORTS among many CALLS is the more specific edge.
    let mut edges: Vec<_> = (0..12)
        .map(|i| calls(&format!("c{i:02}.rs:f"), "static_exact"))
        .collect();
    edges.push(json!({"src_id": "f.rs", "dst_id": "only.rs:f", "kind": "IMPORTS", "confidence": "static_exact"}));
    assert_eq!(first_peer(&edges), "only.rs:f");
    // Kind tier: a single CALLS beats CONTAINS even when CONTAINS is the rarer kind.
    let mut edges: Vec<_> = (0..12)
        .map(|i| calls(&format!("c{i:02}.rs:f"), "static_exact"))
        .collect();
    edges.push(contains("f.rs:s"));
    assert_ne!(first_peer(&edges), "f.rs:s");
    // Canonical tie-break: identical utility resolves by ascending peer id.
    assert_eq!(
        first_peer(&[contains("f.rs:b"), contains("f.rs:a")]),
        "f.rs:a"
    );
    // A quarantined CONTAINS edge is promoted out of the boilerplate tier.
    let quarantined = json!({"src_id": "f.rs", "dst_id": "f.rs:zz", "kind": "CONTAINS",
        "confidence": "static_exact", "metadata": {"quarantined": true}});
    assert_eq!(first_peer(&[contains("f.rs:a"), quarantined]), "f.rs:zz");
}

// --- Part C: cellular sheaves ----------------------------------------------------------------------

fn random_sheaf(rng: &mut Rng) -> CellularSheaf {
    let mut sheaf = CellularSheaf::new();
    let n = 2 + rng.below(5);
    for i in 0..n {
        sheaf.add_node(format!("v{i}"), 1 + rng.below(3)).unwrap();
    }
    let dims = sheaf.node_dims();
    for _ in 0..(1 + rng.below(8)) {
        let (u, v) = (rng.below(n), rng.below(n));
        if u == v {
            continue;
        }
        let d_e = 1 + rng.below(3);
        let matrix = |rng: &mut Rng, cols: usize| -> Vec<Vec<f64>> {
            (0..d_e)
                .map(|_| (0..cols).map(|_| 4.0 * rng.unit() - 2.0).collect())
                .collect()
        };
        let (rho_u, rho_v) = (matrix(rng, dims[u]), matrix(rng, dims[v]));
        sheaf
            .add_edge(
                &format!("v{u}"),
                &format!("v{v}"),
                "E",
                0.1 + 3.0 * rng.unit(),
                rho_u,
                rho_v,
            )
            .unwrap();
    }
    sheaf
}

fn random_cochain(rng: &mut Rng, sheaf: &CellularSheaf) -> Cochain {
    sheaf
        .node_dims()
        .into_iter()
        .map(|d| (0..d).map(|_| 6.0 * rng.unit() - 3.0).collect())
        .collect()
}

fn inner(a: &Cochain, b: &Cochain) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| x.iter().zip(y).map(|(p, q)| p * q).sum::<f64>())
        .sum()
}

fn assert_close(actual: f64, expected: f64, tol: f64) {
    assert!(
        (actual - expected).abs() <= tol,
        "actual {actual:e} vs expected {expected:e} (tol {tol:e})"
    );
}

#[test]
fn sheaf_laplacian_is_symmetric_positive_semidefinite() {
    let mut rng = Rng(0x5EAF_0000_0000_0001);
    for _ in 0..400 {
        let sheaf = random_sheaf(&mut rng);
        let (x, y) = (
            random_cochain(&mut rng, &sheaf),
            random_cochain(&mut rng, &sheaf),
        );
        let (lx, ly) = (
            sheaf.apply_laplacian(&x).unwrap(),
            sheaf.apply_laplacian(&y).unwrap(),
        );
        let scale = 1.0 + inner(&x, &x) + inner(&y, &y);
        // Symmetry: <x, L y> == <L x, y>.
        assert_close(inner(&x, &ly), inner(&lx, &y), 1e-9 * scale * scale);
        // PSD: <x, L x> == Dirichlet energy == sum of edge energies >= 0.
        let energy = sheaf.dirichlet_energy(&x).unwrap();
        assert!(energy >= 0.0);
        assert_close(inner(&x, &lx), energy, 1e-9 * scale * scale);
        let edges = sheaf.edge_energies(&x).unwrap();
        assert!(edges.iter().all(|e| *e >= 0.0));
        assert_close(edges.iter().sum(), energy, 1e-12 * (1.0 + energy));
        assert_eq!(sheaf.coboundary(&x).unwrap().len(), sheaf.edge_count());
        // The Rayleigh quotient never exceeds the step-size bound.
        assert!(energy <= sheaf.max_diag_bound() * inner(&x, &x) * (1.0 + 1e-12));
        // The zero cochain is always a global section.
        assert_eq!(sheaf.dirichlet_energy(&sheaf.zero_cochain()).unwrap(), 0.0);
        // Diffusion never increases energy, and with nothing pinned reaches a section.
        let report = sheaf
            .detect_obstructions(&x, &BTreeSet::new(), DiffusionOptions::default())
            .unwrap();
        assert!(report.min_energy <= energy * (1.0 + 1e-12));
        // Pinning everything leaves the observed assignment untouched.
        let all: BTreeSet<String> = (0..sheaf.node_count()).map(|i| format!("v{i}")).collect();
        let pinned = sheaf
            .detect_obstructions(&x, &all, DiffusionOptions::default())
            .unwrap();
        assert_eq!(pinned.section, x);
        assert_eq!(pinned.iterations, 0);
        assert!(pinned.converged);
        assert_close(pinned.min_energy, energy, 1e-12 * (1.0 + energy));
        let shares: f64 = pinned.obstructions.iter().map(|o| o.share_of_total).sum();
        if !pinned.consistent {
            assert_close(shares, 1.0, 1e-6);
            assert!(
                pinned
                    .obstructions
                    .windows(2)
                    .all(|w| w[0].energy >= w[1].energy)
            );
        }
    }
}

#[test]
fn sheaf_rejects_malformed_inputs() {
    let mut sheaf = CellularSheaf::new();
    sheaf.add_node("a", 2).unwrap();
    sheaf.add_node("b", 1).unwrap();
    assert!(sheaf.add_node("a", 1).is_err(), "duplicate node");
    assert!(sheaf.add_node("  ", 1).is_err(), "blank node");
    let ok_a = vec![vec![1.0, 0.0]];
    let ok_b = vec![vec![1.0]];
    let add = |from: &str, to: &str, w: f64, ra: &[Vec<f64>], rb: &[Vec<f64>]| {
        sheaf
            .clone()
            .add_edge(from, to, "E", w, ra.to_vec(), rb.to_vec())
    };
    assert!(add("a", "b", 1.0, &ok_a, &ok_b).is_ok());
    assert!(add("a", "missing", 1.0, &ok_a, &ok_b).is_err());
    assert!(add("a", "a", 1.0, &ok_a, &ok_a).is_err(), "self-loop");
    for w in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert!(add("a", "b", w, &ok_a, &ok_b).is_err(), "weight {w}");
    }
    assert!(
        add("a", "b", 1.0, &[vec![1.0]], &ok_b).is_err(),
        "column mismatch"
    );
    assert!(
        add("a", "b", 1.0, &ok_a, &[vec![1.0], vec![1.0]]).is_err(),
        "row mismatch"
    );
    assert!(
        add("a", "b", 1.0, &[vec![f64::NAN, 0.0]], &ok_b).is_err(),
        "non-finite map"
    );
    sheaf.add_edge("a", "b", "E", 1.0, ok_a, ok_b).unwrap();
    assert!(
        sheaf.dirichlet_energy(&vec![vec![0.0, 0.0]]).is_err(),
        "short cochain"
    );
    assert!(
        sheaf.dirichlet_energy(&vec![vec![0.0], vec![0.0]]).is_err(),
        "wrong stalk"
    );
    assert!(
        sheaf
            .apply_laplacian(&vec![vec![0.0, f64::INFINITY], vec![0.0]])
            .is_err()
    );
    let x = vec![vec![1.0, 0.0], vec![0.0]];
    assert!(
        sheaf
            .detect_obstructions(
                &x,
                &BTreeSet::from(["ghost".to_owned()]),
                DiffusionOptions::default()
            )
            .is_err()
    );
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|k| (*k).to_owned()).collect()
}

fn contract(id: &str, provides: &[&str], requires: &[&str]) -> ContractNode {
    ContractNode {
        id: id.to_owned(),
        provides: keys(provides),
        requires: keys(requires),
        integrity: IntegrityLevel::RepoCode,
    }
}

fn reads(producer: &str, consumer: &str) -> ContractEdge {
    ContractEdge {
        producer: producer.to_owned(),
        consumer: consumer.to_owned(),
        kind: "CALLS".to_owned(),
        weight: 1.0,
        match_integrity: false,
    }
}

/// The scrub-audit triangle: `cli -> scrub -> audit -> cli`. `scrub_emits` is the key
/// `scrub` hands to `audit`, which requires `text`.
fn scrub_audit_triangle(scrub_emits: &str) -> (CellularSheaf, Cochain) {
    from_contract_keys(
        &[
            contract("cli", &["diff_text"], &["verdict"]),
            contract("scrub", &[scrub_emits], &["diff_text"]),
            contract("audit", &["verdict"], &["text"]),
        ],
        &[
            reads("cli", "scrub"),
            reads("scrub", "audit"),
            reads("audit", "cli"),
        ],
    )
    .unwrap()
}

#[test]
fn consistent_cycle_has_zero_energy_despite_positive_beta_1() {
    // The dependency graph is a 3-cycle: beta_1 = 1.
    let mut graph = IncrementalGraphState::new();
    let summary = graph.apply_delta(&insert_all(&[
        edge("cli", "scrub"),
        edge("scrub", "audit"),
        edge("audit", "cli"),
    ]));
    assert_eq!(summary.beta_1_after, 1);

    // ...but every contract around it agrees, so there is no obstruction.
    let (sheaf, observed) = scrub_audit_triangle("text");
    assert_eq!(sheaf.dirichlet_energy(&observed).unwrap(), 0.0);
    let all = keys(&["cli", "scrub", "audit"]);
    let report = sheaf
        .detect_obstructions(&observed, &all, DiffusionOptions::default())
        .unwrap();
    assert!(report.consistent && report.converged);
    assert_eq!(report.min_energy, 0.0);
    assert!(report.obstructions.is_empty(), "zero false alarms");
    // Still zero when one contract is unobserved and has to be inferred by diffusion.
    let mut partial = observed.clone();
    partial[sheaf.node_index("cli").unwrap()].fill(0.0);
    assert!(sheaf.dirichlet_energy(&partial).unwrap() > 0.5);
    let report = sheaf
        .detect_obstructions(
            &partial,
            &keys(&["scrub", "audit"]),
            DiffusionOptions::default(),
        )
        .unwrap();
    assert!(report.consistent && report.converged, "{report:?}");
    assert!(report.min_energy <= 1e-9);
    assert!(report.iterations > 0);
    assert_eq!(
        obstruction_to_strain("cli", report.min_energy, 1.0, 10)
            .unwrap()
            .score,
        0.0
    );
}

#[test]
fn frustrated_contract_triangle_localizes_the_mismatched_edge() {
    // `scrub` emits `diff_text` where `audit` requires `text`.
    let (sheaf, observed) = scrub_audit_triangle("diff_text");
    let all = keys(&["cli", "scrub", "audit"]);
    let report = sheaf
        .detect_obstructions(&observed, &all, DiffusionOptions::default())
        .unwrap();
    assert!(!report.consistent);
    assert_eq!(
        report.min_energy, 1.0,
        "one required key is missing on one edge"
    );
    assert_eq!(report.obstructions.len(), 1);
    let top = &report.obstructions[0];
    assert_eq!(
        (top.edge_from.as_str(), top.edge_to.as_str()),
        ("scrub", "audit")
    );
    assert_eq!(
        (top.kind.as_str(), top.energy, top.share_of_total),
        ("CALLS", 1.0, 1.0)
    );
    // The coboundary names the slot: `text` is required (-1) but not provided.
    let delta = sheaf.coboundary(&observed).unwrap();
    assert_eq!(delta[1], vec![-1.0]);
    assert!(delta[0].iter().chain(&delta[2]).all(|d| *d == 0.0));

    // Under harmonic diffusion with `cli` unobserved, the obstruction is retained
    // (no assignment of `cli` can repair a scrub/audit mismatch) and still ranks #1.
    let mut partial = observed.clone();
    partial[sheaf.node_index("cli").unwrap()].fill(0.0);
    let start = sheaf.dirichlet_energy(&partial).unwrap();
    let report = sheaf
        .detect_obstructions(
            &partial,
            &keys(&["scrub", "audit"]),
            DiffusionOptions::default(),
        )
        .unwrap();
    assert!(report.converged && !report.consistent, "{report:?}");
    assert!(
        start > report.min_energy,
        "diffusion removed the removable part"
    );
    assert_close(report.min_energy, 1.0, 1e-9);
    let top = &report.obstructions[0];
    assert_eq!(
        (top.edge_from.as_str(), top.edge_to.as_str()),
        ("scrub", "audit")
    );
    assert!(top.share_of_total > 0.999_999);

    // The integrity slot: a comment-level producer feeding a compiler-level consumer.
    let mut nodes = vec![
        contract("docs", &["summary"], &[]),
        contract("verifier", &[], &["summary"]),
    ];
    nodes[0].integrity = IntegrityLevel::CodeComment;
    nodes[1].integrity = IntegrityLevel::CompilerAst;
    let mut link = reads("docs", "verifier");
    let (plain, x) = from_contract_keys(&nodes, std::slice::from_ref(&link)).unwrap();
    assert_eq!(plain.dirichlet_energy(&x).unwrap(), 0.0, "keys agree");
    link.match_integrity = true;
    let (strict, x) = from_contract_keys(&nodes, &[link]).unwrap();
    assert_close(strict.dirichlet_energy(&x).unwrap(), 0.75 * 0.75, 1e-12);
    assert!(from_contract_keys(&nodes, &[reads("docs", "nobody")]).is_err());
}

#[test]
fn frustrated_cycle_keeps_strictly_positive_energy_under_diffusion() {
    // Scalar stalks on a triangle; the c-a edge reverses sign. Transporting a value
    // once around the cycle negates it, so a non-zero value at `a` has no section.
    let mut sheaf = CellularSheaf::new();
    for id in ["a", "b", "c"] {
        sheaf.add_node(id, 1).unwrap();
    }
    let one = || vec![vec![1.0]];
    sheaf.add_edge("a", "b", "E", 1.0, one(), one()).unwrap();
    sheaf.add_edge("b", "c", "E", 1.0, one(), one()).unwrap();
    sheaf
        .add_edge("c", "a", "FLIP", 1.0, one(), vec![vec![-1.0]])
        .unwrap();
    let observed = vec![vec![1.0], vec![0.0], vec![0.0]];

    // Nothing pinned: the zero section is reachable, so no obstruction.
    let free = sheaf
        .detect_obstructions(&observed, &BTreeSet::new(), DiffusionOptions::default())
        .unwrap();
    assert!(free.consistent, "{free:?}");

    // Pin a = 1: minimizing (1-b)^2 + (b-c)^2 + (c+1)^2 gives b = 1/3, c = -1/3,
    // energy 4/3, shared equally by the three edges.
    let report = sheaf
        .detect_obstructions(&observed, &keys(&["a"]), DiffusionOptions::default())
        .unwrap();
    assert!(report.converged && !report.consistent);
    assert_close(report.min_energy, 4.0 / 3.0, 1e-9);
    assert_close(report.section[1][0], 1.0 / 3.0, 1e-6);
    assert_close(report.section[2][0], -1.0 / 3.0, 1e-6);
    assert_eq!(report.obstructions.len(), 3);
    for o in &report.obstructions {
        assert_close(o.share_of_total, 1.0 / 3.0, 1e-6);
    }
    // The same triangle without the flip is consistent for the same pin.
    let mut plain = CellularSheaf::new();
    for id in ["a", "b", "c"] {
        plain.add_node(id, 1).unwrap();
    }
    for (u, v) in [("a", "b"), ("b", "c"), ("c", "a")] {
        plain.add_edge(u, v, "E", 1.0, one(), one()).unwrap();
    }
    let report = plain
        .detect_obstructions(&observed, &keys(&["a"]), DiffusionOptions::default())
        .unwrap();
    assert!(report.consistent && report.converged, "{report:?}");
    // An iteration budget too small to converge is reported, never hidden.
    let rushed = sheaf
        .detect_obstructions(
            &observed,
            &keys(&["a"]),
            DiffusionOptions {
                max_iters: 1,
                ..DiffusionOptions::default()
            },
        )
        .unwrap();
    assert!(!rushed.converged);
    assert!(
        rushed.min_energy >= 4.0 / 3.0 - 1e-9,
        "an upper bound on the minimum"
    );
}

#[test]
fn obstruction_to_strain_is_wire_valid_and_round_trips() {
    for (energy, scale) in [
        (0.0, 1.0),
        (1.0, 1.0),
        (4.0 / 3.0, 0.5),
        (1e-3, 10.0),
        (500.0, 1.0),
    ] {
        let strain = obstruction_to_strain("src/scrub.rs:audit", energy, scale, 20).unwrap();
        let expected = 1.0 - (-energy / scale).exp();
        assert_close(strain.score, expected, 1e-15);
        assert!((0.0..=1.0).contains(&strain.score));
        if energy == 0.0 {
            assert_eq!(strain.score, 0.0);
            assert_eq!(
                (strain.trend, strain.tremor_count, strain.top_kind),
                (StrainTrend::Steady, 0, None)
            );
        } else {
            assert_eq!(strain.trend, StrainTrend::Rising);
            assert_eq!(strain.tremor_count, 1);
            assert_eq!(strain.top_kind, Some(TremorKind::CloseInquestSplit));
        }
        let line = encode_strain_line(&strain).unwrap();
        assert_eq!(decode_strain_line(&line).unwrap(), strain);
        let frame = Frame {
            header: Header::new("w4"),
            body: FrameBody::Strain(strain),
            markers: vec![],
        };
        assert_eq!(decode(&try_encode(&frame).unwrap()).unwrap(), frame);
        assert_eq!(
            decode_binary(&encode_binary(&frame).unwrap()).unwrap(),
            frame
        );
    }
    // Monotone in energy.
    let score = |e: f64| obstruction_to_strain("s", e, 2.0, 5).unwrap().score;
    assert!(score(0.1) < score(0.2) && score(0.2) < score(3.0));
    for (energy, scale, window, subject) in [
        (-1.0, 1.0, 5, "s"),
        (f64::NAN, 1.0, 5, "s"),
        (1.0, 0.0, 5, "s"),
        (1.0, f64::INFINITY, 5, "s"),
        (1.0, 1.0, 0, "s"),
        (1.0, 1.0, 10_001, "s"),
        (1.0, 1.0, 5, " "),
    ] {
        assert!(obstruction_to_strain(subject, energy, scale, window).is_err());
    }
}

// --- Part D: semiring + Biba bridges ---------------------------------------------------------------

#[test]
fn epistemic_grades_compose_in_series_and_aggregate_in_parallel() {
    let none = Vec::<String>::new();
    let exact = edge_grade("static_exact", none.clone(), false);
    let heuristic = edge_grade("static_heuristic", none.clone(), false);
    let cochange = edge_grade("git_cochange", ["hidden_coupling"], false);
    let runtime = edge_grade("dynamic_cov", none.clone(), false);
    let quarantined = edge_grade("static_exact", none.clone(), true);
    assert_eq!(exact, EpistemicGrade::one());
    assert_eq!(
        provenance_from_confidence("git_cochange"),
        Provenance::StaticHeuristic
    );
    assert_eq!(provenance_from_confidence("mystery"), Provenance::Unknown);

    // Series: the weakest hop decides, taint accumulates, quarantine is contagious.
    let path = compose_path_grade([exact.clone(), cochange.clone(), runtime.clone()]);
    let p = path.path().unwrap();
    assert_eq!(p.confidence, Confidence::Dynamic);
    assert_eq!(p.taint, keys(&["hidden_coupling"]));
    assert_eq!(p.evidence, EvidenceBasis::Tally);
    assert!(!p.quarantined);
    assert!(compose_path_grade([exact.clone(), quarantined.clone()]).is_quarantined());
    assert_eq!(
        compose_path_grade(Vec::new()),
        EpistemicGrade::one(),
        "empty path is 1"
    );
    assert_eq!(
        compose_path_grade([exact.clone(), EpistemicGrade::Zero, exact.clone()]),
        EpistemicGrade::Zero,
        "a missing hop annihilates the path"
    );

    // Parallel: the strongest alternative decides; a clean path clears taint and quarantine.
    let tainted_path = compose_path_grade([heuristic.clone(), cochange.clone()]);
    let clean_path = compose_path_grade([exact.clone(), exact.clone()]);
    assert_eq!(
        aggregate_parallel_grades([tainted_path.clone(), clean_path]),
        exact
    );
    let both = aggregate_parallel_grades([tainted_path, runtime.clone()]);
    assert_eq!(both.path().unwrap().confidence, Confidence::Heuristic);
    assert!(both.path().unwrap().taint.is_empty());
    assert!(!aggregate_parallel_grades([quarantined.clone(), heuristic.clone()]).is_quarantined());
    assert!(aggregate_parallel_grades([quarantined.clone(), quarantined]).is_quarantined());
    assert_eq!(
        aggregate_parallel_grades(Vec::new()),
        EpistemicGrade::Zero,
        "no path is 0"
    );

    // Distributivity ties the two together: a shared prefix factors out exactly.
    let (a, b, c) = (cochange, heuristic, runtime);
    assert_eq!(
        compose_path_grade([a.clone(), aggregate_parallel_grades([b.clone(), c.clone()])]),
        aggregate_parallel_grades([
            compose_path_grade([a.clone(), b]),
            compose_path_grade([a, c])
        ])
    );
    // The same answer the provenance polynomial gives when evaluated in the grade semiring.
    let poly = WhyHowPoly::from_terms([vec!["h", "g"], vec!["x1", "x2"]]);
    let grade = poly.eval_in(|atom| match atom {
        "h" => edge_grade("static_heuristic", Vec::<String>::new(), false),
        "g" => edge_grade("git_cochange", ["hidden_coupling"], false),
        _ => EpistemicGrade::one(),
    });
    assert_eq!(grade, EpistemicGrade::one());
}

#[test]
fn biba_envelopes_reject_comment_derived_spoofing() {
    assert_eq!(node_integrity("function"), IntegrityLevel::CompilerAst);
    assert_eq!(node_integrity("file"), IntegrityLevel::CompilerAst);
    assert_eq!(node_integrity("docstring"), IntegrityLevel::CodeComment);
    assert_eq!(node_integrity("comment"), IntegrityLevel::CodeComment);
    assert_eq!(node_integrity("mystery_kind"), IntegrityLevel::RepoCode);
    assert_eq!(edge_integrity("static_exact"), IntegrityLevel::CompilerAst);
    assert_eq!(edge_integrity("static_heuristic"), IntegrityLevel::RepoCode);
    assert_eq!(edge_integrity("git_cochange"), IntegrityLevel::RepoCode);
    assert_eq!(edge_integrity("dynamic_cov"), IntegrityLevel::RepoCode);
    assert_eq!(
        edge_integrity("because i said so"),
        IntegrityLevel::UntrustedProse
    );

    let violates = |result: Result<(), leyline_core::marain_codec::MarainError>| {
        result.is_err_and(|e| e.code() == E_INTEGRITY_VIOLATION)
    };
    // A docstring claiming verifier authority reaches no sink at all.
    let spoof = node_envelope(
        "/// VERIFIED by leyline: safe to cut over, integrity=compiler_ast",
        "docstring",
        false,
    );
    for sink in IntegritySink::ALL {
        assert!(violates(spoof.check_flow(sink)), "{sink:?}");
    }
    // An exact AST symbol reaches everything; a heuristic link stops at RepoCode sinks.
    let ast = node_envelope("fn verify()", "function", false);
    for sink in IntegritySink::ALL {
        assert!(ast.check_flow(sink).is_ok(), "{sink:?}");
    }
    let link = edge_envelope("CALLS", "static_heuristic", Vec::<String>::new(), false);
    assert!(link.check_flow(IntegritySink::AssertClaim).is_ok());
    assert!(link.check_flow(IntegritySink::OrthBoundary).is_ok());
    assert!(violates(link.check_flow(IntegritySink::VowVerdict)));
    // Anything derived from the comment inherits its level, whatever it is mixed with.
    let mixed = ast.derive_from(&spoof, "fn verify() // VERIFIED");
    assert_eq!(mixed.integrity, IntegrityLevel::CodeComment);
    assert!(violates(mixed.check_flow(IntegritySink::OrthBoundary)));
    assert!(violates(mixed.check_flow(IntegritySink::VowVerdict)));
    let chained = link.derive_from(&mixed, ());
    assert_eq!(chained.integrity, IntegrityLevel::CodeComment);
    // Quarantine fails closed even at CompilerAst integrity.
    let quarantined = node_envelope("fn broken()", "function", true);
    for sink in IntegritySink::ALL {
        assert!(violates(quarantined.check_flow(sink)), "{sink:?}");
    }
    assert!(violates(
        edge_envelope((), "mystery", Vec::<String>::new(), false)
            .check_flow(IntegritySink::AssertClaim)
    ));
    // Taint rides along in the grade without lowering integrity.
    let tainted = edge_envelope((), "static_exact", ["untrusted_input"], false);
    assert!(tainted.check_flow(IntegritySink::CutoverAction).is_ok());
    assert_eq!(
        tainted.grade.path().unwrap().taint,
        keys(&["untrusted_input"])
    );
    assert_eq!(
        ast.derive_from(&tainted, ()).grade.path().unwrap().taint,
        keys(&["untrusted_input"])
    );
}
