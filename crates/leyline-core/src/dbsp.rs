//! Incremental view maintenance over `Z`-sets (DBSP).
//!
//! A `Z`-set is a finite map from keys to non-zero integer weights. `Z`-sets form an
//! Abelian group under pointwise addition, a change to a collection is itself a
//! `Z`-set (positive weights insert, negative weights delete), and every relational
//! operator that is linear or bilinear in its inputs has an exact incremental form
//! (Budiu, McSherry, Ryzhyk & Tannen, "DBSP: Automatic Incremental View Maintenance").
//!
//! [`IncrementalGraphState`] applies this to Leyline's edge relation: it folds edge
//! deltas into a live multiset, a distinct view, adjacency, the cycle rank `beta_1`,
//! and `WhyHowPoly` reachability provenance, and is exactly equal — field for field —
//! to recomputing all of that from scratch ([`GraphSnapshot::recompute`]).

use ::marain::{Semiring, WhyHowPoly};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A `Z`-set: a finite map from keys to **non-zero** `i64` weights.
///
/// No zero-weight entry is ever stored, so the representation of every `Z`-set is
/// unique and derived equality is exactly mathematical equality.
///
/// Weight arithmetic is checked: an `i64` overflow panics rather than silently
/// corrupting the group structure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZSet<K: Ord + Clone> {
    weights: BTreeMap<K, i64>,
}

impl<K: Ord + Clone> Default for ZSet<K> {
    fn default() -> Self {
        Self::zero()
    }
}

impl<K: Ord + Clone> ZSet<K> {
    /// The empty `Z`-set: the identity of [`ZSet::add`].
    pub fn zero() -> Self {
        Self {
            weights: BTreeMap::new(),
        }
    }

    /// The `Z`-set holding `key` with weight `weight` (the zero `Z`-set if `weight == 0`).
    pub fn singleton(key: K, weight: i64) -> Self {
        let mut out = Self::zero();
        out.insert(key, weight);
        out
    }

    /// Add `weight` to `key`, removing the entry if its weight becomes zero.
    pub fn insert(&mut self, key: K, weight: i64) {
        if weight == 0 {
            return;
        }
        match self.weights.entry(key) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(weight);
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let sum = slot
                    .get()
                    .checked_add(weight)
                    .expect("Z-set weight overflow");
                if sum == 0 {
                    slot.remove();
                } else {
                    *slot.get_mut() = sum;
                }
            }
        }
    }

    /// Pointwise sum.
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = self.clone();
        for (key, weight) in &rhs.weights {
            out.insert(key.clone(), *weight);
        }
        out
    }

    /// Pointwise negation: the additive inverse.
    pub fn neg(&self) -> Self {
        Self {
            weights: self
                .weights
                .iter()
                .map(|(k, w)| (k.clone(), w.checked_neg().expect("Z-set weight overflow")))
                .collect(),
        }
    }

    /// Pointwise difference `self + (-rhs)`.
    pub fn sub(&self, rhs: &Self) -> Self {
        self.add(&rhs.neg())
    }

    /// The weight of `key` (`0` if absent).
    pub fn weight(&self, key: &K) -> i64 {
        self.weights.get(key).copied().unwrap_or(0)
    }

    pub fn is_zero(&self) -> bool {
        self.weights.is_empty()
    }

    /// Number of keys with a non-zero weight.
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    /// Keys and their non-zero weights, in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, i64)> {
        self.weights.iter().map(|(k, w)| (k, *w))
    }

    /// Set semantics: weight `1` for every key with positive weight, nothing else.
    /// (`distinct` is not linear; its incremental form needs the previous state.)
    pub fn distinct(&self) -> Self {
        Self {
            weights: self
                .weights
                .iter()
                .filter(|(_, w)| **w > 0)
                .map(|(k, _)| (k.clone(), 1))
                .collect(),
        }
    }

    /// Selection: keep the keys satisfying `pred`. Linear.
    pub fn filter(&self, mut pred: impl FnMut(&K) -> bool) -> Self {
        Self {
            weights: self
                .weights
                .iter()
                .filter(|(k, _)| pred(k))
                .map(|(k, w)| (k.clone(), *w))
                .collect(),
        }
    }

    /// Projection: apply `f` to every key, summing the weights of keys that collide.
    /// Linear.
    pub fn map<O: Ord + Clone>(&self, mut f: impl FnMut(&K) -> O) -> ZSet<O> {
        let mut out = ZSet::zero();
        for (key, weight) in &self.weights {
            out.insert(f(key), *weight);
        }
        out
    }
}

impl<K: Ord + Clone> FromIterator<(K, i64)> for ZSet<K> {
    fn from_iter<I: IntoIterator<Item = (K, i64)>>(iter: I) -> Self {
        let mut out = Self::zero();
        for (key, weight) in iter {
            out.insert(key, weight);
        }
        out
    }
}

/// Equi-join `A ⋈ B`: every pair with `key_a(a) == key_b(b)` contributes
/// `combine(a, b)` with weight `w_a * w_b`. Bilinear in `(a, b)`.
pub fn join<A, B, J, O>(
    a: &ZSet<A>,
    b: &ZSet<B>,
    mut key_a: impl FnMut(&A) -> J,
    mut key_b: impl FnMut(&B) -> J,
    mut combine: impl FnMut(&A, &B) -> O,
) -> ZSet<O>
where
    A: Ord + Clone,
    B: Ord + Clone,
    J: Ord,
    O: Ord + Clone,
{
    let mut index: BTreeMap<J, Vec<(&B, i64)>> = BTreeMap::new();
    for (row, weight) in b.iter() {
        index.entry(key_b(row)).or_default().push((row, weight));
    }
    let mut out = ZSet::zero();
    for (left, wa) in a.iter() {
        for (right, wb) in index.get(&key_a(left)).into_iter().flatten() {
            let weight = wa.checked_mul(*wb).expect("Z-set weight overflow");
            out.insert(combine(left, right), weight);
        }
    }
    out
}

/// Incremental equi-join. Given the previous inputs and their deltas, returns the
/// delta of the output:
///
/// ```text
/// Δ(A ⋈ B) = (ΔA ⋈ B_prev) + (A_prev ⋈ ΔB) + (ΔA ⋈ ΔB)
/// ```
///
/// which follows from bilinearity of [`join`], so
/// `join(a_prev + delta_a, b_prev + delta_b) == join(a_prev, b_prev) + delta_join(..)`
/// holds exactly.
pub fn delta_join<A, B, J, O>(
    a_prev: &ZSet<A>,
    delta_a: &ZSet<A>,
    b_prev: &ZSet<B>,
    delta_b: &ZSet<B>,
    mut key_a: impl FnMut(&A) -> J,
    mut key_b: impl FnMut(&B) -> J,
    mut combine: impl FnMut(&A, &B) -> O,
) -> ZSet<O>
where
    A: Ord + Clone,
    B: Ord + Clone,
    J: Ord,
    O: Ord + Clone,
{
    join(delta_a, b_prev, &mut key_a, &mut key_b, &mut combine)
        .add(&join(a_prev, delta_b, &mut key_a, &mut key_b, &mut combine))
        .add(&join(
            delta_a,
            delta_b,
            &mut key_a,
            &mut key_b,
            &mut combine,
        ))
}

/// One row of Leyline's edge relation. `provenance` is the stored `confidence`
/// string (`static_exact`, `git_cochange`, …).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EdgeRecord {
    pub src: String,
    pub dst: String,
    pub kind: String,
    pub provenance: String,
}

impl EdgeRecord {
    pub fn new(
        src: impl Into<String>,
        dst: impl Into<String>,
        kind: impl Into<String>,
        provenance: impl Into<String>,
    ) -> Self {
        Self {
            src: src.into(),
            dst: dst.into(),
            kind: kind.into(),
            provenance: provenance.into(),
        }
    }

    /// The provenance atom naming this edge in a [`WhyHowPoly`]. Every field is
    /// length-prefixed, so distinct records always yield distinct atoms.
    pub fn atom(&self) -> String {
        format!(
            "{}:{}|{}:{}|{}:{}|{}:{}",
            self.src.len(),
            self.src,
            self.dst.len(),
            self.dst,
            self.kind.len(),
            self.kind,
            self.provenance.len(),
            self.provenance
        )
    }
}

/// Reachability provenance of one tracked claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimProvenance {
    /// The exact polynomial: one conjunction of edge atoms per simple directed path.
    Exact(WhyHowPoly),
    /// The polynomial exceeded Marain's resource caps (`MAX_WHY_TERMS`,
    /// `MAX_WHY_FACTORS`, `MAX_WHY_PAIRWISE`). Nothing can be concluded: fail closed.
    Capped,
}

/// Every observable of the graph state. Two states are equal iff their snapshots are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphSnapshot {
    /// The live edge multiset.
    pub edges: ZSet<EdgeRecord>,
    /// The distinct view: records with positive weight.
    pub distinct: BTreeSet<EdgeRecord>,
    /// Per-node outgoing distinct records.
    pub out_edges: BTreeMap<String, BTreeSet<EdgeRecord>>,
    /// Per-node incoming distinct records.
    pub in_edges: BTreeMap<String, BTreeSet<EdgeRecord>>,
    /// `V`: nodes with at least one undirected link to a different node.
    pub vertices: usize,
    /// `E`: unordered pairs `{u, v}`, `u != v`, joined by at least one distinct record.
    pub undirected_edges: usize,
    /// `C`: connected components of that undirected graph.
    pub components: usize,
    /// The cycle rank `E - V + C` (see [`IncrementalGraphState`]).
    pub beta_1: usize,
    /// Per tracked source, reachability provenance of every node reachable from it,
    /// or `None` when that source is capped.
    pub provenance: BTreeMap<String, Option<BTreeMap<String, WhyHowPoly>>>,
    /// Tracked `(source, target)` claims.
    pub claims: BTreeSet<(String, String)>,
}

fn pair_of(rec: &EdgeRecord) -> Option<(String, String)> {
    match rec.src.cmp(&rec.dst) {
        std::cmp::Ordering::Less => Some((rec.src.clone(), rec.dst.clone())),
        std::cmp::Ordering::Greater => Some((rec.dst.clone(), rec.src.clone())),
        std::cmp::Ordering::Equal => None,
    }
}

impl GraphSnapshot {
    /// Compute every observable from scratch for the multiset `edges` and the tracked
    /// `claims`, sharing no code path with the incremental update: components by
    /// breadth-first search, provenance by naive Jacobi iteration to the fixpoint.
    pub fn recompute(edges: &ZSet<EdgeRecord>, claims: &BTreeSet<(String, String)>) -> Self {
        let distinct: BTreeSet<EdgeRecord> = edges
            .iter()
            .filter(|(_, w)| *w > 0)
            .map(|(rec, _)| rec.clone())
            .collect();
        let mut out_edges: BTreeMap<String, BTreeSet<EdgeRecord>> = BTreeMap::new();
        let mut in_edges: BTreeMap<String, BTreeSet<EdgeRecord>> = BTreeMap::new();
        let mut neighbours: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in &distinct {
            out_edges
                .entry(rec.src.clone())
                .or_default()
                .insert(rec.clone());
            in_edges
                .entry(rec.dst.clone())
                .or_default()
                .insert(rec.clone());
            if let Some(pair) = pair_of(rec) {
                pairs.insert(pair);
                neighbours.entry(&rec.src).or_default().insert(&rec.dst);
                neighbours.entry(&rec.dst).or_default().insert(&rec.src);
            }
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut components = 0;
        for start in neighbours.keys() {
            if !seen.insert(start) {
                continue;
            }
            components += 1;
            let mut queue = VecDeque::from([*start]);
            while let Some(node) = queue.pop_front() {
                for next in &neighbours[node] {
                    if seen.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        let (vertices, undirected_edges) = (neighbours.len(), pairs.len());
        let sources: BTreeSet<&String> = claims.iter().map(|(source, _)| source).collect();
        let provenance = sources
            .into_iter()
            .map(|source| (source.clone(), jacobi_provenance(source, &distinct)))
            .collect();
        Self {
            edges: edges.clone(),
            distinct,
            out_edges,
            in_edges,
            vertices,
            undirected_edges,
            components,
            beta_1: undirected_edges + components - vertices,
            provenance,
            claims: claims.clone(),
        }
    }
}

/// Naive least fixpoint of `P[source] = 1`, `P[v] = ⊕_{e: u→v} P[u] ⊗ atom(e)`.
fn jacobi_provenance(
    source: &str,
    distinct: &BTreeSet<EdgeRecord>,
) -> Option<BTreeMap<String, WhyHowPoly>> {
    let mut current: BTreeMap<String, WhyHowPoly> =
        BTreeMap::from([(source.to_owned(), WhyHowPoly::one())]);
    loop {
        let mut next = current.clone();
        for rec in distinct {
            let Some(from) = current.get(&rec.src) else {
                continue;
            };
            let via = from.try_times(&WhyHowPoly::atom(rec.atom())).ok()?;
            let merged = match next.get(&rec.dst) {
                Some(existing) => existing.try_plus(&via).ok()?,
                None => via,
            };
            next.insert(rec.dst.clone(), merged);
        }
        if next == current {
            return Some(current);
        }
        current = next;
    }
}

/// What one [`IncrementalGraphState::apply_delta`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphDeltaSummary {
    /// Records that entered the distinct view (weight crossed from `<= 0` to `> 0`).
    pub inserted: usize,
    /// Records that left the distinct view.
    pub removed: usize,
    pub beta_1_before: usize,
    pub beta_1_after: usize,
    pub components_after: usize,
    /// Tracked claims whose provenance changed.
    pub claims_changed: BTreeSet<(String, String)>,
}

/// Disjoint-set forest over node names.
#[derive(Debug, Clone, Default)]
struct UnionFind {
    index: BTreeMap<String, usize>,
    parent: Vec<usize>,
    sets: usize,
}

impl UnionFind {
    fn id(&mut self, node: &str) -> usize {
        if let Some(id) = self.index.get(node) {
            return *id;
        }
        let id = self.parent.len();
        self.index.insert(node.to_owned(), id);
        self.parent.push(id);
        self.sets += 1;
        id
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: &str, b: &str) {
        let (a, b) = (self.id(a), self.id(b));
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[ra] = rb;
            self.sets -= 1;
        }
    }
}

/// Incrementally maintained view of the edge relation.
///
/// # Maintained observables
///
/// * the live edge multiset (a `Z`-set) and its distinct view;
/// * per-node incoming and outgoing distinct records;
/// * the **cycle rank** `beta_1 = E - V + C` of the *undirected simple support graph*:
///   vertices are nodes joined to at least one other node, an edge is an unordered
///   pair `{u, v}` with `u != v` joined by at least one distinct record in either
///   direction (parallel kinds, opposite directions, and self-loops do not add edges),
///   and `C` counts its connected components. This is the first Betti number: the
///   number of independent undirected cycles. Isolated nodes change neither side.
/// * for each tracked source, the reachability provenance `P[v]` of every node `v`:
///   the least fixpoint of `P[source] = 1`, `P[v] = ⊕_{e: u→v} P[u] ⊗ atom(e)` over
///   directed distinct records, i.e. one conjunction of edge atoms per simple path.
///
/// # Incremental provenance
///
/// A deletion substitutes `0` for the deleted atoms, which is exactly
/// `WhyHowPoly::without`; an insertion only grows the fixpoint, so iteration resumes
/// from the current state at the heads of the new edges. Both are exact. A source
/// whose polynomial exceeds Marain's caps is marked capped and retried from scratch
/// on every later delta.
#[derive(Debug, Clone, Default)]
pub struct IncrementalGraphState {
    edges: ZSet<EdgeRecord>,
    distinct: BTreeSet<EdgeRecord>,
    out_edges: BTreeMap<String, BTreeSet<EdgeRecord>>,
    in_edges: BTreeMap<String, BTreeSet<EdgeRecord>>,
    /// Distinct records per unordered pair.
    pair_records: BTreeMap<(String, String), usize>,
    /// Unordered pairs per node.
    degree: BTreeMap<String, usize>,
    forest: UnionFind,
    provenance: BTreeMap<String, Option<BTreeMap<String, WhyHowPoly>>>,
    claims: BTreeSet<(String, String)>,
}

impl IncrementalGraphState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Track the claim "`target` is reachable from `source`". Its provenance is
    /// computed immediately and maintained by every later delta.
    pub fn track_claim(&mut self, source: impl Into<String>, target: impl Into<String>) {
        let source = source.into();
        if !self.provenance.contains_key(&source) {
            let mut table = BTreeMap::from([(source.clone(), WhyHowPoly::one())]);
            let state = self
                .propagate(&mut table, [source.clone()])
                .is_some()
                .then_some(table);
            self.provenance.insert(source.clone(), state);
        }
        self.claims.insert((source, target.into()));
    }

    /// Provenance of a tracked claim, or `None` if the claim is not tracked.
    pub fn claim_provenance(&self, source: &str, target: &str) -> Option<ClaimProvenance> {
        if !self
            .claims
            .contains(&(source.to_owned(), target.to_owned()))
        {
            return None;
        }
        Some(match self.provenance.get(source)? {
            None => ClaimProvenance::Capped,
            Some(table) => {
                ClaimProvenance::Exact(table.get(target).cloned().unwrap_or_else(WhyHowPoly::zero))
            }
        })
    }

    /// Would a tracked claim still hold if every record in `invalidated` were deleted
    /// or quarantined? `None` if the claim is untracked or its provenance is capped.
    pub fn claim_survives(
        &self,
        source: &str,
        target: &str,
        invalidated: &BTreeSet<EdgeRecord>,
    ) -> Option<bool> {
        match self.claim_provenance(source, target)? {
            ClaimProvenance::Capped => None,
            ClaimProvenance::Exact(poly) => {
                let atoms: BTreeSet<String> = invalidated.iter().map(EdgeRecord::atom).collect();
                Some(poly.survives_invalidation(&atoms))
            }
        }
    }

    pub fn beta_1(&self) -> usize {
        self.pair_records.len() + self.forest.sets - self.degree.len()
    }

    pub fn edges(&self) -> &ZSet<EdgeRecord> {
        &self.edges
    }

    pub fn distinct(&self) -> &BTreeSet<EdgeRecord> {
        &self.distinct
    }

    /// Distinct records leaving `node`.
    pub fn out_edges(&self, node: &str) -> impl Iterator<Item = &EdgeRecord> {
        self.out_edges.get(node).into_iter().flatten()
    }

    /// Distinct records entering `node`.
    pub fn in_edges(&self, node: &str) -> impl Iterator<Item = &EdgeRecord> {
        self.in_edges.get(node).into_iter().flatten()
    }

    /// Every observable, for comparison with [`GraphSnapshot::recompute`].
    pub fn snapshot(&self) -> GraphSnapshot {
        GraphSnapshot {
            edges: self.edges.clone(),
            distinct: self.distinct.clone(),
            out_edges: self.out_edges.clone(),
            in_edges: self.in_edges.clone(),
            vertices: self.degree.len(),
            undirected_edges: self.pair_records.len(),
            components: self.forest.sets,
            beta_1: self.beta_1(),
            provenance: self.provenance.clone(),
            claims: self.claims.clone(),
        }
    }

    /// Fold an edge delta into every maintained observable.
    pub fn apply_delta(&mut self, delta: &ZSet<EdgeRecord>) -> GraphDeltaSummary {
        let beta_1_before = self.beta_1();
        let claims_before: Vec<Option<ClaimProvenance>> = self
            .claims
            .iter()
            .map(|(s, t)| self.claim_provenance(s, t))
            .collect();

        let mut inserted: Vec<EdgeRecord> = Vec::new();
        let mut removed: Vec<EdgeRecord> = Vec::new();
        for (rec, weight) in delta.iter() {
            let was_live = self.edges.weight(rec) > 0;
            self.edges.insert(rec.clone(), weight);
            match (was_live, self.edges.weight(rec) > 0) {
                (false, true) => inserted.push(rec.clone()),
                (true, false) => removed.push(rec.clone()),
                _ => {}
            }
        }

        let mut pair_lost = false;
        for rec in &removed {
            self.distinct.remove(rec);
            remove_adjacent(&mut self.out_edges, &rec.src, rec);
            remove_adjacent(&mut self.in_edges, &rec.dst, rec);
            if let Some(pair) = pair_of(rec) {
                let count = self.pair_records.get_mut(&pair).expect("pair is live");
                *count -= 1;
                if *count == 0 {
                    self.pair_records.remove(&pair);
                    for node in [&pair.0, &pair.1] {
                        let deg = self.degree.get_mut(node).expect("node is live");
                        *deg -= 1;
                        if *deg == 0 {
                            self.degree.remove(node);
                        }
                    }
                    pair_lost = true;
                }
            }
        }
        let mut new_pairs: Vec<(String, String)> = Vec::new();
        for rec in &inserted {
            self.distinct.insert(rec.clone());
            self.out_edges
                .entry(rec.src.clone())
                .or_default()
                .insert(rec.clone());
            self.in_edges
                .entry(rec.dst.clone())
                .or_default()
                .insert(rec.clone());
            if let Some(pair) = pair_of(rec) {
                let count = self.pair_records.entry(pair.clone()).or_insert(0);
                *count += 1;
                if *count == 1 {
                    *self.degree.entry(pair.0.clone()).or_insert(0) += 1;
                    *self.degree.entry(pair.1.clone()).or_insert(0) += 1;
                    new_pairs.push(pair);
                }
            }
        }
        // Connectivity: a union-find absorbs insertions exactly; losing a link can
        // split a component, so the forest is rebuilt from the surviving links.
        if pair_lost {
            self.forest = UnionFind::default();
            for (a, b) in self.pair_records.keys() {
                self.forest.union(a, b);
            }
        } else {
            for (a, b) in &new_pairs {
                self.forest.union(a, b);
            }
        }

        let dead_atoms: BTreeSet<String> = removed.iter().map(EdgeRecord::atom).collect();
        let sources: Vec<String> = self.provenance.keys().cloned().collect();
        for source in sources {
            let state = match self.provenance.remove(&source).flatten() {
                // Capped: no exact state to update, so retry from scratch.
                None => {
                    let mut table = BTreeMap::from([(source.clone(), WhyHowPoly::one())]);
                    self.propagate(&mut table, [source.clone()])
                        .is_some()
                        .then_some(table)
                }
                Some(mut table) => {
                    if !dead_atoms.is_empty() {
                        table = table
                            .into_iter()
                            .map(|(node, poly)| (node, poly.without(&dead_atoms)))
                            .filter(|(_, poly)| !poly.is_zero())
                            .collect();
                    }
                    let frontier: BTreeSet<String> =
                        inserted.iter().map(|rec| rec.src.clone()).collect();
                    self.propagate(&mut table, frontier)
                        .is_some()
                        .then_some(table)
                }
            };
            self.provenance.insert(source, state);
        }

        let claims_changed = self
            .claims
            .iter()
            .zip(claims_before)
            .filter(|((s, t), before)| self.claim_provenance(s, t) != *before)
            .map(|(claim, _)| claim.clone())
            .collect();
        GraphDeltaSummary {
            inserted: inserted.len(),
            removed: removed.len(),
            beta_1_before,
            beta_1_after: self.beta_1(),
            components_after: self.forest.sets,
            claims_changed,
        }
    }

    /// Resume the provenance fixpoint from `frontier`, pushing each changed node's
    /// polynomial along its outgoing records. Returns `None` if a cap is exceeded.
    fn propagate(
        &self,
        table: &mut BTreeMap<String, WhyHowPoly>,
        frontier: impl IntoIterator<Item = String>,
    ) -> Option<()> {
        let mut queue: VecDeque<String> = frontier.into_iter().collect();
        while let Some(node) = queue.pop_front() {
            let Some(from) = table.get(&node).cloned() else {
                continue;
            };
            for rec in self.out_edges.get(&node).into_iter().flatten() {
                let via = from.try_times(&WhyHowPoly::atom(rec.atom())).ok()?;
                let merged = match table.get(&rec.dst) {
                    Some(existing) => existing.try_plus(&via).ok()?,
                    None => via,
                };
                if table.get(&rec.dst) != Some(&merged) {
                    table.insert(rec.dst.clone(), merged);
                    queue.push_back(rec.dst.clone());
                }
            }
        }
        Some(())
    }
}

fn remove_adjacent(map: &mut BTreeMap<String, BTreeSet<EdgeRecord>>, node: &str, rec: &EdgeRecord) {
    if let Some(set) = map.get_mut(node) {
        set.remove(rec);
        if set.is_empty() {
            map.remove(node);
        }
    }
}
