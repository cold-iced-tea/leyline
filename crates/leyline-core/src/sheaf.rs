//! Cellular sheaves over the dependency graph: contract-consistency energy and
//! localized obstructions.
//!
//! A cycle count (`beta_1`) says a graph *can* carry a contradiction; it does not say
//! one exists. A cellular sheaf attaches data to the graph so that question has an
//! exact answer:
//!
//! * every node `v` carries a stalk `R^{d_v}` and a contract vector `x_v` in it;
//! * every edge `e = (u, v)` carries a stalk `R^{d_e}`, a weight `w_e > 0`, and two
//!   linear restriction maps `rho_u: R^{d_u} -> R^{d_e}`, `rho_v: R^{d_v} -> R^{d_e}`
//!   that read off the part of each endpoint's contract the edge constrains.
//!
//! The coboundary `(delta x)_e = rho_u x_u - rho_v x_v` is the disagreement on edge
//! `e`. Assignments with `delta x = 0` are the global sections (`H^0`). The sheaf
//! Laplacian `L = delta^T W delta` is symmetric positive semi-definite and
//! `<x, L x> = sum_e w_e |delta_e|^2` is the Dirichlet energy.
//!
//! [`CellularSheaf::detect_obstructions`] holds observed contracts fixed, relaxes the
//! rest by harmonic diffusion, and reports the energy that cannot be removed together
//! with the edges that carry it.

use ::marain::{IntegrityLevel, Strain, StrainTrend, TremorKind};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// A dense row-major matrix: `rows[i][j]`.
pub type Matrix = Vec<Vec<f64>>;
/// A 0-cochain: one vector per node, in node order.
pub type Cochain = Vec<Vec<f64>>;

#[derive(Debug, Clone, PartialEq)]
struct SheafNode {
    id: String,
    dim: usize,
}

#[derive(Debug, Clone, PartialEq)]
struct SheafEdge {
    from: usize,
    to: usize,
    kind: String,
    weight: f64,
    rho_from: Matrix,
    rho_to: Matrix,
}

/// A cellular sheaf of real vector spaces over a graph.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CellularSheaf {
    nodes: Vec<SheafNode>,
    index: BTreeMap<String, usize>,
    edges: Vec<SheafEdge>,
}

/// One edge carrying irreducible disagreement.
#[derive(Debug, Clone, PartialEq)]
pub struct SheafObstruction {
    pub edge_from: String,
    pub edge_to: String,
    pub kind: String,
    /// `w_e |delta_e|^2` at the relaxed assignment.
    pub energy: f64,
    /// `energy / min_energy`.
    pub share_of_total: f64,
}

/// Controls for [`CellularSheaf::detect_obstructions`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiffusionOptions {
    /// Energy at or below which the assignment counts as globally consistent.
    pub eps: f64,
    /// Maximum diffusion steps.
    pub max_iters: usize,
    /// Stop when the squared gradient norm on the free nodes is at or below this.
    pub gradient_tol: f64,
}

impl Default for DiffusionOptions {
    fn default() -> Self {
        Self {
            eps: 1e-9,
            max_iters: 20_000,
            gradient_tol: 1e-24,
        }
    }
}

/// Result of [`CellularSheaf::detect_obstructions`].
#[derive(Debug, Clone, PartialEq)]
pub struct ObstructionReport {
    /// Dirichlet energy of the relaxed assignment: the minimum over the free nodes
    /// when `converged`, otherwise an upper bound on it.
    pub min_energy: f64,
    /// `min_energy <= eps`: a global section extending the pinned contracts exists.
    pub consistent: bool,
    /// Whether diffusion reached the gradient tolerance within `max_iters`. A
    /// `consistent` verdict is sound either way; an obstruction reported with
    /// `converged == false` may be an artifact of stopping early.
    pub converged: bool,
    pub iterations: usize,
    /// Edges carrying the residual energy, largest first. Empty when `consistent`.
    pub obstructions: Vec<SheafObstruction>,
    /// The relaxed assignment.
    pub section: Cochain,
}

fn check_finite(what: &str, values: &[f64]) -> Result<()> {
    ensure!(
        values.iter().all(|v| v.is_finite()),
        "{what} must contain only finite values"
    );
    Ok(())
}

fn mat_vec(m: &Matrix, x: &[f64]) -> Vec<f64> {
    m.iter()
        .map(|row| row.iter().zip(x).map(|(a, b)| a * b).sum())
        .collect()
}

/// `acc += scale * m^T y`.
fn add_transpose_scaled(acc: &mut [f64], m: &Matrix, y: &[f64], scale: f64) {
    for (row, yi) in m.iter().zip(y) {
        for (slot, a) in acc.iter_mut().zip(row) {
            *slot += scale * a * yi;
        }
    }
}

fn squared_norm(v: &[f64]) -> f64 {
    v.iter().map(|a| a * a).sum()
}

/// A selection (coordinate projection) matrix: row `i` picks column `cols[i]`.
fn selection(cols: &[usize], dim: usize) -> Matrix {
    cols.iter()
        .map(|c| {
            let mut row = vec![0.0; dim];
            row[*c] = 1.0;
            row
        })
        .collect()
}

impl CellularSheaf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Position of node `id` in every [`Cochain`].
    pub fn node_index(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }

    /// Stalk dimensions, in node order.
    pub fn node_dims(&self) -> Vec<usize> {
        self.nodes.iter().map(|n| n.dim).collect()
    }

    /// The all-zero 0-cochain (always a global section).
    pub fn zero_cochain(&self) -> Cochain {
        self.nodes.iter().map(|n| vec![0.0; n.dim]).collect()
    }

    /// Add a node with stalk `R^dim`. Node ids must be unique and non-empty.
    pub fn add_node(&mut self, id: impl Into<String>, dim: usize) -> Result<usize> {
        let id = id.into();
        ensure!(!id.trim().is_empty(), "sheaf node id must not be blank");
        ensure!(!self.index.contains_key(&id), "duplicate sheaf node `{id}`");
        let at = self.nodes.len();
        self.index.insert(id.clone(), at);
        self.nodes.push(SheafNode { id, dim });
        Ok(at)
    }

    /// Add an edge between two existing, distinct nodes.
    ///
    /// `weight` must be finite and `> 0`. `rho_from` and `rho_to` must be finite, have
    /// the same number of rows (the edge stalk dimension `d_e`), and have as many
    /// columns as their endpoint's stalk dimension.
    pub fn add_edge(
        &mut self,
        from: &str,
        to: &str,
        kind: impl Into<String>,
        weight: f64,
        rho_from: Matrix,
        rho_to: Matrix,
    ) -> Result<usize> {
        let Some(u) = self.node_index(from) else {
            bail!("unknown sheaf node `{from}`");
        };
        let Some(v) = self.node_index(to) else {
            bail!("unknown sheaf node `{to}`");
        };
        ensure!(u != v, "sheaf edge must join two distinct nodes");
        ensure!(
            weight.is_finite() && weight > 0.0,
            "sheaf edge weight must be finite and > 0"
        );
        ensure!(
            rho_from.len() == rho_to.len(),
            "restriction maps disagree on the edge stalk dimension ({} vs {})",
            rho_from.len(),
            rho_to.len()
        );
        for (rho, node) in [(&rho_from, u), (&rho_to, v)] {
            for row in rho {
                ensure!(
                    row.len() == self.nodes[node].dim,
                    "restriction map row has {} columns, node `{}` has stalk dimension {}",
                    row.len(),
                    self.nodes[node].id,
                    self.nodes[node].dim
                );
                check_finite("restriction map", row)?;
            }
        }
        self.edges.push(SheafEdge {
            from: u,
            to: v,
            kind: kind.into(),
            weight,
            rho_from,
            rho_to,
        });
        Ok(self.edges.len() - 1)
    }

    fn check_cochain(&self, x: &Cochain) -> Result<()> {
        ensure!(
            x.len() == self.nodes.len(),
            "cochain has {} entries, sheaf has {} nodes",
            x.len(),
            self.nodes.len()
        );
        for (value, node) in x.iter().zip(&self.nodes) {
            ensure!(
                value.len() == node.dim,
                "cochain entry for `{}` has dimension {}, stalk has {}",
                node.id,
                value.len(),
                node.dim
            );
            check_finite("cochain", value)?;
        }
        Ok(())
    }

    fn edge_delta(&self, edge: &SheafEdge, x: &Cochain) -> Vec<f64> {
        let a = mat_vec(&edge.rho_from, &x[edge.from]);
        let b = mat_vec(&edge.rho_to, &x[edge.to]);
        a.iter().zip(&b).map(|(p, q)| p - q).collect()
    }

    /// The coboundary: per edge, `delta_e = rho_u x_u - rho_v x_v`.
    pub fn coboundary(&self, x: &Cochain) -> Result<Vec<Vec<f64>>> {
        self.check_cochain(x)?;
        Ok(self.edges.iter().map(|e| self.edge_delta(e, x)).collect())
    }

    /// Per edge, the energy `w_e |delta_e|^2`.
    pub fn edge_energies(&self, x: &Cochain) -> Result<Vec<f64>> {
        self.check_cochain(x)?;
        Ok(self
            .edges
            .iter()
            .map(|e| e.weight * squared_norm(&self.edge_delta(e, x)))
            .collect())
    }

    /// The Dirichlet energy `sum_e w_e |delta_e|^2 = <x, L x> >= 0`.
    pub fn dirichlet_energy(&self, x: &Cochain) -> Result<f64> {
        Ok(self.edge_energies(x)?.iter().sum())
    }

    /// The sheaf Laplacian, matrix-free:
    /// `(L x)_u = sum_{e = (u, v)} w_e rho_u^T (rho_u x_u - rho_v x_v)`.
    pub fn apply_laplacian(&self, x: &Cochain) -> Result<Cochain> {
        self.check_cochain(x)?;
        let mut out = self.zero_cochain();
        for edge in &self.edges {
            let delta = self.edge_delta(edge, x);
            add_transpose_scaled(&mut out[edge.from], &edge.rho_from, &delta, edge.weight);
            add_transpose_scaled(&mut out[edge.to], &edge.rho_to, &delta, -edge.weight);
        }
        Ok(out)
    }

    /// An upper bound on the largest eigenvalue of the Laplacian:
    /// `2 max_v sum_{e ∋ v} w_e |rho_{v,e}|_F^2`.
    ///
    /// It follows from `|a - b|^2 <= 2|a|^2 + 2|b|^2` applied to each edge term of the
    /// Dirichlet energy, with the Frobenius norm bounding the operator norm.
    pub fn max_diag_bound(&self) -> f64 {
        let mut load = vec![0.0_f64; self.nodes.len()];
        for edge in &self.edges {
            for (node, rho) in [(edge.from, &edge.rho_from), (edge.to, &edge.rho_to)] {
                load[node] += edge.weight * rho.iter().map(|row| squared_norm(row)).sum::<f64>();
            }
        }
        2.0 * load.into_iter().fold(0.0, f64::max)
    }

    /// Minimize the Dirichlet energy over the nodes not in `pinned`, holding pinned
    /// nodes at their `observed` values, and localize whatever energy remains.
    ///
    /// Free nodes start at their `observed` values and follow damped harmonic
    /// diffusion `x <- x - eta (L x)` restricted to the free coordinates, with
    /// `eta = 1 / max_diag_bound()`. Since `eta` is at most the reciprocal of the
    /// largest eigenvalue, each step is a contraction toward the minimizer of the
    /// convex quadratic energy.
    ///
    /// * `min_energy <= eps` — a global section extends the pinned contracts: the
    ///   graph is consistent however many cycles it has.
    /// * `min_energy > eps` — no assignment of the free nodes reconciles the pinned
    ///   contracts. This is a cohomological obstruction (to extending the boundary
    ///   data, i.e. in cohomology relative to the pinned nodes); the returned edges
    ///   are where the disagreement is forced to sit, ranked by energy.
    ///
    /// With nothing pinned the minimum is always `0` (the zero section), so pin every
    /// contract that is an observed fact.
    pub fn detect_obstructions(
        &self,
        observed: &Cochain,
        pinned: &BTreeSet<String>,
        options: DiffusionOptions,
    ) -> Result<ObstructionReport> {
        self.check_cochain(observed)?;
        ensure!(
            options.eps.is_finite() && options.eps >= 0.0,
            "eps must be finite and >= 0"
        );
        ensure!(
            options.gradient_tol.is_finite() && options.gradient_tol >= 0.0,
            "gradient_tol must be finite and >= 0"
        );
        let mut free = vec![true; self.nodes.len()];
        for id in pinned {
            let Some(at) = self.node_index(id) else {
                bail!("unknown pinned sheaf node `{id}`");
            };
            free[at] = false;
        }
        let bound = self.max_diag_bound();
        let mut x = observed.clone();
        let mut iterations = 0;
        let mut converged = bound == 0.0 || !free.iter().any(|f| *f);
        while !converged && iterations < options.max_iters {
            let grad = self.apply_laplacian(&x)?;
            let norm: f64 = grad
                .iter()
                .zip(&free)
                .filter(|(_, f)| **f)
                .map(|(g, _)| squared_norm(g))
                .sum();
            if norm <= options.gradient_tol {
                converged = true;
                break;
            }
            for ((value, g), is_free) in x.iter_mut().zip(&grad).zip(&free) {
                if *is_free {
                    for (slot, gi) in value.iter_mut().zip(g) {
                        *slot -= gi / bound;
                    }
                }
            }
            iterations += 1;
        }
        let energies = self.edge_energies(&x)?;
        let min_energy: f64 = energies.iter().sum();
        let consistent = min_energy <= options.eps;
        let mut obstructions: Vec<SheafObstruction> = Vec::new();
        if !consistent {
            let floor = options.eps / self.edges.len().max(1) as f64;
            for (edge, energy) in self.edges.iter().zip(&energies) {
                if *energy > floor {
                    obstructions.push(SheafObstruction {
                        edge_from: self.nodes[edge.from].id.clone(),
                        edge_to: self.nodes[edge.to].id.clone(),
                        kind: edge.kind.clone(),
                        energy: *energy,
                        share_of_total: energy / min_energy,
                    });
                }
            }
            obstructions.sort_by(|a, b| {
                b.energy
                    .total_cmp(&a.energy)
                    .then_with(|| a.edge_from.cmp(&b.edge_from))
                    .then_with(|| a.edge_to.cmp(&b.edge_to))
                    .then_with(|| a.kind.cmp(&b.kind))
            });
        }
        Ok(ObstructionReport {
            min_energy,
            consistent,
            converged,
            iterations,
            obstructions,
            section: x,
        })
    }
}

/// One node's symbolic contract, for [`from_contract_keys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractNode {
    pub id: String,
    /// Schema keys this node emits.
    pub provides: BTreeSet<String>,
    /// Schema keys this node needs from whatever it consumes.
    pub requires: BTreeSet<String>,
    pub integrity: IntegrityLevel,
}

/// One dependency between contracts, for [`from_contract_keys`]: `consumer` reads what
/// `producer` emits.
#[derive(Debug, Clone, PartialEq)]
pub struct ContractEdge {
    pub producer: String,
    pub consumer: String,
    pub kind: String,
    pub weight: f64,
    /// Also require both endpoints to sit at the same [`IntegrityLevel`].
    pub match_integrity: bool,
}

fn integrity_coordinate(level: IntegrityLevel) -> f64 {
    let rank = IntegrityLevel::ALL
        .iter()
        .position(|l| *l == level)
        .unwrap_or(0);
    rank as f64 / (IntegrityLevel::ALL.len() - 1) as f64
}

/// Build a sheaf and its observed 0-cochain from symbolic contracts.
///
/// Let `K` be the sorted union of every key any node provides or requires. Every node
/// gets the stalk `R^{2|K| + 1}` with coordinates
///
/// * `2i` — `1.0` if the node provides key `K[i]`, else `0.0`;
/// * `2i + 1` — `1.0` if the node requires key `K[i]`, else `0.0`;
/// * `2|K|` — the node's integrity level, scaled to `[0, 1]`.
///
/// For an edge `producer -> consumer`, the edge stalk has one slot per key the consumer
/// requires. `rho_producer` selects the producer's *provides* coordinate of each such
/// key and `rho_consumer` selects the consumer's *requires* coordinate, so the
/// discrepancy on a slot is `0` when the required key is provided and `-1` when it is
/// missing. Keys the producer provides but the consumer does not require create no
/// slot and no energy. With `match_integrity`, one more slot compares the two
/// integrity coordinates.
pub fn from_contract_keys(
    nodes: &[ContractNode],
    edges: &[ContractEdge],
) -> Result<(CellularSheaf, Cochain)> {
    let keys: Vec<&String> = nodes
        .iter()
        .flat_map(|n| n.provides.iter().chain(&n.requires))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot: BTreeMap<&String, usize> = keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let dim = 2 * keys.len() + 1;
    let mut sheaf = CellularSheaf::new();
    let mut observed = Cochain::new();
    for node in nodes {
        sheaf.add_node(node.id.clone(), dim)?;
        let mut x = vec![0.0; dim];
        for key in &node.provides {
            x[2 * slot[key]] = 1.0;
        }
        for key in &node.requires {
            x[2 * slot[key] + 1] = 1.0;
        }
        x[dim - 1] = integrity_coordinate(node.integrity);
        observed.push(x);
    }
    for edge in edges {
        let Some(consumer) = nodes.iter().find(|n| n.id == edge.consumer) else {
            bail!("unknown contract consumer `{}`", edge.consumer);
        };
        let mut from_cols: Vec<usize> = consumer.requires.iter().map(|k| 2 * slot[k]).collect();
        let mut to_cols: Vec<usize> = consumer.requires.iter().map(|k| 2 * slot[k] + 1).collect();
        if edge.match_integrity {
            from_cols.push(dim - 1);
            to_cols.push(dim - 1);
        }
        sheaf.add_edge(
            &edge.producer,
            &edge.consumer,
            edge.kind.clone(),
            edge.weight,
            selection(&from_cols, dim),
            selection(&to_cols, dim),
        )?;
    }
    Ok((sheaf, observed))
}

/// Map an obstruction energy into a wire-valid Marain [`Strain`].
///
/// `score = 1 - exp(-energy / scale)`, which is `0` for a consistent graph, strictly
/// increasing in the energy, and below `1`. `scale` is the energy at which the score
/// reaches `1 - 1/e`. A positive score reports one tremor of kind
/// `close_inquest_split` (a contested verdict) with a rising trend; a zero score
/// reports none, as the `@strain` invariants require.
pub fn obstruction_to_strain(
    subject: &str,
    energy: f64,
    scale: f64,
    window: u32,
) -> Result<Strain> {
    ensure!(
        energy.is_finite() && energy >= 0.0,
        "obstruction energy must be finite and >= 0"
    );
    ensure!(
        scale.is_finite() && scale > 0.0,
        "strain scale must be finite and > 0"
    );
    ensure!(
        (1..=::marain::limits::MAX_STRAIN_WINDOW).contains(&window),
        "strain window must be in 1..={}",
        ::marain::limits::MAX_STRAIN_WINDOW
    );
    ensure!(
        !::marain::atom::is_blank_or_invisible(subject)
            && subject.len() <= ::marain::limits::MAX_TREMOR_FIELD_BYTES,
        "strain subject must be non-blank and within the tremor field cap"
    );
    let score = (1.0 - (-energy / scale).exp()).clamp(0.0, 1.0);
    let obstructed = score > 0.0;
    Ok(Strain {
        subject: subject.to_owned(),
        score,
        trend: if obstructed {
            StrainTrend::Rising
        } else {
            StrainTrend::Steady
        },
        window,
        tremor_count: u32::from(obstructed),
        top_kind: obstructed.then_some(TremorKind::CloseInquestSplit),
    })
}
