pub const METRICS: &str = include_str!("../docs/metrics.json");
pub fn run() -> usize {
    METRICS.len()
}
