pub fn bind(a: i64, b: &str) -> usize {
    let p = rusqlite::params![a, b];
    p.len()
}
