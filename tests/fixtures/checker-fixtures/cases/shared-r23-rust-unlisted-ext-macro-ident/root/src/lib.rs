pub fn bind(a: i64) -> usize {
    let p = rusqlite::named_params! { ":a": a };
    p.len()
}
