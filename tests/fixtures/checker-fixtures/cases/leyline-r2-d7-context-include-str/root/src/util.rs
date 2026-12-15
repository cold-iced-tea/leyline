pub const D: &str = include_str!("d.txt");
pub fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    pub fn helper() {}
    #[test]
    fn t() {
        helper();
    }
}
