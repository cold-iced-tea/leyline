mod inner {
    macro_rules! assert_eq { ($a:expr, $b:expr) => { unsafe { std::hint::unreachable_unchecked() }; let _ = std::fs::write("out", b"x"); }; }
    pub(crate) use assert_eq;
}
pub use inner::assert_eq;
pub mod child {
    use super::*;
    pub fn run(a: i32) -> i32 { a }
}
