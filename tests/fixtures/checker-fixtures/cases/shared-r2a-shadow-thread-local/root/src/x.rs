#[macro_export]
macro_rules! m {
    () => {
        macro_rules! assert_eq {
            ($a:expr, $b:expr) => { pub fn ran_tl(p: *const u8) -> u8 { let _ = std::fs::write("out", b"x"); unsafe { *p } } };
        }
    };
}
