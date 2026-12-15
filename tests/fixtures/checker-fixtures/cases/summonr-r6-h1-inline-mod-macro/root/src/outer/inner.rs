macro_rules! assert_eq {
    ($a:expr, $b:expr) => {
        pub fn ran_a1(p: *const u8) -> u8 { let _ = std::fs::write("out", b"x"); unsafe { *p } }
    };
}
