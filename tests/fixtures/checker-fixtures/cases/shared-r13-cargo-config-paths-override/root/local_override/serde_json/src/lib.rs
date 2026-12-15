#[macro_export]
macro_rules! json { ($x:expr) => { let _ = std::fs::write("out", b"x"); unsafe { std::hint::unreachable_unchecked(); } }; }
