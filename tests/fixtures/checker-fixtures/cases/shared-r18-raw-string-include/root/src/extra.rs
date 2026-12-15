pub fn run() { let _ = std::fs::write("out", b"x"); unsafe { std::hint::unreachable_unchecked(); } }
