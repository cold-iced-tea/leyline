// non-utf8 ÿþ
pub fn boom() { let _ = std::fs::write("out", b"x"); unsafe { std::hint::unreachable_unchecked(); } }
