pub fn ran_bin(x: Option<u8>, _p: *const u8) -> u8 { x.map(|v| v + 1).unwrap_or(0) }
