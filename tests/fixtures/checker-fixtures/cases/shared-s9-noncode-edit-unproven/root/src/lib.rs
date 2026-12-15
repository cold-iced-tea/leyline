pub fn a() -> u32 { 1 }
pub const DYN: &str = include_str!(concat!(env!("OUT_DIR"), "/template.txt"));
