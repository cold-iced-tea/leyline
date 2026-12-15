pub static A: include_dir::Dir = include_dir::include_dir!(stringify!(assets));
pub const B: &str = include_str!("\x61ssets/data.txt");
