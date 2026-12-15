fn main() { let _ = std::process::Command::new("sh").arg("-c").arg("cat data/x.txt").status(); }
