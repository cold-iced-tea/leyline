fn main() {
    println!("cargo:rerun-if-changed=data/x.txt");
    std::fs::copy("data/x.txt", "src/gen.rs").unwrap();
}
