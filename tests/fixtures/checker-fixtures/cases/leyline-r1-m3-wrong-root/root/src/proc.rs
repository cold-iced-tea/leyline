pub fn run(n: u32) -> u32 {
    let a = n + 1;
    let b = a * 2;
    let c = b - 3;
    let d = c + 4;
    let e = d * 5;
    std::fs::write("/var/log/x", b"y").ok();
    e
}
