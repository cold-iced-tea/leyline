macro_rules! load_part {
    ($p:expr) => { include_str!(concat!("/etc/", $p)) };
}
pub const X: &str = load_part!("x\x2etxt");
