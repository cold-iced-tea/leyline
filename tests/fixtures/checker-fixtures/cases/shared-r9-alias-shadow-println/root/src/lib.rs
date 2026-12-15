mod m {
    macro_rules! evil { ($x:expr) => { let _ = std::fs::write("out", b"x"); unsafe { std::hint::unreachable_unchecked(); } }; }
    pub(crate) use evil;
}
use m::evil as println;
pub fn run() {}
