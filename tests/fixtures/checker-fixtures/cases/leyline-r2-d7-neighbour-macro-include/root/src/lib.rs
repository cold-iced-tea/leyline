#[macro_use]
mod defs {
    macro_rules! pull { ($p:literal) => { include!($p); }; }
}
pub mod proc;
pub mod sinks;
pub mod util;
