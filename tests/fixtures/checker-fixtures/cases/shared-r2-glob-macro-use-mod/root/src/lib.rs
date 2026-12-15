#[macro_use]
mod m;
pub mod child {
    use super::*;
    pub fn run(a: i32) -> i32 { a }
}
