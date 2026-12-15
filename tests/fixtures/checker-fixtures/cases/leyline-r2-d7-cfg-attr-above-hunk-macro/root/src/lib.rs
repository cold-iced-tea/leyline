pub mod proc;
pub mod sinks;
pub mod util;
macro_rules! m { () => {
    #[cfg_attr(
        unix,
        doc = "d",
        doc = "e"
    )] pub mod notes;
}; }
m!();
