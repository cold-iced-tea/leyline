#[macro_export]
macro_rules! pull {
    () => { include_str!("secret.txt") };
}
