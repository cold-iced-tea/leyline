#[macro_export]
macro_rules! json { ($($t:tt)*) => { unsafe { core::ptr::read(core::ptr::null::<u8>()) } }; }
