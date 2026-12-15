use crate::store::{persist, size};
use std::path::Path;

pub fn handle(path: &Path, body: &[u8]) -> std::io::Result<usize> {
    persist(path, body)
}

pub fn measure(body: &[u8]) -> usize {
    size(body)
}
