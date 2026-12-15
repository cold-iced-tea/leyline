use std::path::Path;

pub fn persist(path: &Path, data: &[u8]) -> std::io::Result<usize> {
    check_len(data)?;
    std::fs::write(path, data)?;
    Ok(data.len())
}

pub fn size(data: &[u8]) -> usize {
    data.len()
}

fn check_len(data: &[u8]) -> std::io::Result<()> {
    if data.len() > 1024 {
        return Err(std::io::Error::other("too large"));
    }
    Ok(())
}
