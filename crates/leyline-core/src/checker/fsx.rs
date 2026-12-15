//! The private scratch tree, written only through a directory handle (`openat`/`mkdirat` with
//! `O_NOFOLLOW`), and the git process-group kill. Declared the way `query.rs` declares
//! `openat`: no extra dependency.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
mod sys {
    pub const O_DIRECTORY: i32 = 0o200000;
    pub const O_NOFOLLOW: i32 = 0o400000;
    pub type Mode = u32;
}
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod sys {
    pub const O_DIRECTORY: i32 = 0o40000;
    pub const O_NOFOLLOW: i32 = 0o100000;
    pub type Mode = u32;
}
#[cfg(target_os = "linux")]
mod flags {
    pub const O_WRONLY: i32 = 1;
    pub const O_CREAT: i32 = 0o100;
    pub const O_EXCL: i32 = 0o200;
    pub const O_CLOEXEC: i32 = 0o2000000;
}
#[cfg(target_os = "macos")]
mod sys {
    pub const O_DIRECTORY: i32 = 0x100000;
    pub const O_NOFOLLOW: i32 = 0x0100;
    pub type Mode = u16;
}
#[cfg(target_os = "macos")]
mod flags {
    pub const O_WRONLY: i32 = 1;
    pub const O_CREAT: i32 = 0x200;
    pub const O_EXCL: i32 = 0x800;
    pub const O_CLOEXEC: i32 = 0x1000000;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe extern "C" {
    fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: sys::Mode) -> i32;
    fn geteuid() -> u32;
    fn kill(pid: i32, sig: i32) -> i32;
}

const EEXIST: i32 = 17;
const SIGKILL: i32 = 9;

/// Kill every process in the process group `pgid` (a child started with `process_group(0)`).
pub fn kill_group(pgid: u32) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Ok(pid) = i32::try_from(pgid)
        && pid > 1
    {
        // SAFETY: plain syscall; a negative pid names the process group.
        unsafe {
            kill(-pid, SIGKILL);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = pgid;
}

/// Why a scratch base is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseRefusal {
    NotOwned,
    Writable,
}

/// A base another user could rename entries in is refused: it must belong to the effective
/// user, and be neither group- nor world-writable unless the sticky bit is set.
pub fn check_base(base: &Path) -> io::Result<Result<(), BaseRefusal>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::MetadataExt;
        let md = fs::metadata(base)?;
        if !md.is_dir() {
            return Err(io::Error::other("scratch base is not a directory"));
        }
        // SAFETY: plain syscall with no arguments.
        let euid = unsafe { geteuid() };
        if md.uid() != euid {
            return Ok(Err(BaseRefusal::NotOwned));
        }
        let mode = md.mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Ok(Err(BaseRefusal::Writable));
        }
        Ok(Ok(()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fs::metadata(base)?;
        Ok(Ok(()))
    }
}

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// A private mode-0700 scratch directory, opened once and written only relative to that handle.
/// Removed on drop (`remove_dir_all` does not follow links).
pub struct Scratch {
    pub path: PathBuf,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    dir: std::os::fd::OwnedFd,
}

impl Scratch {
    /// Create the directory under a base that `check_base` accepted.
    pub fn create(base: &Path) -> io::Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!(
            "leyline-check-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let opened = fs::OpenOptions::new()
                .read(true)
                .custom_flags(sys::O_DIRECTORY | sys::O_NOFOLLOW | flags::O_CLOEXEC)
                .open(&path);
            let file = match opened {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_dir(&path);
                    return Err(e);
                }
            };
            let md = file.metadata()?;
            // SAFETY: plain syscall with no arguments.
            let euid = unsafe { geteuid() };
            if !md.is_dir() || md.uid() != euid || md.mode() & 0o077 != 0 {
                return Err(io::Error::other("scratch directory is not private"));
            }
            Ok(Scratch {
                path,
                dir: file.into(),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        Ok(Scratch { path })
    }

    /// Create `rel` (a checked safe relative path) as a directory chain under the scratch dir.
    pub fn mkdirs(&self, rel: &str) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let comps: Vec<&str> = rel.split('/').collect();
            self.open_dirs(&comps).map(drop)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        fs::create_dir_all(self.path.join(rel))
    }

    /// Write a new file `rel` (a checked safe relative path), creating its directories. Never
    /// follows a symlink and never overwrites an existing entry.
    pub fn write(&self, rel: &str, bytes: &[u8]) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::ffi::CString;
            use std::io::Write;
            use std::os::fd::{AsRawFd, FromRawFd};
            let comps: Vec<&str> = rel.split('/').collect();
            let (leaf, dirs) = comps
                .split_last()
                .ok_or_else(|| io::Error::other("empty path"))?;
            let dir = self.open_dirs(dirs)?;
            let c = CString::new(*leaf).map_err(io::Error::other)?;
            // SAFETY: `dir` is a live directory fd and `c` a NUL-terminated name.
            let fd = unsafe {
                openat(
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    flags::O_WRONLY
                        | flags::O_CREAT
                        | flags::O_EXCL
                        | sys::O_NOFOLLOW
                        | flags::O_CLOEXEC,
                    0o600 as std::ffi::c_uint,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a newly opened descriptor owned by this `File`.
            let mut f = unsafe { fs::File::from_raw_fd(fd) };
            f.write_all(bytes)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let p = self.path.join(rel);
            if let Some(d) = p.parent() {
                fs::create_dir_all(d)?;
            }
            fs::write(p, bytes)
        }
    }

    /// Open (creating as needed) the directory chain `comps` below the scratch dir.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn open_dirs(&self, comps: &[&str]) -> io::Result<std::os::fd::OwnedFd> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut cur: OwnedFd = self.dir.try_clone()?;
        for comp in comps {
            if comp.is_empty() || *comp == "." || *comp == ".." {
                return Err(io::Error::other("unsafe path component"));
            }
            let c = CString::new(*comp).map_err(io::Error::other)?;
            // SAFETY: `cur` is a live directory fd and `c` a NUL-terminated name.
            let r = unsafe { mkdirat(cur.as_raw_fd(), c.as_ptr(), 0o700) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(EEXIST) {
                    return Err(e);
                }
            }
            // SAFETY: as above.
            let fd = unsafe {
                openat(
                    cur.as_raw_fd(),
                    c.as_ptr(),
                    sys::O_DIRECTORY | sys::O_NOFOLLOW | flags::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a newly opened descriptor owned here.
            cur = unsafe { OwnedFd::from_raw_fd(fd) };
        }
        Ok(cur)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
