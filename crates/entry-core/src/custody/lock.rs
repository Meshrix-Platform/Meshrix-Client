//! Cross-process serialization for conditional custody mutations — one
//! kernel-held lock per custody backing directory. File locks are released
//! by the kernel on process death, so no stale-lock recovery is needed:
//! a holder that crashes cannot strand the serialization boundary.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::error::{entry_error, Result};

/// Exclusive cross-process lock held while a conditional custody mutation
/// (create-if-absent, compare-and-delete) inspects and mutates a slot.
/// The lock file lives next to the custody data so the same backing store
/// always serializes on the same inode.
pub struct CustodyMutationLock {
    _path: PathBuf,
    file: File,
    #[cfg(windows)]
    locked: bool,
}

impl CustodyMutationLock {
    /// Acquire the mutation lock for the custody store rooted at `dir`,
    /// blocking until any current holder releases it.
    pub fn acquire(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| {
            entry_error(
                "custody_unavailable",
                format!(
                    "Custody lock directory {} is not writable: {e}",
                    dir.display()
                ),
            )
        })?;
        let path = dir.join(".custody-mutations.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| {
                entry_error(
                    "custody_unavailable",
                    format!("Custody lock {} cannot be opened: {e}", path.display()),
                )
            })?;
        lock_file(&file)?;
        Ok(Self {
            _path: path,
            file,
            #[cfg(windows)]
            locked: true,
        })
    }
}

impl Drop for CustodyMutationLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        #[cfg(windows)]
        if self.locked {
            let mut overlapped = windows::Win32::System::IO::OVERLAPPED::default();
            unsafe {
                let _ = windows::Win32::Storage::FileSystem::UnlockFile(
                    windows::Win32::Foundation::HANDLE(self.file.as_raw_handle() as *mut _),
                    0,
                    0,
                    1,
                    0,
                    &mut overlapped,
                );
            }
            self.locked = false;
        }
    }
}

#[cfg(unix)]
fn lock_file(file: &File) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(entry_error(
            "custody_unavailable",
            format!(
                "Custody mutation lock could not be acquired: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn lock_file(file: &File) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    let mut overlapped = windows::Win32::System::IO::OVERLAPPED::default();
    unsafe {
        windows::Win32::Storage::FileSystem::LockFileEx(
            windows::Win32::Foundation::HANDLE(self.file.as_raw_handle() as *mut _),
            windows::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK.0,
            0,
            1,
            0,
            &mut overlapped,
        )
        .map_err(|e| {
            entry_error(
                "custody_unavailable",
                format!("Custody mutation lock could not be acquired: {e}"),
            )
        })?;
    }
    Ok(())
}
