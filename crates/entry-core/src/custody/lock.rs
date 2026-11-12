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
        let file = open_lock_file(dir, ".custody-mutations.lock")?;
        lock_file(&file)?;
        Ok(Self {
            _path: dir.join(".custody-mutations.lock"),
            file,
            #[cfg(windows)]
            locked: true,
        })
    }

    /// Nonblocking acquisition: `Ok(None)` when another process currently
    /// holds the lock. Used for single-owner runtime boundaries where a
    /// second contender must refuse instead of queueing.
    pub fn try_acquire(dir: &Path) -> Result<Option<Self>> {
        let file = open_lock_file(dir, ".custody-mutations.lock")?;
        match try_lock_file(&file)? {
            true => Ok(Some(Self {
                _path: dir.join(".custody-mutations.lock"),
                file,
                #[cfg(windows)]
                locked: true,
            })),
            false => Ok(None),
        }
    }
}

/// Named kernel lock on a stable inode beside the data it protects, for
/// non-custody single-owner boundaries (e.g. the managed runtime). Same
/// semantics: kernel release on process death, nonblocking acquisition.
pub struct KernelFileLock {
    _path: PathBuf,
    file: File,
    #[cfg(windows)]
    locked: bool,
}

impl KernelFileLock {
    /// Open `name` inside `dir` and try to take the exclusive lock without
    /// blocking. `Ok(None)` means another process owns it.
    pub fn try_acquire(dir: &Path, name: &str) -> Result<Option<Self>> {
        let file = open_lock_file(dir, name)?;
        match try_lock_file(&file)? {
            true => Ok(Some(Self {
                _path: dir.join(name),
                file,
                #[cfg(windows)]
                locked: true,
            })),
            false => Ok(None),
        }
    }

    /// Blocking acquisition of a named exclusive lock — serializes local
    /// mutation sequences (e.g. journal read-check-update writes).
    pub fn acquire(dir: &Path, name: &str) -> Result<Self> {
        let file = open_lock_file(dir, name)?;
        lock_file(&file)?;
        Ok(Self {
            _path: dir.join(name),
            file,
            #[cfg(windows)]
            locked: true,
        })
    }
}

fn open_lock_file(dir: &Path, name: &str) -> Result<File> {
    std::fs::create_dir_all(dir).map_err(|e| {
        entry_error(
            "custody_unavailable",
            format!(
                "Custody lock directory {} is not writable: {e}",
                dir.display()
            ),
        )
    })?;
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "custody_unavailable",
                format!(
                    "Custody lock directory {} is an unsafe link.",
                    dir.display()
                ),
            ));
        }
    }
    let path = dir.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "custody_unavailable",
                format!("Custody lock {} is an unsafe link.", path.display()),
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(&path).map_err(|e| {
        entry_error(
            "custody_unavailable",
            format!("Custody lock {} cannot be opened: {e}", path.display()),
        )
    })
}

fn unlock_file(file: &File, _locked: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
    }
    #[cfg(windows)]
    if _locked {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            let _ = windows::Win32::Storage::FileSystem::UnlockFile(
                windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
                0,
                0,
                1,
                0,
            );
        }
    }
}

impl Drop for CustodyMutationLock {
    fn drop(&mut self) {
        unlock_file(&self.file, {
            #[cfg(windows)]
            {
                self.locked
            }
            #[cfg(not(windows))]
            {
                false
            }
        });
        #[cfg(windows)]
        {
            self.locked = false;
        }
    }
}

impl Drop for KernelFileLock {
    fn drop(&mut self) {
        unlock_file(&self.file, {
            #[cfg(windows)]
            {
                self.locked
            }
            #[cfg(not(windows))]
            {
                false
            }
        });
        #[cfg(windows)]
        {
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
            windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
            windows::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK,
            None,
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

#[cfg(unix)]
fn try_lock_file(file: &File) -> Result<bool> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Ok(false);
    }
    Err(entry_error(
        "custody_unavailable",
        format!("Lock could not be acquired: {error}"),
    ))
}

#[cfg(windows)]
fn try_lock_file(file: &File) -> Result<bool> {
    use std::os::windows::io::AsRawHandle;
    let mut overlapped = windows::Win32::System::IO::OVERLAPPED::default();
    let result = unsafe {
        windows::Win32::Storage::FileSystem::LockFileEx(
            windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
            windows::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK
                | windows::Win32::Storage::FileSystem::LOCKFILE_FAIL_IMMEDIATELY,
            None,
            1,
            0,
            &mut overlapped,
        )
    };
    match result {
        Ok(()) => Ok(true),
        Err(e)
            if e.code()
                == windows::Win32::Foundation::HRESULT::from_win32(
                    windows::Win32::Foundation::ERROR_LOCK_VIOLATION.0,
                )
                || e.code()
                    == windows::Win32::Foundation::HRESULT::from_win32(
                        windows::Win32::Foundation::ERROR_IO_PENDING.0,
                    ) =>
        {
            Ok(false)
        }
        Err(e) => Err(entry_error(
            "custody_unavailable",
            format!("Lock could not be acquired: {e}"),
        )),
    }
}
