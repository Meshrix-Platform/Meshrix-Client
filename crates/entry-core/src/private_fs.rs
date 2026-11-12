//! Private filesystem boundary for durable local stores — the shared
//! no-follow, ownership and atomic-write primitives used by the managed
//! endpoint's config, journal, spool and custody state.

use std::path::Path;

use crate::error::{entry_error, Result};

/// Owned-directory chain under a caller-trusted base: every component
/// between `base` (exclusive) and `path` (inclusive) must be a real
/// directory — a symlink/reparse component fails closed and a missing
/// component is created private. The base itself is caller-trusted (the
/// user's chosen data root may sit under platform alias paths) and is not
/// walked.
pub fn ensure_owned_dir(base: &Path, path: &Path) -> Result<()> {
    let relative = path.strip_prefix(base).map_err(|_| {
        entry_error(
            "private_path_unsafe",
            "The owned path escapes its data root.",
        )
    })?;
    let mut current = base.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(entry_error(
                "private_path_unsafe",
                "The owned path is not canonical.",
            ));
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(entry_error(
                    "private_path_unsafe",
                    "The owned path contains an unsafe link.",
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(entry_error(
                    "private_path_unsafe",
                    "The owned path is not a directory.",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current).map_err(|e| {
                    entry_error(
                        "private_path_unsafe",
                        "The owned directory cannot be created.",
                    )
                    .caused_by(e)
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| {
                            entry_error(
                                "private_path_unsafe",
                                "The owned directory permissions cannot be restricted.",
                            )
                            .caused_by(e)
                        })?;
                }
            }
            Err(e) => {
                return Err(entry_error(
                    "private_path_unsafe",
                    "The owned path cannot be inspected.",
                )
                .caused_by(e));
            }
        }
    }
    Ok(())
}

/// Managed-owned read boundary: the leaf must be a real regular file — a
/// symlink/reparse leaf is refused and the OPENED handle is verified, not
/// merely a prior lstat. Callers map the error.
pub fn open_owned_file(path: &Path) -> std::io::Result<std::fs::File> {
    // Refuse a symlink leaf before opening — the opened-handle checks
    // below verify what was reached, this keeps the link itself from ever
    // being followed (Windows opens follow reparse points).
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsafe symlink",
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0
            || (stat.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Storage::FileSystem::{
            FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let mut info = windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            if GetFileInformationByHandleEx(
                windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
                FileAttributeTagInfo,
                &mut info as *mut _ as *mut _,
                std::mem::size_of_val(&info) as u32,
            )
            .is_ok()
                && (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
        }
    }
    Ok(file)
}

/// Atomic private-file write shared by durable client stores: tmp + rename,
/// restrictive directory/file permissions on Unix. Callers map the error.
pub fn atomic_write(path: &Path, body: &[u8]) -> Result<()> {
    private_write_atomic(path, body)
}

/// Durable private write: create-missing with restrictive permissions from
/// the outset, refuse unsafe symlinks, flush file and parent directory, and
/// rename over the target — a unique temporary name per attempt so parallel
/// writers cannot race on a fixed path.
pub fn private_write_atomic(path: &Path, body: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| entry_error("private_write_failed", "The write path has no parent."))?;
    std::fs::create_dir_all(parent).map_err(|e| {
        entry_error(
            "private_write_failed",
            "The write directory cannot be created.",
        )
        .caused_by(e)
    })?;
    // A symlinked parent must be refused before permissions or writes are
    // applied — create_dir_all would otherwise follow it into foreign
    // storage.
    if let Ok(meta) = std::fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "private_write_refused",
                "The write directory is an unsafe symlink.",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            entry_error(
                "private_write_failed",
                "The write directory permissions cannot be restricted.",
            )
            .caused_by(e)
        })?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "private_write_refused",
                "The write path is an unsafe symlink.",
            ));
        }
    }
    let base_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "record".to_string());
    let mut temporary = path.to_path_buf();
    let mut file = loop {
        use rand::RngCore;
        let mut bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut bytes);
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        temporary.set_file_name(format!(".{base_name}.{suffix}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary) {
            Ok(file) => break file,
            // A random-suffix collision just mints another name; there is no
            // attempt budget — any other error fails the write.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(entry_error(
                    "private_write_failed",
                    "The temporary file cannot be created.",
                )
                .caused_by(e));
            }
        }
    };
    let result = (|| -> Result<()> {
        use std::io::Write;
        file.write_all(body)
            .map_err(|e| entry_error("private_write_failed", "The write failed.").caused_by(e))?;
        file.sync_all().map_err(|e| {
            entry_error("private_write_failed", "The write could not be flushed.").caused_by(e)
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        // Clean only the temporary this call created.
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&temporary);
            return Err(entry_error(
                "private_write_refused",
                "The write path is an unsafe symlink.",
            ));
        }
    }
    if let Err(error) = std::fs::rename(&temporary, path).map_err(|e| {
        entry_error("private_write_failed", "The write could not be committed.").caused_by(e)
    }) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    // Flush the parent so the rename itself is durable.
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent).map_err(|e| {
            entry_error(
                "private_write_failed",
                "The write directory could not be opened.",
            )
            .caused_by(e)
        })?;
        dir.sync_all().map_err(|e| {
            entry_error(
                "private_write_failed",
                "The write directory could not be flushed.",
            )
            .caused_by(e)
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o777 != 0o600 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                    |e| {
                        entry_error(
                            "private_write_refused",
                            "The record permissions cannot be restricted.",
                        )
                        .caused_by(e)
                    },
                )?;
            }
        }
    }
    Ok(())
}
