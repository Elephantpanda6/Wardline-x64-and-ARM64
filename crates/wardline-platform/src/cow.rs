use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::PlatformError;

const DIFF_DOMAIN: &[u8] = b"wardline.pe_och.cow_diff.v1\0";
const SKIPPED_ROOT_NAMES: &[&str] = &[".wardline", ".git", "target", "node_modules"];
const HARDLINK_BLOCKED_MSG: &str = "hardlinked files (nlink > 1) are blocked";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowStrategy {
    RefsBlockClone,
    ApfsClonefile,
    LinuxFiclone,
    BsdCopyFileRange,
    SafeCopyFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub rel_path: String,
    pub before_blake3_hex: Option<String>,
    pub after_blake3_hex: Option<String>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub added: Vec<FileDiffEntry>,
    pub modified: Vec<FileDiffEntry>,
    pub deleted: Vec<FileDiffEntry>,
    pub diff_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReport {
    pub strategy: CowStrategy,
    pub files_written: usize,
    pub files_deleted: usize,
    pub diff_digest_hex: String,
}

/// Cross-OS transactional shadow workspace backed by OS-native CoW cloning where available.
/// Uncommitted instances clean up their shadow directory automatically on drop.
pub struct ShadowWorkspace {
    base_dir: PathBuf,
    shadow_dir: PathBuf,
    strategy: CowStrategy,
    baseline: BTreeMap<String, ([u8; 32], u64)>,
    finalized: bool,
}

impl Drop for ShadowWorkspace {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = fs::remove_dir_all(&self.shadow_dir);
        }
    }
}

fn is_skipped_root_segment(seg: &str) -> bool {
    SKIPPED_ROOT_NAMES
        .iter()
        .any(|skipped| seg.eq_ignore_ascii_case(skipped))
}

fn should_skip_root_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(is_skipped_root_segment)
}

fn check_not_skipped_root_rel(rel: &str) -> Result<(), PlatformError> {
    if let Some(first) = rel.split('/').find(|s| !s.is_empty()) {
        if is_skipped_root_segment(first) {
            return Err(PlatformError::Denied(format!(
                "protected root path '{first}' cannot be modified via shadow workspace: '{rel}'"
            )));
        }
    }
    Ok(())
}

fn create_owner_only_temp_dir(path: &Path) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
        if let Err(e) = crate::acl::protect_path_owner_only(path) {
            let _ = fs::remove_dir_all(path);
            return Err(e);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        fs::create_dir(path)?;
        if let Err(e) = crate::acl::protect_path_owner_only(path) {
            let _ = fs::remove_dir_all(path);
            return Err(e);
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(path)?;
        Ok(())
    }
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

#[cfg(windows)]
fn open_verified_regular_read(path: &Path) -> Result<fs::File, PlatformError> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{
        GetLastError, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, OPEN_EXISTING,
    };

    let wpath: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    let file = unsafe { fs::File::from_raw_handle(h as _) };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(PlatformError::ReparseBlocked(format!(
            "NTFS reparse point blocked while hashing '{}'",
            path.display()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(PlatformError::Denied(format!(
            "cannot hash directory '{}'",
            path.display()
        )));
    }
    if info.nNumberOfLinks > 1 {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }
    Ok(file)
}

#[cfg(unix)]
fn open_verified_regular_read(path: &Path) -> Result<fs::File, PlatformError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PlatformError::Denied("embedded NUL in path".into()))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        let is_symlink_err = err.raw_os_error() == Some(libc::ELOOP);
        #[cfg(target_os = "freebsd")]
        let is_symlink_err = is_symlink_err || err.raw_os_error() == Some(libc::EMLINK);
        if is_symlink_err {
            return Err(PlatformError::ReparseBlocked(format!(
                "symlink blocked while hashing '{}'",
                path.display()
            )));
        }
        return Err(PlatformError::Io(err));
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFLNK {
        return Err(PlatformError::ReparseBlocked(format!(
            "symlink blocked while hashing '{}'",
            path.display()
        )));
    }
    if ftype != libc::S_IFREG {
        return Err(PlatformError::Denied(format!(
            "cannot hash non-regular file '{}'",
            path.display()
        )));
    }
    #[allow(clippy::unnecessary_cast)]
    let nlink = st.st_nlink as u64;
    if nlink > 1 {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }
    Ok(file)
}

/// Returns `Ok(true)` if `path` is a regular (non-directory, non-reparse) file with
/// more than one hard link (`nlink > 1`). Does not follow symlinks or reparse points.
#[cfg(windows)]
pub fn is_hardlinked_file(path: &Path) -> std::io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wpath: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
    let err = if ok == 0 {
        Some(unsafe { GetLastError() })
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(h);
    }
    if let Some(code) = err {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 {
        return Ok(false);
    }
    Ok(info.nNumberOfLinks > 1)
}

/// Returns `Ok(true)` if `path` is a regular (non-directory, non-symlink) file with
/// more than one hard link (`nlink > 1`). Does not follow symlinks.
#[cfg(unix)]
pub fn is_hardlinked_file(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    Ok(meta.nlink() > 1)
}

fn hash_file_blake3(path: &Path) -> Result<([u8; 32], u64), PlatformError> {
    let mut file = open_verified_regular_read(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(PlatformError::Io(e)),
        }
    }
    Ok((*hasher.finalize().as_bytes(), total))
}

#[cfg(windows)]
fn win_is_reparse_attributes(path: &Path) -> Result<Option<u32>, PlatformError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};

    let wpath: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(wpath.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            err as i32,
        )));
    }
    Ok(Some(attrs))
}

#[cfg(windows)]
fn win_open_no_follow_verify(path: &Path) -> Result<(), PlatformError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wpath: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
    let err = if ok == 0 {
        Some(unsafe { GetLastError() })
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(h);
    }
    if let Some(code) = err {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            code as i32,
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(PlatformError::ReparseBlocked(format!(
            "NTFS reparse point / junction blocked: '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Strictly checks that `path` exists and is NOT a symlink, NTFS junction, or reparse point.
fn assert_path_not_reparse(path: &Path) -> Result<fs::Metadata, PlatformError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PlatformError::ReparseBlocked(format!(
            "symlink/reparse blocked in shadow workspace: '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::ReparseBlocked(format!(
                "NTFS reparse point / junction blocked: '{}'",
                path.display()
            )));
        }
        if let Some(attrs) = win_is_reparse_attributes(path)? {
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(PlatformError::ReparseBlocked(format!(
                    "NTFS reparse point / junction blocked (GetFileAttributesW): '{}'",
                    path.display()
                )));
            }
        }
        win_open_no_follow_verify(path)?;
    }
    Ok(meta)
}

/// Returns `Ok(true)` if `path` is a symlink/junction/reparse point, `Ok(false)` if clean.
fn is_reparse_or_symlink(path: &Path) -> Result<bool, PlatformError> {
    match assert_path_not_reparse(path) {
        Ok(_) => Ok(false),
        Err(PlatformError::ReparseBlocked(_)) => Ok(true),
        Err(e) => Err(e),
    }
}

/// Verifies `root` and every existing ancestor/leaf component along `rel` inside `root`
/// are free of symlinks, NTFS junctions, and reparse points.
fn verify_rel_path_no_reparse(root: &Path, rel: &str) -> Result<(), PlatformError> {
    let _ = assert_path_not_reparse(root)?;
    let mut cur = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(_) => {
                let _ = assert_path_not_reparse(&cur)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                #[cfg(windows)]
                {
                    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                    if let Some(attrs) = win_is_reparse_attributes(&cur)? {
                        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            return Err(PlatformError::ReparseBlocked(format!(
                                "NTFS reparse point / junction blocked: '{}'",
                                cur.display()
                            )));
                        }
                    }
                }
                break;
            }
            Err(e) => return Err(PlatformError::Io(e)),
        }
    }
    Ok(())
}

/// Verifies every directory and file inside `dir` (including `dir` itself) has no symlinks/reparse points.
fn verify_tree_no_reparse(dir: &Path) -> Result<(), PlatformError> {
    let meta = assert_path_not_reparse(dir)?;
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let entry_meta = assert_path_not_reparse(&p)?;
        if entry_meta.is_dir() {
            verify_tree_no_reparse(&p)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn clone_file_cow_impl(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    use std::fs::File;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{
        GetLastError, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceW, GetFileInformationByHandle, GetVolumePathNameW,
        SetEndOfFile, SetFilePointerEx, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, OPEN_ALWAYS,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x0009_8344;

    #[repr(C)]
    struct DuplicateExtentsData {
        file_handle: HANDLE,
        source_file_offset: i64,
        target_file_offset: i64,
        byte_count: i64,
    }

    fn to_wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let src_meta = assert_path_not_reparse(src)?;
    if !src_meta.is_file() {
        return Err(PlatformError::Denied(format!(
            "clone_file_cow source '{}' is not a regular file",
            src.display()
        )));
    }
    if is_hardlinked_file(src)? {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }
    if fs::symlink_metadata(dst).is_ok() {
        let dst_meta = assert_path_not_reparse(dst)?;
        if dst_meta.is_dir() {
            return Err(PlatformError::Denied(format!(
                "clone_file_cow destination '{}' is a directory",
                dst.display()
            )));
        }
        if is_hardlinked_file(dst)? {
            return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
        }
    }

    let wsrc = to_wide_z(src);
    let src_h = unsafe {
        CreateFileW(
            wsrc.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if src_h == INVALID_HANDLE_VALUE {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    let mut src_file = unsafe { File::from_raw_handle(src_h as _) };

    let mut src_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(src_file.as_raw_handle() as HANDLE, &mut src_info) } == 0
    {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    if (src_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(PlatformError::ReparseBlocked(format!(
            "source '{}' is an NTFS reparse point",
            src.display()
        )));
    }
    if (src_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(PlatformError::Denied(format!(
            "source '{}' is a directory",
            src.display()
        )));
    }
    if src_info.nNumberOfLinks > 1 {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }
    let src_len = ((src_info.nFileSizeHigh as u64) << 32) | (src_info.nFileSizeLow as u64);

    let wdst = to_wide_z(dst);
    let dst_h = unsafe {
        CreateFileW(
            wdst.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if dst_h == INVALID_HANDLE_VALUE {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    let mut dst_file = unsafe { File::from_raw_handle(dst_h as _) };

    let mut dst_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(dst_file.as_raw_handle() as HANDLE, &mut dst_info) } == 0
    {
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32,
        )));
    }
    if (dst_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(PlatformError::ReparseBlocked(format!(
            "destination '{}' is an NTFS reparse point",
            dst.display()
        )));
    }
    if (dst_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(PlatformError::Denied(format!(
            "destination '{}' is a directory",
            dst.display()
        )));
    }
    if dst_info.nNumberOfLinks > 1 {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }

    if src_len == 0 {
        dst_file.set_len(0)?;
        return Ok(CowStrategy::SafeCopyFallback);
    }

    let cluster_size: u64 = {
        let mut vol_buf = vec![0u16; wdst.len().max(260) + 1];
        let vol_ok = unsafe {
            GetVolumePathNameW(wdst.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32)
        };
        let mut spc: u32 = 0;
        let mut bps: u32 = 0;
        let mut fc: u32 = 0;
        let mut tc: u32 = 0;
        let root_ptr = if vol_ok != 0 {
            vol_buf.as_ptr()
        } else {
            std::ptr::null()
        };
        if unsafe { GetDiskFreeSpaceW(root_ptr, &mut spc, &mut bps, &mut fc, &mut tc) } != 0
            && spc > 0
            && bps > 0
        {
            u64::from(spc) * u64::from(bps)
        } else {
            65536
        }
    };

    let aligned_len = src_len
        .checked_next_multiple_of(cluster_size)
        .unwrap_or(src_len);

    if let (Ok(aligned_i64), Ok(exact_i64)) = (i64::try_from(aligned_len), i64::try_from(src_len)) {
        let pre_ok = unsafe {
            SetFilePointerEx(
                dst_file.as_raw_handle() as HANDLE,
                aligned_i64,
                std::ptr::null_mut(),
                FILE_BEGIN,
            ) != 0
                && SetEndOfFile(dst_file.as_raw_handle() as HANDLE) != 0
        };

        if pre_ok {
            let dup = DuplicateExtentsData {
                file_handle: src_file.as_raw_handle() as HANDLE,
                source_file_offset: 0,
                target_file_offset: 0,
                byte_count: aligned_i64,
            };
            let mut bytes_returned: u32 = 0;
            let ioctl_ok = unsafe {
                DeviceIoControl(
                    dst_file.as_raw_handle() as HANDLE,
                    FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                    (&dup as *const DuplicateExtentsData).cast(),
                    std::mem::size_of::<DuplicateExtentsData>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };

            if ioctl_ok != 0 {
                let eof_ok = unsafe {
                    SetFilePointerEx(
                        dst_file.as_raw_handle() as HANDLE,
                        exact_i64,
                        std::ptr::null_mut(),
                        FILE_BEGIN,
                    ) != 0
                        && SetEndOfFile(dst_file.as_raw_handle() as HANDLE) != 0
                };
                if !eof_ok {
                    dst_file.set_len(src_len)?;
                }
                return Ok(CowStrategy::RefsBlockClone);
            }
        }
    }

    dst_file.set_len(0)?;
    dst_file.seek(SeekFrom::Start(0))?;
    src_file.seek(SeekFrom::Start(0))?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.flush()?;
    Ok(CowStrategy::SafeCopyFallback)
}

#[cfg(unix)]
fn unix_validate_clone_endpoints(
    src: &Path,
    dst: &Path,
) -> Result<(fs::Metadata, bool), PlatformError> {
    use std::os::unix::fs::MetadataExt;

    let src_meta = assert_path_not_reparse(src)?;
    if !src_meta.is_file() {
        return Err(PlatformError::Denied(format!(
            "clone_file_cow source '{}' is not a regular file",
            src.display()
        )));
    }
    if src_meta.nlink() > 1 {
        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
    }
    let dst_exists = match fs::symlink_metadata(dst) {
        Ok(_) => {
            let dst_meta = assert_path_not_reparse(dst)?;
            if dst_meta.is_dir() {
                return Err(PlatformError::Denied(format!(
                    "clone_file_cow destination '{}' is a directory",
                    dst.display()
                )));
            }
            if !dst_meta.is_file() {
                return Err(PlatformError::Denied(format!(
                    "clone_file_cow destination '{}' is not a regular file",
                    dst.display()
                )));
            }
            if dst_meta.nlink() > 1 {
                return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
            }
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(PlatformError::Io(e)),
    };
    Ok((src_meta, dst_exists))
}

#[cfg(unix)]
fn unix_open_no_follow_pair(
    src: &Path,
    dst: &Path,
    mode: libc::mode_t,
) -> Result<(std::fs::File, std::fs::File, u64), PlatformError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

    fn to_cstr(p: &Path) -> Result<CString, PlatformError> {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| PlatformError::Denied("embedded NUL in path".into()))
    }

    #[allow(clippy::unnecessary_cast)]
    fn open_fd(
        cpath: &CString,
        flags: libc::c_int,
        mode: libc::mode_t,
        label: &Path,
    ) -> Result<RawFd, PlatformError> {
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let is_symlink_err = err.raw_os_error() == Some(libc::ELOOP);
            #[cfg(target_os = "freebsd")]
            let is_symlink_err = is_symlink_err || err.raw_os_error() == Some(libc::EMLINK);
            if is_symlink_err {
                return Err(PlatformError::ReparseBlocked(format!(
                    "symlink blocked by O_NOFOLLOW: '{}'",
                    label.display()
                )));
            }
            return Err(PlatformError::Io(err));
        }
        Ok(fd)
    }

    fn verify_regular_no_hardlink_fd(
        fd: RawFd,
        label: &Path,
        role: &str,
    ) -> Result<u64, PlatformError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(PlatformError::ReparseBlocked(format!(
                "symlink blocked: '{}'",
                label.display()
            )));
        }
        if ftype != libc::S_IFREG {
            return Err(PlatformError::Denied(format!(
                "clone_file_cow {role} '{}' is not a regular file",
                label.display()
            )));
        }
        #[allow(clippy::unnecessary_cast)]
        let nlink = st.st_nlink as u64;
        if nlink > 1 {
            return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
        }
        Ok(u64::try_from(st.st_size).unwrap_or(0))
    }

    fn clear_nonblock_fd(fd: RawFd) -> Result<(), PlatformError> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        if (flags & libc::O_NONBLOCK) != 0
            && unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0
        {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    let csrc = to_cstr(src)?;
    let cdst = to_cstr(dst)?;

    let src_fd = open_fd(&csrc, libc::O_RDONLY, 0, src)?;
    let src_file = unsafe { std::fs::File::from_raw_fd(src_fd) };
    let src_len = verify_regular_no_hardlink_fd(src_file.as_raw_fd(), src, "source")?;
    clear_nonblock_fd(src_file.as_raw_fd())?;

    // Open dst WITHOUT O_TRUNC so post-open fstat verifies regular file & nlink <= 1
    // BEFORE truncating or overwriting any bytes.
    let dst_fd = open_fd(&cdst, libc::O_WRONLY | libc::O_CREAT, mode, dst)?;
    let dst_file = unsafe { std::fs::File::from_raw_fd(dst_fd) };
    let _ = verify_regular_no_hardlink_fd(dst_file.as_raw_fd(), dst, "destination")?;
    clear_nonblock_fd(dst_file.as_raw_fd())?;
    dst_file.set_len(0)?;
    Ok((src_file, dst_file, src_len))
}

#[cfg(target_os = "macos")]
fn clone_file_cow_impl(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    const CLONE_NOFOLLOW: u32 = 0x0001;

    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
            -> libc::c_int;
    }

    let (src_meta, dst_exists) = unix_validate_clone_endpoints(src, dst)?;

    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| PlatformError::Denied("embedded NUL in src path".into()))?;

    if dst_exists {
        if let Some(parent) = dst.parent() {
            let tmp_dst = parent.join(format!(".wardline_clone_{}", Uuid::new_v4()));
            let tmp_c = CString::new(tmp_dst.as_os_str().as_bytes())
                .map_err(|_| PlatformError::Denied("embedded NUL in temp dst path".into()))?;
            let rc = unsafe { clonefile(src_c.as_ptr(), tmp_c.as_ptr(), CLONE_NOFOLLOW) };
            if rc == 0 {
                if let Err(e) = unix_validate_clone_endpoints(src, dst) {
                    let _ = fs::remove_file(&tmp_dst);
                    return Err(e);
                }
                if let Err(e) = fs::rename(&tmp_dst, dst) {
                    let _ = fs::remove_file(&tmp_dst);
                    return Err(PlatformError::Io(e));
                }
                return Ok(CowStrategy::ApfsClonefile);
            }
            let _ = fs::remove_file(&tmp_dst);
        }
    } else {
        let dst_c = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| PlatformError::Denied("embedded NUL in dst path".into()))?;
        let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            return Ok(CowStrategy::ApfsClonefile);
        }
    }

    let mode = (src_meta.permissions().mode() & 0o777) as libc::mode_t;
    let (mut src_file, mut dst_file, _) = unix_open_no_follow_pair(src, dst, mode)?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.flush()?;
    let _ = dst_file.set_permissions(src_meta.permissions());
    Ok(CowStrategy::SafeCopyFallback)
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn clone_file_cow_impl(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    const FICLONE: libc::c_ulong = 0x4004_9409;

    let (src_meta, _) = unix_validate_clone_endpoints(src, dst)?;

    let mode = (src_meta.permissions().mode() & 0o777) as libc::mode_t;
    let (mut src_file, mut dst_file, _) = unix_open_no_follow_pair(src, dst, mode)?;

    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
    if rc == 0 {
        let _ = dst_file.set_permissions(src_meta.permissions());
        return Ok(CowStrategy::LinuxFiclone);
    }

    let err = std::io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if !matches!(
        errno,
        libc::EOPNOTSUPP
            | libc::EXDEV
            | libc::EINVAL
            | libc::EBADF
            | libc::EISDIR
            | libc::ENOSYS
            | libc::ETXTBSY
    ) {
        return Err(PlatformError::Io(err));
    }

    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.flush()?;
    let _ = dst_file.set_permissions(src_meta.permissions());
    Ok(CowStrategy::SafeCopyFallback)
}

#[cfg(target_os = "freebsd")]
fn clone_file_cow_impl(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    let (src_meta, _) = unix_validate_clone_endpoints(src, dst)?;

    let mode = (src_meta.permissions().mode() & 0o777) as libc::mode_t;
    let (mut src_file, mut dst_file, src_len) = unix_open_no_follow_pair(src, dst, mode)?;

    if src_len == 0 {
        let _ = dst_file.set_permissions(src_meta.permissions());
        return Ok(CowStrategy::SafeCopyFallback);
    }

    let mut remaining = src_len;
    let mut use_fallback = false;
    while remaining > 0 {
        let chunk = usize::try_from(remaining).unwrap_or(usize::MAX);
        let n = unsafe {
            libc::copy_file_range(
                src_file.as_raw_fd(),
                std::ptr::null_mut(),
                dst_file.as_raw_fd(),
                std::ptr::null_mut(),
                chunk,
                0,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            use_fallback = true;
            break;
        }
        if n == 0 {
            break;
        }
        remaining = remaining.saturating_sub(n as u64);
    }

    if !use_fallback && remaining == 0 {
        let _ = dst_file.set_permissions(src_meta.permissions());
        return Ok(CowStrategy::BsdCopyFileRange);
    }

    dst_file.set_len(0)?;
    dst_file.seek(SeekFrom::Start(0))?;
    src_file.seek(SeekFrom::Start(0))?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.flush()?;
    let _ = dst_file.set_permissions(src_meta.permissions());
    Ok(CowStrategy::SafeCopyFallback)
}

#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "linux", target_os = "freebsd"))
))]
fn clone_file_cow_impl(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let (src_meta, _) = unix_validate_clone_endpoints(src, dst)?;

    let mode = (src_meta.permissions().mode() & 0o777) as libc::mode_t;
    let (mut src_file, mut dst_file, _) = unix_open_no_follow_pair(src, dst, mode)?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.flush()?;
    let _ = dst_file.set_permissions(src_meta.permissions());
    Ok(CowStrategy::SafeCopyFallback)
}

/// Clones `src` to `dst` using OS-native copy-on-write primitives where supported,
/// enforcing no-follow reparse-point checks and falling back cleanly to byte copy.
pub fn clone_file_cow(src: &Path, dst: &Path) -> Result<CowStrategy, PlatformError> {
    clone_file_cow_impl(src, dst)
}

fn copy_tree_baseline(
    src_root: &Path,
    src_cur: &Path,
    dst_cur: &Path,
    rel_prefix: &str,
    baseline: &mut BTreeMap<String, ([u8; 32], u64)>,
    observed_strategy: &mut CowStrategy,
) -> Result<(), PlatformError> {
    for entry in fs::read_dir(src_cur)? {
        let entry = entry?;
        let name = entry.file_name();
        if rel_prefix.is_empty() && should_skip_root_name(&name) {
            continue;
        }
        let s_path = entry.path();
        if is_reparse_or_symlink(&s_path)? {
            continue;
        }
        let meta = fs::symlink_metadata(&s_path)?;
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let d_path = dst_cur.join(&name);
        if meta.is_dir() {
            fs::create_dir_all(&d_path)?;
            copy_tree_baseline(
                src_root,
                &s_path,
                &d_path,
                &rel,
                baseline,
                observed_strategy,
            )?;
        } else if meta.is_file() {
            if is_hardlinked_file(&s_path)? {
                continue;
            }
            let strat = match clone_file_cow(&s_path, &d_path) {
                Ok(s) => s,
                Err(PlatformError::Denied(ref msg)) if msg == HARDLINK_BLOCKED_MSG => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if strat != CowStrategy::SafeCopyFallback {
                *observed_strategy = strat;
            }
            let (hash, len) = hash_file_blake3(&d_path)?;
            baseline.insert(rel, (hash, len));
        }
    }
    let _ = src_root;
    Ok(())
}

fn scan_shadow_tree(
    cur: &Path,
    rel_prefix: &str,
    out: &mut BTreeMap<String, ([u8; 32], u64)>,
) -> Result<(), PlatformError> {
    let cur_meta = assert_path_not_reparse(cur)?;
    if !cur_meta.is_dir() {
        return Err(PlatformError::Denied(format!(
            "shadow path '{}' is not a directory",
            cur.display()
        )));
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let meta = assert_path_not_reparse(&path)?;
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        check_not_skipped_root_rel(&rel)?;
        if meta.is_dir() {
            scan_shadow_tree(&path, &rel, out)?;
        } else if meta.is_file() {
            out.insert(rel, hash_file_blake3(&path)?);
        } else {
            return Err(PlatformError::ReparseBlocked(format!(
                "unsupported non-regular filesystem entry in shadow workspace: '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn ensure_dir_tracking_created(
    dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(), PlatformError> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(_) => {
                let meta = assert_path_not_reparse(&cur)?;
                if !meta.is_dir() {
                    return Err(PlatformError::Denied(format!(
                        "ancestor path '{}' exists and is not a directory",
                        cur.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(cur.clone());
                if !cur.pop() {
                    break;
                }
            }
            Err(e) => return Err(PlatformError::Io(e)),
        }
    }
    for d in missing.into_iter().rev() {
        fs::create_dir(&d)?;
        created_dirs.push(d);
    }
    Ok(())
}

fn compute_diff_digest(
    added: &[FileDiffEntry],
    modified: &[FileDiffEntry],
    deleted: &[FileDiffEntry],
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(DIFF_DOMAIN);
    for (tag, list) in [(b"A", added), (b"M", modified), (b"D", deleted)] {
        h.update(tag);
        h.update(&(list.len() as u64).to_le_bytes());
        for item in list {
            h.update(&(item.rel_path.len() as u64).to_le_bytes());
            h.update(item.rel_path.as_bytes());
            if let Some(ref b) = item.before_blake3_hex {
                h.update(b.as_bytes());
            }
            h.update(&[0]);
            if let Some(ref a) = item.after_blake3_hex {
                h.update(a.as_bytes());
            }
            h.update(&[0]);
        }
    }
    hex::encode(h.finalize().as_bytes())
}

impl ShadowWorkspace {
    pub fn create(base_dir: &Path) -> Result<Self, PlatformError> {
        if !base_dir.is_dir() {
            return Err(PlatformError::Denied(format!(
                "escrow base_dir '{}' is not an existing directory",
                base_dir.display()
            )));
        }
        let _ = assert_path_not_reparse(base_dir)?;

        let shadow_dir = std::env::temp_dir().join(format!(
            "wardline_escrow_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        create_owner_only_temp_dir(&shadow_dir)?;
        let mut baseline = BTreeMap::new();
        let mut strategy = CowStrategy::SafeCopyFallback;
        if let Err(e) = copy_tree_baseline(
            base_dir,
            base_dir,
            &shadow_dir,
            "",
            &mut baseline,
            &mut strategy,
        ) {
            let _ = fs::remove_dir_all(&shadow_dir);
            return Err(e);
        }
        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            shadow_dir,
            strategy,
            baseline,
            finalized: false,
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn shadow_dir(&self) -> &Path {
        &self.shadow_dir
    }

    pub fn strategy(&self) -> CowStrategy {
        self.strategy
    }

    pub fn diff(&self) -> Result<WorkspaceDiff, PlatformError> {
        let mut current = BTreeMap::new();
        scan_shadow_tree(&self.shadow_dir, "", &mut current)?;

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (rel, (after_hash, after_len)) in &current {
            match self.baseline.get(rel) {
                None => added.push(FileDiffEntry {
                    rel_path: rel.clone(),
                    before_blake3_hex: None,
                    after_blake3_hex: Some(hex::encode(after_hash)),
                    size_bytes: *after_len,
                }),
                Some((before_hash, _)) if before_hash != after_hash => {
                    modified.push(FileDiffEntry {
                        rel_path: rel.clone(),
                        before_blake3_hex: Some(hex::encode(before_hash)),
                        after_blake3_hex: Some(hex::encode(after_hash)),
                        size_bytes: *after_len,
                    })
                }
                _ => {}
            }
        }
        for (rel, (before_hash, before_len)) in &self.baseline {
            if !current.contains_key(rel) {
                deleted.push(FileDiffEntry {
                    rel_path: rel.clone(),
                    before_blake3_hex: Some(hex::encode(before_hash)),
                    after_blake3_hex: None,
                    size_bytes: *before_len,
                });
            }
        }

        // Enforce reparse/symlink firewall on every ancestor and leaf in base_dir touched by this diff.
        let _ = assert_path_not_reparse(&self.base_dir)?;
        for entry in added.iter().chain(modified.iter()).chain(deleted.iter()) {
            verify_rel_path_no_reparse(&self.base_dir, &entry.rel_path)?;
        }

        let diff_digest_hex = compute_diff_digest(&added, &modified, &deleted);
        Ok(WorkspaceDiff {
            added,
            modified,
            deleted,
            diff_digest_hex,
        })
    }

    pub fn commit(self) -> Result<CommitReport, PlatformError> {
        self.commit_inner(None)
    }

    pub fn commit_expected_digest(
        self,
        expected_diff_digest_hex: &str,
    ) -> Result<CommitReport, PlatformError> {
        self.commit_inner(Some(expected_diff_digest_hex))
    }

    fn commit_inner(
        mut self,
        expected_diff_digest_hex: Option<&str>,
    ) -> Result<CommitReport, PlatformError> {
        // Re-verify entire shadow_dir tree + every affected base_dir path before touching base_dir.
        verify_tree_no_reparse(&self.shadow_dir)?;
        let diff = self.diff()?;
        if let Some(expected) = expected_diff_digest_hex {
            if diff.diff_digest_hex != expected {
                return Err(PlatformError::Denied(
                    "escrow diff mutated between validation and commit".into(),
                ));
            }
        }

        let backup_dir = std::env::temp_dir().join(format!(
            "wardline_commit_bak_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        create_owner_only_temp_dir(&backup_dir)?;

        let case_insensitive_fs = cfg!(any(windows, target_os = "macos"));
        let written_lower: HashSet<String> = if case_insensitive_fs {
            diff.added
                .iter()
                .chain(diff.modified.iter())
                .map(|e| e.rel_path.to_ascii_lowercase())
                .collect()
        } else {
            HashSet::new()
        };

        // Phase 1: Validate every target (including SKIPPED_ROOT_NAMES) and build rollback journal
        // backups before modifying base_dir.
        let mut backed_up: Vec<(String, PathBuf)> = Vec::new();
        let mut backed_up_keys: HashSet<String> = HashSet::new();
        for entry in diff
            .modified
            .iter()
            .chain(diff.deleted.iter())
            .chain(diff.added.iter())
        {
            if let Err(e) = check_not_skipped_root_rel(&entry.rel_path) {
                let _ = fs::remove_dir_all(&backup_dir);
                return Err(e);
            }
            let dst = join_rel(&self.base_dir, &entry.rel_path);
            if let Err(e) = verify_rel_path_no_reparse(&self.base_dir, &entry.rel_path) {
                let _ = fs::remove_dir_all(&backup_dir);
                return Err(e);
            }
            let dedupe_key = if case_insensitive_fs {
                entry.rel_path.to_ascii_lowercase()
            } else {
                entry.rel_path.clone()
            };
            if backed_up_keys.contains(&dedupe_key) {
                continue;
            }
            match fs::symlink_metadata(&dst) {
                Ok(_) => {
                    let meta = match assert_path_not_reparse(&dst) {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = fs::remove_dir_all(&backup_dir);
                            return Err(e);
                        }
                    };
                    if !meta.is_file() {
                        let _ = fs::remove_dir_all(&backup_dir);
                        return Err(PlatformError::Denied(format!(
                            "commit target '{}' exists and is not a regular file",
                            dst.display()
                        )));
                    }
                    match is_hardlinked_file(&dst) {
                        Ok(true) => {
                            let _ = fs::remove_dir_all(&backup_dir);
                            return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
                        }
                        Ok(false) => {}
                        Err(e) => {
                            let _ = fs::remove_dir_all(&backup_dir);
                            return Err(PlatformError::Io(e));
                        }
                    }
                    let bak_path = backup_dir.join(format!("bak_{}", backed_up.len()));
                    if let Err(e) = clone_file_cow(&dst, &bak_path) {
                        let _ = fs::remove_dir_all(&backup_dir);
                        return Err(e);
                    }
                    backed_up.push((entry.rel_path.clone(), bak_path));
                    backed_up_keys.insert(dedupe_key);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    let _ = fs::remove_dir_all(&backup_dir);
                    return Err(PlatformError::Io(e));
                }
            }
        }

        // Phase 2: Apply all writes and deletes; roll back everything cleanly on any error.
        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut created_dirs: Vec<PathBuf> = Vec::new();
        let mut commit_strategy = self.strategy;

        let apply_result: Result<(usize, usize), PlatformError> = (|| {
            let mut files_written = 0usize;
            let mut files_deleted = 0usize;
            let mut pre_deleted_indices: HashSet<usize> = HashSet::new();

            // On case-insensitive filesystems (Windows & macOS), delete old entries that
            // case-collide with added/modified entries BEFORE writing the new entries so
            // case-only renames preserve the exact new casing and are not subsequently deleted.
            if case_insensitive_fs {
                for (idx, entry) in diff.deleted.iter().enumerate() {
                    if !written_lower.contains(&entry.rel_path.to_ascii_lowercase()) {
                        continue;
                    }
                    let dst = join_rel(&self.base_dir, &entry.rel_path);
                    verify_rel_path_no_reparse(&self.base_dir, &entry.rel_path)?;
                    if fs::symlink_metadata(&dst).is_ok() {
                        let _ = assert_path_not_reparse(&dst)?;
                        if is_hardlinked_file(&dst)? {
                            return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
                        }
                        fs::remove_file(&dst)?;
                        files_deleted += 1;
                    }
                    pre_deleted_indices.insert(idx);
                }
            }

            for entry in diff.added.iter().chain(diff.modified.iter()) {
                let src = join_rel(&self.shadow_dir, &entry.rel_path);
                let dst = join_rel(&self.base_dir, &entry.rel_path);
                let _ = assert_path_not_reparse(&src)?;
                if is_hardlinked_file(&src)? {
                    return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
                }
                verify_rel_path_no_reparse(&self.base_dir, &entry.rel_path)?;
                if let Some(parent) = dst.parent() {
                    ensure_dir_tracking_created(parent, &mut created_dirs)?;
                }
                let existed = fs::symlink_metadata(&dst).is_ok();
                if existed {
                    let _ = assert_path_not_reparse(&dst)?;
                    if is_hardlinked_file(&dst)? {
                        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
                    }
                } else {
                    // Record before clone_file_cow so a partial creation is always rolled back.
                    created_files.push(dst.clone());
                }
                let strat = clone_file_cow(&src, &dst)?;
                if let Some(ref expected_after) = entry.after_blake3_hex {
                    let (copied_hash, _) = hash_file_blake3(&dst)?;
                    if hex::encode(copied_hash) != *expected_after {
                        return Err(PlatformError::Denied(
                            "escrow staged file mutated during commit".into(),
                        ));
                    }
                }
                if strat != CowStrategy::SafeCopyFallback {
                    commit_strategy = strat;
                }
                files_written += 1;
            }

            for (idx, entry) in diff.deleted.iter().enumerate() {
                if pre_deleted_indices.contains(&idx) {
                    continue;
                }
                let dst = join_rel(&self.base_dir, &entry.rel_path);
                verify_rel_path_no_reparse(&self.base_dir, &entry.rel_path)?;
                if fs::symlink_metadata(&dst).is_ok() {
                    let _ = assert_path_not_reparse(&dst)?;
                    if is_hardlinked_file(&dst)? {
                        return Err(PlatformError::Denied(HARDLINK_BLOCKED_MSG.into()));
                    }
                    fs::remove_file(&dst)?;
                    files_deleted += 1;
                }
            }

            Ok((files_written, files_deleted))
        })();

        let (files_written, files_deleted) = match apply_result {
            Ok(counts) => counts,
            Err(err) => {
                for p in &created_files {
                    let _ = fs::remove_file(p);
                }
                for (rel_path, bak_path) in &backed_up {
                    let dst = join_rel(&self.base_dir, rel_path);
                    if let Some(parent) = dst.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if verify_rel_path_no_reparse(&self.base_dir, rel_path).is_ok() {
                        let _ = clone_file_cow(bak_path, &dst);
                    }
                }
                for d in created_dirs.iter().rev() {
                    let _ = fs::remove_dir(d);
                }
                let _ = fs::remove_dir_all(&backup_dir);
                return Err(err);
            }
        };

        let _ = fs::remove_dir_all(&backup_dir);
        self.finalized = true;
        let _ = fs::remove_dir_all(&self.shadow_dir);
        Ok(CommitReport {
            strategy: commit_strategy,
            files_written,
            files_deleted,
            diff_digest_hex: diff.diff_digest_hex,
        })
    }

    pub fn rollback(mut self) -> Result<(), PlatformError> {
        self.finalized = true;
        if self.shadow_dir.exists() {
            fs::remove_dir_all(&self.shadow_dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wardline_cow_test_{}_{}_{}",
            tag,
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shadow_create_modify_add_delete_and_diff_determinism() {
        let base = fresh_test_dir("diff");
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("keep.txt"), b"unchanged").unwrap();
        fs::write(base.join("mod.txt"), b"before").unwrap();
        fs::write(base.join("sub").join("del.txt"), b"remove-me").unwrap();

        let ws = ShadowWorkspace::create(&base).unwrap();
        assert_eq!(ws.base_dir(), base.as_path());
        assert!(ws.shadow_dir().is_dir());

        fs::write(ws.shadow_dir().join("mod.txt"), b"after-edit").unwrap();
        fs::write(ws.shadow_dir().join("sub").join("added.txt"), b"new-file").unwrap();
        fs::remove_file(ws.shadow_dir().join("sub").join("del.txt")).unwrap();

        let d1 = ws.diff().unwrap();
        let d2 = ws.diff().unwrap();
        assert_eq!(d1, d2);
        assert_eq!(d1.diff_digest_hex.len(), 64);

        assert_eq!(d1.added.len(), 1);
        assert_eq!(d1.added[0].rel_path, "sub/added.txt");
        assert!(d1.added[0].before_blake3_hex.is_none());
        assert!(d1.added[0].after_blake3_hex.is_some());

        assert_eq!(d1.modified.len(), 1);
        assert_eq!(d1.modified[0].rel_path, "mod.txt");
        assert!(d1.modified[0].before_blake3_hex.is_some());
        assert!(d1.modified[0].after_blake3_hex.is_some());
        assert_ne!(
            d1.modified[0].before_blake3_hex,
            d1.modified[0].after_blake3_hex
        );

        assert_eq!(d1.deleted.len(), 1);
        assert_eq!(d1.deleted[0].rel_path, "sub/del.txt");
        assert!(d1.deleted[0].before_blake3_hex.is_some());
        assert!(d1.deleted[0].after_blake3_hex.is_none());

        ws.rollback().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_rollback_and_drop_leave_base_dir_untouched() {
        let base = fresh_test_dir("rollback");
        fs::write(base.join("a.txt"), b"original-a").unwrap();
        fs::write(base.join("b.txt"), b"original-b").unwrap();

        let shadow_path_1;
        {
            let ws = ShadowWorkspace::create(&base).unwrap();
            shadow_path_1 = ws.shadow_dir().to_path_buf();
            fs::write(ws.shadow_dir().join("a.txt"), b"mutated").unwrap();
            fs::write(ws.shadow_dir().join("new.txt"), b"should-not-exist").unwrap();
            fs::remove_file(ws.shadow_dir().join("b.txt")).unwrap();
            ws.rollback().unwrap();
        }
        assert!(!shadow_path_1.exists());
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"original-a");
        assert_eq!(fs::read(base.join("b.txt")).unwrap(), b"original-b");
        assert!(!base.join("new.txt").exists());

        let shadow_path_2;
        {
            let ws = ShadowWorkspace::create(&base).unwrap();
            shadow_path_2 = ws.shadow_dir().to_path_buf();
            fs::write(ws.shadow_dir().join("a.txt"), b"dropped-edit").unwrap();
            assert!(shadow_path_2.exists());
        }
        assert!(!shadow_path_2.exists());
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"original-a");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_commit_applies_exact_changes_and_deletes() {
        let base = fresh_test_dir("commit");
        fs::create_dir_all(base.join("nested")).unwrap();
        fs::write(base.join("keep.txt"), b"keep").unwrap();
        fs::write(base.join("edit.txt"), b"v1").unwrap();
        fs::write(base.join("gone.txt"), b"bye").unwrap();

        let ws = ShadowWorkspace::create(&base).unwrap();
        let shadow_dir = ws.shadow_dir().to_path_buf();
        let expected_strategy = ws.strategy();

        fs::write(shadow_dir.join("edit.txt"), b"v2-updated").unwrap();
        fs::create_dir_all(shadow_dir.join("nested/deep")).unwrap();
        fs::write(shadow_dir.join("nested/deep/new.txt"), b"created").unwrap();
        fs::remove_file(shadow_dir.join("gone.txt")).unwrap();

        let diff = ws.diff().unwrap();
        let report = ws.commit().unwrap();

        assert_eq!(report.strategy, expected_strategy);
        assert_eq!(report.files_written, 2);
        assert_eq!(report.files_deleted, 1);
        assert_eq!(report.diff_digest_hex, diff.diff_digest_hex);
        assert!(!shadow_dir.exists());

        assert_eq!(fs::read(base.join("keep.txt")).unwrap(), b"keep");
        assert_eq!(fs::read(base.join("edit.txt")).unwrap(), b"v2-updated");
        assert_eq!(
            fs::read(base.join("nested/deep/new.txt")).unwrap(),
            b"created"
        );
        assert!(!base.join("gone.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_blocks_planted_symlink_or_junction_on_diff_and_commit() {
        let base = fresh_test_dir("reparse_base");
        let outside = fresh_test_dir("reparse_outside");
        fs::write(base.join("safe.txt"), b"safe-content").unwrap();
        fs::write(outside.join("secret.txt"), b"outside-secret").unwrap();

        // Case 1: Reparse point / symlink planted inside shadow_dir blocks both diff() and commit().
        let ws = ShadowWorkspace::create(&base).unwrap();
        fs::write(ws.shadow_dir().join("safe.txt"), b"modified-before-block").unwrap();
        let shadow_link = ws.shadow_dir().join("evil_link");

        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &shadow_link.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .status()
                .expect("cmd mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &shadow_link).unwrap();
        }

        assert!(matches!(ws.diff(), Err(PlatformError::ReparseBlocked(_))));
        assert!(matches!(ws.commit(), Err(PlatformError::ReparseBlocked(_))));
        assert_eq!(fs::read(base.join("safe.txt")).unwrap(), b"safe-content");
        assert!(!base.join("evil_link").exists());

        // Case 2: Reparse point / symlink planted as ancestor inside base_dir blocks diff() and commit().
        let ws2 = ShadowWorkspace::create(&base).unwrap();
        fs::create_dir_all(ws2.shadow_dir().join("escape_dir")).unwrap();
        fs::write(
            ws2.shadow_dir().join("escape_dir").join("pwn.txt"),
            b"overwrite-outside",
        )
        .unwrap();

        let base_link = base.join("escape_dir");
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &base_link.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .status()
                .expect("cmd mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &base_link).unwrap();
        }

        assert!(matches!(ws2.diff(), Err(PlatformError::ReparseBlocked(_))));
        assert!(matches!(
            ws2.commit(),
            Err(PlatformError::ReparseBlocked(_))
        ));
        assert_eq!(
            fs::read(outside.join("secret.txt")).unwrap(),
            b"outside-secret"
        );
        assert!(!outside.join("pwn.txt").exists());

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn shadow_commit_rollback_journal_restores_on_mid_commit_failure() {
        let base = fresh_test_dir("atomic_journal");
        fs::write(base.join("a.txt"), b"original-a").unwrap();
        fs::write(base.join("b_conflict"), b"original-b").unwrap();

        let ws = ShadowWorkspace::create(&base).unwrap();
        // Modify a.txt and also create a regular-file change under b_conflict/child.txt
        // after turning b_conflict into a file in base_dir (parent creation fails mid-commit).
        fs::write(ws.shadow_dir().join("a.txt"), b"modified-a").unwrap();
        fs::remove_file(ws.shadow_dir().join("b_conflict")).unwrap();
        fs::create_dir_all(ws.shadow_dir().join("b_conflict")).unwrap();
        fs::write(ws.shadow_dir().join("b_conflict").join("child.txt"), b"x").unwrap();

        let res = ws.commit();
        assert!(res.is_err());
        // Phase 2 rollback journal must restore a.txt to original-a!
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"original-a");
        assert_eq!(fs::read(base.join("b_conflict")).unwrap(), b"original-b");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clone_file_cow_clones_bytes_and_blocks_reparse_source() {
        let dir = fresh_test_dir("cow_helper");
        let empty_src = dir.join("empty.bin");
        let empty_dst = dir.join("empty_copy.bin");
        fs::write(&empty_src, b"").unwrap();
        let s0 = clone_file_cow(&empty_src, &empty_dst).unwrap();
        assert_eq!(fs::read(&empty_dst).unwrap(), b"");
        let _ = s0;

        let src = dir.join("payload.bin");
        let dst = dir.join("payload_copy.bin");
        let payload = vec![0x5Au8; 131_079];
        fs::write(&src, &payload).unwrap();
        let strat = clone_file_cow(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), payload);
        #[cfg(windows)]
        assert!(matches!(
            strat,
            CowStrategy::RefsBlockClone | CowStrategy::SafeCopyFallback
        ));
        #[cfg(target_os = "linux")]
        assert!(matches!(
            strat,
            CowStrategy::LinuxFiclone | CowStrategy::SafeCopyFallback
        ));
        #[cfg(target_os = "macos")]
        assert!(matches!(
            strat,
            CowStrategy::ApfsClonefile | CowStrategy::SafeCopyFallback
        ));
        #[cfg(target_os = "freebsd")]
        assert!(matches!(
            strat,
            CowStrategy::BsdCopyFileRange | CowStrategy::SafeCopyFallback
        ));

        // Overwriting an existing larger file with an empty file truncates cleanly to 0 bytes.
        clone_file_cow(&empty_src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"");

        // Streaming BLAKE3 hash matches in-memory hash across multiple 64 KiB chunks.
        let (h, len) = hash_file_blake3(&src).unwrap();
        assert_eq!(len, payload.len() as u64);
        assert_eq!(h, *blake3::hash(&payload).as_bytes());

        // Symlink / reparse destination is blocked without corrupting target.
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            let link = dir.join("dst_link");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(matches!(
                clone_file_cow(&src, &link),
                Err(PlatformError::ReparseBlocked(_))
            ));
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        }
        #[cfg(windows)]
        {
            let target_dir = dir.join("j_target");
            fs::create_dir_all(&target_dir).unwrap();
            let junction = dir.join("dst_junction");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
            assert!(matches!(
                clone_file_cow(&src, &junction),
                Err(PlatformError::ReparseBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shadow_commit_preserves_case_only_rename() {
        let base = fresh_test_dir("case_rename");
        fs::write(base.join("readme.txt"), b"original-lower").unwrap();

        let ws = ShadowWorkspace::create(&base).unwrap();
        fs::rename(
            ws.shadow_dir().join("readme.txt"),
            ws.shadow_dir().join("README.txt"),
        )
        .unwrap();
        fs::write(ws.shadow_dir().join("README.txt"), b"renamed-upper").unwrap();

        let report = ws.commit().unwrap();
        assert_eq!(report.files_written, 1);
        assert_eq!(report.files_deleted, 1);

        let names: Vec<String> = fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["README.txt".to_string()]);
        assert_eq!(fs::read(base.join("README.txt")).unwrap(), b"renamed-upper");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_rejects_skipped_root_names_case_insensitively() {
        let base = fresh_test_dir("skip_roots");
        fs::create_dir_all(base.join(".GIT")).unwrap();
        fs::write(base.join(".GIT").join("config"), b"host-git").unwrap();
        fs::write(base.join("ok.txt"), b"ok").unwrap();

        // Case-insensitive baseline skip: .GIT must not be copied into shadow_dir.
        let ws = ShadowWorkspace::create(&base).unwrap();
        assert!(!ws.shadow_dir().join(".GIT").exists());
        assert!(!ws.shadow_dir().join(".git").exists());

        // Writing into any protected root (regardless of case) in shadow_dir MUST fail diff() & commit().
        for protected in [".Git", ".Wardline", "TARGET", "Node_Modules"] {
            let p_dir = ws.shadow_dir().join(protected);
            fs::create_dir_all(&p_dir).unwrap();
            fs::write(p_dir.join("evil.txt"), b"pwn").unwrap();
            assert!(
                matches!(ws.diff(), Err(PlatformError::Denied(_))),
                "expected Denied for protected root '{protected}'"
            );
            let _ = fs::remove_dir_all(&p_dir);
        }

        // Plant .Git again and verify commit() also returns Denied and leaves base untouched.
        fs::create_dir_all(ws.shadow_dir().join(".Git")).unwrap();
        fs::write(ws.shadow_dir().join(".Git").join("hook"), b"bad").unwrap();
        assert!(matches!(ws.commit(), Err(PlatformError::Denied(_))));
        assert_eq!(
            fs::read(base.join(".GIT").join("config")).unwrap(),
            b"host-git"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_temp_dir_is_created_owner_only() {
        let base = fresh_test_dir("owner_only_tmp");
        fs::write(base.join("a.txt"), b"data").unwrap();
        let ws = ShadowWorkspace::create(&base).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(ws.shadow_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        #[cfg(windows)]
        {
            crate::acl::verify_owner_only_file(ws.shadow_dir())
                .expect("shadow_dir must have owner-only Windows DACL");
        }

        ws.rollback().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_commit_expected_digest_succeeds_on_match_and_fails_closed_on_mutation() {
        let base = fresh_test_dir("expected_digest");
        fs::write(base.join("a.txt"), b"v1").unwrap();

        // 1. Exact matching digest succeeds and applies the change.
        let ws_ok = ShadowWorkspace::create(&base).unwrap();
        fs::write(ws_ok.shadow_dir().join("a.txt"), b"v2").unwrap();
        let diff_ok = ws_ok.diff().unwrap();
        let report = ws_ok
            .commit_expected_digest(&diff_ok.diff_digest_hex)
            .unwrap();
        assert_eq!(report.files_written, 1);
        assert_eq!(report.diff_digest_hex, diff_ok.diff_digest_hex);
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"v2");

        // 2. Post-diff mutation in shadow_dir fails closed with Denied and leaves base_dir untouched.
        let ws_mut = ShadowWorkspace::create(&base).unwrap();
        fs::write(ws_mut.shadow_dir().join("a.txt"), b"approved-v3").unwrap();
        let approved_diff = ws_mut.diff().unwrap();

        fs::write(ws_mut.shadow_dir().join("a.txt"), b"tampered-v3").unwrap();
        fs::write(ws_mut.shadow_dir().join("evil.txt"), b"unapproved").unwrap();

        let err = ws_mut
            .commit_expected_digest(&approved_diff.diff_digest_hex)
            .expect_err("mutated shadow_dir must fail closed");
        assert!(matches!(err, PlatformError::Denied(_)));
        assert_eq!(fs::read(base.join("a.txt")).unwrap(), b"v2");
        assert!(!base.join("evil.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cow_and_shadow_block_hardlinked_files() {
        let dir = fresh_test_dir("hardlink_cow");
        let outside_secret = dir.join("outside_secret.txt");
        let linked_in_dir = dir.join("linked.txt");
        let normal_src = dir.join("normal.txt");
        fs::write(&outside_secret, b"outside-secret").unwrap();
        fs::hard_link(&outside_secret, &linked_in_dir).unwrap();
        fs::write(&normal_src, b"attacker-overwrite").unwrap();

        assert!(!is_hardlinked_file(&dir).unwrap());
        assert!(!is_hardlinked_file(&normal_src).unwrap());
        assert!(is_hardlinked_file(&outside_secret).unwrap());
        assert!(is_hardlinked_file(&linked_in_dir).unwrap());

        // Hashing (open_verified_regular_read) rejects hardlinked files.
        assert!(matches!(
            hash_file_blake3(&linked_in_dir),
            Err(PlatformError::Denied(_))
        ));

        // clone_file_cow rejects hardlinked source without creating destination.
        let never_created = dir.join("never_created.txt");
        assert!(matches!(
            clone_file_cow(&linked_in_dir, &never_created),
            Err(PlatformError::Denied(_))
        ));
        assert!(!never_created.exists());

        // clone_file_cow rejects hardlinked destination without truncating or modifying it.
        assert!(matches!(
            clone_file_cow(&normal_src, &linked_in_dir),
            Err(PlatformError::Denied(_))
        ));
        assert_eq!(fs::read(&outside_secret).unwrap(), b"outside-secret");

        // ShadowWorkspace skips hardlinks on baseline creation and rejects hardlinked targets on commit.
        let base = dir.join("ws");
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("safe.txt"), b"safe-v1").unwrap();
        fs::hard_link(&outside_secret, base.join("leaked.txt")).unwrap();

        let ws = ShadowWorkspace::create(&base).unwrap();
        assert!(ws.shadow_dir().join("safe.txt").exists());
        assert!(!ws.shadow_dir().join("leaked.txt").exists());

        fs::write(ws.shadow_dir().join("safe.txt"), b"safe-v2").unwrap();
        fs::write(ws.shadow_dir().join("leaked.txt"), b"overwrite-attempt").unwrap();
        assert!(matches!(ws.commit(), Err(PlatformError::Denied(_))));
        assert_eq!(fs::read(&outside_secret).unwrap(), b"outside-secret");
        assert_eq!(fs::read(base.join("safe.txt")).unwrap(), b"safe-v1");

        // Post-baseline hardlink planted on a deleted target in base_dir is also rejected before delete.
        let base2 = dir.join("ws2");
        fs::create_dir_all(&base2).unwrap();
        fs::write(base2.join("target.txt"), b"v1").unwrap();
        let ws2 = ShadowWorkspace::create(&base2).unwrap();
        fs::remove_file(ws2.shadow_dir().join("target.txt")).unwrap();
        fs::hard_link(base2.join("target.txt"), dir.join("target_alias.txt")).unwrap();
        assert!(matches!(ws2.commit(), Err(PlatformError::Denied(_))));
        assert_eq!(fs::read(base2.join("target.txt")).unwrap(), b"v1");

        let _ = fs::remove_dir_all(&dir);
    }
}
