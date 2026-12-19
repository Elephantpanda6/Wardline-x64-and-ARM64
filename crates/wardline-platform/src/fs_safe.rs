use std::fs::File;
use std::path::Path;

use crate::PlatformError;

#[derive(Debug, Clone)]
pub struct ResolvedRoot {
    pub lexical: String,
    pub canonical: String,
}

#[cfg(windows)]
mod os_impl {
    use std::fs::File;
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Component, Path, PathBuf};

    use wardline_core::path::{
        is_host_prefix_match, normalize_windows_lexical_path, validate_safe_windows_path,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING, VOLUME_NAME_DOS,
    };

    use super::ResolvedRoot;
    use crate::PlatformError;

    pub type PinnedDir = OwnedHandle;

    pub struct OwnedHandle(pub HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_z(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn validate_win_path_str(path: &Path) -> Result<(), PlatformError> {
        let s = path
            .to_str()
            .ok_or_else(|| PlatformError::Denied("non-UTF-8 Windows path rejected".into()))?;
        validate_safe_windows_path(s).map_err(|e| PlatformError::Denied(e.to_string()))
    }

    fn open_no_follow(path: &Path, desired_access: u32) -> Result<OwnedHandle, PlatformError> {
        let wpath = to_wide_z(path);
        let h = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                desired_access,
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
        Ok(OwnedHandle(h))
    }

    fn assert_handle_not_reparse(
        h: HANDLE,
        label: &Path,
    ) -> Result<BY_HANDLE_FILE_INFORMATION, PlatformError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
        if ok == 0 {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32,
            )));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::ReparseBlocked(format!(
                "component '{}' is an NTFS reparse point / junction / symlink",
                label.display()
            )));
        }
        Ok(info)
    }

    fn final_dos_path_from_handle(h: HANDLE) -> Result<String, PlatformError> {
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len == 0 {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32,
            )));
        }
        let len = len as usize;
        if len >= buf.len() {
            buf.resize(len + 1, 0);
            let len2 = unsafe {
                GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
            };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return Err(PlatformError::Denied(
                    "final path resolution overflow".into(),
                ));
            }
            buf.truncate(len2 as usize);
        } else {
            buf.truncate(len);
        }
        let raw = String::from_utf16_lossy(&buf);
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        normalize_windows_lexical_path(stripped).map_err(|e| PlatformError::Denied(e.to_string()))
    }

    pub fn resolve_existing_final_path(path: &Path) -> Result<String, PlatformError> {
        let h = open_no_follow(path, FILE_READ_ATTRIBUTES)?;
        let _ = assert_handle_not_reparse(h.0, path)?;
        final_dos_path_from_handle(h.0)
    }

    pub fn canonicalize_existing_path_no_follow(path: &Path) -> Result<PathBuf, PlatformError> {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::Prefix(p) => cur.push(p.as_os_str()),
                Component::RootDir => cur.push(Component::RootDir.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    cur.pop();
                }
                Component::Normal(part) => {
                    cur.push(part);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(_) => {
                            let ah = open_no_follow(&cur, FILE_READ_ATTRIBUTES)?;
                            let _ = assert_handle_not_reparse(ah.0, &cur)?;
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => break,
                        Err(e) => return Err(PlatformError::Io(e)),
                    }
                }
            }
        }
        let h = open_no_follow(path, FILE_READ_ATTRIBUTES)?;
        let _ = assert_handle_not_reparse(h.0, path)?;
        let final_str = final_dos_path_from_handle(h.0)?;
        Ok(PathBuf::from(final_str))
    }

    pub fn verify_no_reparse_from_root(root: &Path, target: &Path) -> Result<(), PlatformError> {
        let rel = target.strip_prefix(root).map_err(|_| {
            PlatformError::Denied(format!(
                "target '{}' not lexically inside root '{}'",
                target.display(),
                root.display()
            ))
        })?;

        let mut comps = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::CurDir => continue,
                Component::Normal(part) => comps.push(part),
                _ => {
                    return Err(PlatformError::Denied(
                        "unexpected non-normal path component after normalization".into(),
                    ));
                }
            }
        }

        let root_h = open_no_follow(root, FILE_READ_ATTRIBUTES)?;
        let _ = assert_handle_not_reparse(root_h.0, root)?;

        let mut cur = root.to_path_buf();
        for part in comps {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(_) => {
                    let h = open_no_follow(&cur, FILE_READ_ATTRIBUTES)?;
                    let _ = assert_handle_not_reparse(h.0, &cur)?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(PlatformError::Io(e)),
            }
        }
        Ok(())
    }

    pub fn open_dir_pin_no_delete(path: &Path) -> Result<(PinnedDir, String), PlatformError> {
        let wpath = to_wide_z(path);
        let h = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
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
        let owned = OwnedHandle(h);
        let _ = assert_handle_not_reparse(owned.0, path)?;
        let final_parent = final_dos_path_from_handle(owned.0)?;
        Ok((owned, final_parent))
    }

    pub fn open_read_verified(
        candidate_pb: &Path,
        allowed_roots: &[ResolvedRoot],
    ) -> Result<(File, String), PlatformError> {
        validate_win_path_str(candidate_pb)?;
        let h = open_no_follow(candidate_pb, 0x8000_0000)?;
        let info = assert_handle_not_reparse(h.0, candidate_pb)?;
        if info.nNumberOfLinks > 1 {
            return Err(PlatformError::Denied(
                "hardlinked files (nlink > 1) are blocked".into(),
            ));
        }
        let final_path = final_dos_path_from_handle(h.0)?;
        if !allowed_roots
            .iter()
            .any(|r| is_host_prefix_match(&final_path, &r.canonical))
        {
            return Err(PlatformError::Denied(format!(
                "resolved volume path '{final_path}' escaped workspace roots"
            )));
        }
        let file = unsafe { File::from_raw_handle(h.0 as _) };
        std::mem::forget(h);
        Ok((file, final_path))
    }

    pub fn open_write_verified(
        parent_pin: &PinnedDir,
        canonical_target: &Path,
        candidate_pb: &Path,
        write_roots: &[ResolvedRoot],
    ) -> Result<(File, String), PlatformError> {
        const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
        validate_win_path_str(canonical_target)?;
        validate_win_path_str(candidate_pb)?;

        let final_parent = final_dos_path_from_handle(parent_pin.0)?;
        if !write_roots
            .iter()
            .any(|r| is_host_prefix_match(&final_parent, &r.canonical))
        {
            return Err(PlatformError::Denied(format!(
                "pinned parent '{final_parent}' escaped workspace_write"
            )));
        }

        let wpath = to_wide_z(canonical_target);
        let h = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                GENERIC_WRITE_MASK | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_ALWAYS,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32,
            )));
        }
        let target_h = OwnedHandle(h);
        let info = assert_handle_not_reparse(target_h.0, candidate_pb)?;
        if info.nNumberOfLinks > 1 {
            return Err(PlatformError::Denied(
                "hardlinked files (nlink > 1) are blocked".into(),
            ));
        }
        let final_target = final_dos_path_from_handle(target_h.0)?;
        if !write_roots
            .iter()
            .any(|r| is_host_prefix_match(&final_target, &r.canonical))
        {
            return Err(PlatformError::Denied(format!(
                "resolved target '{final_target}' escaped workspace_write"
            )));
        }
        let file = unsafe { File::from_raw_handle(target_h.0 as _) };
        std::mem::forget(target_h);
        Ok((file, final_target))
    }
}

#[cfg(unix)]
mod os_impl {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::path::{Component, Path, PathBuf};

    use wardline_core::path::{is_host_prefix_match, normalize_posix_lexical_path};

    use super::ResolvedRoot;
    use crate::PlatformError;

    pub struct OwnedFd(pub RawFd);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    pub type PinnedDir = OwnedFd;

    fn path_to_cstr(p: &Path) -> Result<CString, PlatformError> {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| PlatformError::Denied("embedded NUL in path".into()))
    }

    fn os_err_or_reparse(err: std::io::Error, label: &Path) -> PlatformError {
        let is_symlink_err = err.raw_os_error() == Some(libc::ELOOP);
        #[cfg(target_os = "freebsd")]
        let is_symlink_err = is_symlink_err || err.raw_os_error() == Some(libc::EMLINK);
        if is_symlink_err {
            PlatformError::ReparseBlocked(format!(
                "component '{}' is a POSIX symlink (ELOOP blocked)",
                label.display()
            ))
        } else {
            PlatformError::Io(err)
        }
    }

    fn open_no_follow(path: &Path, flags: libc::c_int) -> Result<OwnedFd, PlatformError> {
        let cpath = path_to_cstr(path)?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(os_err_or_reparse(std::io::Error::last_os_error(), path));
        }
        Ok(OwnedFd(fd))
    }

    fn clear_nonblock(fd: RawFd) -> Result<(), PlatformError> {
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

    fn assert_fd_not_symlink(fd: RawFd, label: &Path) -> Result<libc::stat, PlatformError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(PlatformError::ReparseBlocked(format!(
                "component '{}' is a symlink",
                label.display()
            )));
        }
        if ftype != libc::S_IFREG && ftype != libc::S_IFDIR {
            return Err(PlatformError::Denied(format!(
                "special file '{}' (FIFO/device/socket) is not permitted",
                label.display()
            )));
        }
        Ok(st)
    }

    fn final_path_from_fd(fd: RawFd, fallback_hint: &Path) -> Result<String, PlatformError> {
        let st = assert_fd_not_symlink(fd, fallback_hint)?;
        #[cfg(target_os = "linux")]
        let resolved_pb = std::fs::read_link(format!("/proc/self/fd/{fd}"))?;

        #[cfg(target_os = "macos")]
        let resolved_pb = {
            let mut buf = vec![0u8; libc::PATH_MAX as usize];
            let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
            if rc < 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            PathBuf::from(String::from_utf8_lossy(&buf[..nul]).into_owned())
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let resolved_pb = std::fs::canonicalize(fallback_hint)?;

        let c_res = path_to_cstr(&resolved_pb)?;
        let mut lst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(c_res.as_ptr(), &mut lst) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        if lst.st_dev != st.st_dev || lst.st_ino != st.st_ino {
            return Err(PlatformError::ReparseBlocked(format!(
                "open handle inode mismatch for '{}'",
                resolved_pb.display()
            )));
        }
        normalize_posix_lexical_path(&resolved_pb.to_string_lossy())
            .map_err(|e| PlatformError::Denied(e.to_string()))
    }

    pub fn resolve_existing_final_path(path: &Path) -> Result<String, PlatformError> {
        let fd = open_no_follow(path, libc::O_RDONLY)?;
        final_path_from_fd(fd.0, path)
    }

    pub fn canonicalize_existing_path_no_follow(path: &Path) -> Result<PathBuf, PlatformError> {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => cur.push("/"),
                Component::CurDir => {}
                Component::ParentDir => {
                    cur.pop();
                }
                Component::Normal(part) => {
                    cur.push(part);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(PlatformError::ReparseBlocked(format!(
                                    "component '{}' is a POSIX symlink",
                                    cur.display()
                                )));
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => break,
                        Err(e) => return Err(PlatformError::Io(e)),
                    }
                }
                Component::Prefix(_) => {}
            }
        }
        let fd = open_no_follow(path, libc::O_RDONLY)?;
        let final_str = final_path_from_fd(fd.0, path)?;
        Ok(PathBuf::from(final_str))
    }

    pub fn verify_no_reparse_from_root(root: &Path, target: &Path) -> Result<(), PlatformError> {
        let rel = target.strip_prefix(root).map_err(|_| {
            PlatformError::Denied(format!(
                "target '{}' not lexically inside root '{}'",
                target.display(),
                root.display()
            ))
        })?;

        let mut dir_fd = open_no_follow(root, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let mut comps = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::CurDir => continue,
                Component::Normal(p) => comps.push(p),
                _ => {
                    return Err(PlatformError::Denied(
                        "unexpected non-normal path component in verify_no_reparse_from_root"
                            .into(),
                    ));
                }
            }
        }
        for (idx, part) in comps.iter().enumerate() {
            let cname = CString::new(part.as_bytes())
                .map_err(|_| PlatformError::Denied("embedded NUL in path segment".into()))?;
            let is_last = idx + 1 == comps.len();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(dir_fd.0, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    break;
                }
                return Err(PlatformError::Io(err));
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(PlatformError::ReparseBlocked(format!(
                    "component '{}' inside '{}' is a POSIX symlink",
                    Path::new(part).display(),
                    root.display()
                )));
            }
            if !is_last {
                if ftype != libc::S_IFDIR {
                    return Err(PlatformError::Denied(format!(
                        "intermediate component '{}' inside '{}' is not a directory",
                        Path::new(part).display(),
                        root.display()
                    )));
                }
                let next_fd = unsafe {
                    libc::openat(
                        dir_fd.0,
                        cname.as_ptr(),
                        libc::O_RDONLY
                            | libc::O_DIRECTORY
                            | libc::O_NOFOLLOW
                            | libc::O_NONBLOCK
                            | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    return Err(os_err_or_reparse(
                        std::io::Error::last_os_error(),
                        Path::new(part),
                    ));
                }
                dir_fd = OwnedFd(next_fd);
            }
        }
        Ok(())
    }

    pub fn open_dir_pin_no_delete(path: &Path) -> Result<(PinnedDir, String), PlatformError> {
        let fd = open_no_follow(path, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let final_parent = final_path_from_fd(fd.0, path)?;
        Ok((fd, final_parent))
    }

    pub fn open_read_verified(
        candidate_pb: &Path,
        allowed_roots: &[ResolvedRoot],
    ) -> Result<(File, String), PlatformError> {
        let fd = open_no_follow(candidate_pb, libc::O_RDONLY)?;
        let st = assert_fd_not_symlink(fd.0, candidate_pb)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(PlatformError::Denied(format!(
                "read target '{}' is not a regular file",
                candidate_pb.display()
            )));
        }
        #[allow(clippy::unnecessary_cast)]
        let nlink = st.st_nlink as u64;
        if nlink > 1 {
            return Err(PlatformError::Denied(
                "hardlinked files (nlink > 1) are blocked".into(),
            ));
        }
        let final_path = final_path_from_fd(fd.0, candidate_pb)?;
        if !allowed_roots
            .iter()
            .any(|r| is_host_prefix_match(&final_path, &r.canonical))
        {
            return Err(PlatformError::Denied(format!(
                "resolved path '{final_path}' escaped workspace roots"
            )));
        }
        clear_nonblock(fd.0)?;
        let file = unsafe { File::from_raw_fd(fd.0) };
        std::mem::forget(fd);
        Ok((file, final_path))
    }

    pub fn open_write_verified(
        parent_pin: &PinnedDir,
        canonical_target: &Path,
        candidate_pb: &Path,
        write_roots: &[ResolvedRoot],
    ) -> Result<(File, String), PlatformError> {
        let parent_hint = canonical_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/"));
        let parent_final = final_path_from_fd(parent_pin.0, parent_hint)?;
        if !write_roots
            .iter()
            .any(|r| is_host_prefix_match(&parent_final, &r.canonical))
        {
            return Err(PlatformError::Denied(format!(
                "pinned parent '{parent_final}' escaped workspace_write"
            )));
        }

        let file_name = canonical_target
            .file_name()
            .ok_or_else(|| PlatformError::Denied("missing target file name".into()))?;
        let cname = CString::new(file_name.as_bytes())
            .map_err(|_| PlatformError::Denied("embedded NUL in file name".into()))?;

        // First attempt exclusive creation so we know whether we newly created the inode and can
        // unlink it cleanly if any post-open verification fails.
        let mut created_new = true;
        let fd_num = unsafe {
            libc::openat(
                parent_pin.0,
                cname.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        let fd_num = if fd_num >= 0 {
            fd_num
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                created_new = false;
                let existing_fd = unsafe {
                    libc::openat(
                        parent_pin.0,
                        cname.as_ptr(),
                        libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if existing_fd < 0 {
                    return Err(os_err_or_reparse(
                        std::io::Error::last_os_error(),
                        candidate_pb,
                    ));
                }
                existing_fd
            } else {
                return Err(os_err_or_reparse(err, candidate_pb));
            }
        };

        let target_fd = OwnedFd(fd_num);
        let verify_res = (|| -> Result<String, PlatformError> {
            let st = assert_fd_not_symlink(target_fd.0, candidate_pb)?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(PlatformError::Denied(format!(
                    "write target '{}' is not a regular file",
                    candidate_pb.display()
                )));
            }
            #[allow(clippy::unnecessary_cast)]
            let nlink = st.st_nlink as u64;
            if nlink > 1 {
                return Err(PlatformError::Denied(
                    "hardlinked files (nlink > 1) are blocked".into(),
                ));
            }
            let final_target = final_path_from_fd(target_fd.0, canonical_target)?;
            if !write_roots
                .iter()
                .any(|r| is_host_prefix_match(&final_target, &r.canonical))
            {
                return Err(PlatformError::Denied(format!(
                    "resolved target '{final_target}' escaped workspace_write"
                )));
            }
            clear_nonblock(target_fd.0)?;
            Ok(final_target)
        })();

        match verify_res {
            Ok(final_target) => {
                let file = unsafe { File::from_raw_fd(target_fd.0) };
                std::mem::forget(target_fd);
                Ok((file, final_target))
            }
            Err(e) => {
                drop(target_fd);
                if created_new {
                    unsafe {
                        let _ = libc::unlinkat(parent_pin.0, cname.as_ptr(), 0);
                    }
                }
                Err(e)
            }
        }
    }
}

pub use os_impl::{
    canonicalize_existing_path_no_follow, open_dir_pin_no_delete, open_read_verified,
    open_write_verified, resolve_existing_final_path, verify_no_reparse_from_root, PinnedDir,
};

pub fn ensure_clean_read_target(
    candidate_pb: &Path,
    allowed_roots: &[ResolvedRoot],
) -> Result<(File, String), PlatformError> {
    open_read_verified(candidate_pb, allowed_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wardline_fs_safe_{}_{}_{}",
            tag,
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn verify_no_reparse_from_root_rejects_parent_dir_traversal() {
        let root = fresh_dir("parent_dir");
        let traversal = root.join("sub").join("..").join("..").join("escape.txt");
        assert!(matches!(
            verify_no_reparse_from_root(&root, &traversal),
            Err(PlatformError::Denied(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unix_verify_no_reparse_breaks_on_enoent_and_rejects_non_dir_intermediate() {
        let root = fresh_dir("unix_enoent");
        let outside = fresh_dir("unix_outside");
        std::fs::write(root.join("regular.txt"), b"file").expect("write regular");
        std::os::unix::fs::symlink(&outside, root.join("sym")).expect("symlink");

        // Intermediate regular file before leaf MUST return Denied.
        assert!(matches!(
            verify_no_reparse_from_root(&root, &root.join("regular.txt").join("child.txt")),
            Err(PlatformError::Denied(_))
        ));

        // Missing intermediate dir before a name that happens to match a root symlink MUST break
        // on ENOENT (returning Ok) instead of probing `root/sym` in the parent fd!
        verify_no_reparse_from_root(&root, &root.join("nonexistent_dir").join("sym"))
            .expect("missing parent should break on ENOENT");

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn unix_fifo_is_rejected_without_deadlock_and_regular_files_clear_nonblock() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        let root = fresh_dir("unix_fifo");
        let canon = resolve_existing_final_path(&root).expect("resolve root");
        let allowed = vec![ResolvedRoot {
            lexical: canon.clone(),
            canonical: canon,
        }];

        let fifo = root.join("deadlock.fifo");
        let cfifo = CString::new(fifo.as_os_str().as_bytes()).expect("cstr");
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);

        // Read & resolve on FIFO must return immediately (not hang!) with Denied.
        assert!(matches!(
            open_read_verified(&fifo, &allowed),
            Err(PlatformError::Denied(_))
        ));
        assert!(matches!(
            resolve_existing_final_path(&fifo),
            Err(PlatformError::Denied(_))
        ));

        // Write on FIFO without a reader fails immediately (ENXIO/Denied), never hangs.
        let (pin, _) = open_dir_pin_no_delete(&root).expect("pin root");
        assert!(open_write_verified(&pin, &fifo, &fifo, &allowed).is_err());

        // Regular file open_write_verified and open_read_verified clear O_NONBLOCK.
        let reg = root.join("regular.txt");
        let (wf, _) = open_write_verified(&pin, &reg, &reg, &allowed).expect("open write reg");
        let wflags = unsafe { libc::fcntl(wf.as_raw_fd(), libc::F_GETFL) };
        assert!(wflags >= 0 && (wflags & libc::O_NONBLOCK) == 0);
        drop(wf);

        let (rf, _) = open_read_verified(&reg, &allowed).expect("open read reg");
        let rflags = unsafe { libc::fcntl(rf.as_raw_fd(), libc::F_GETFL) };
        assert!(rflags >= 0 && (rflags & libc::O_NONBLOCK) == 0);
        drop(rf);

        // open_write_verified rejects parent_pin outside write_roots BEFORE creating any file!
        let outside = fresh_dir("unix_outside_write");
        let (outside_pin, _) = open_dir_pin_no_delete(&outside).expect("pin outside");
        let escaped_target = outside.join("should_never_be_created.txt");
        assert!(matches!(
            open_write_verified(&outside_pin, &escaped_target, &escaped_target, &allowed),
            Err(PlatformError::Denied(_))
        ));
        assert!(!escaped_target.exists());

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_ads_and_outside_parent_pin_before_create() {
        let root = fresh_dir("win_ads");
        let outside = fresh_dir("win_outside");
        let canon = resolve_existing_final_path(&root).expect("resolve root");
        let allowed = vec![ResolvedRoot {
            lexical: canon.clone(),
            canonical: canon,
        }];

        let normal = root.join("ok.txt");
        std::fs::write(&normal, b"ok").expect("write ok");

        let ads = PathBuf::from(format!("{}:hidden_stream", normal.display()));
        assert!(matches!(
            open_read_verified(&ads, &allowed),
            Err(PlatformError::Denied(_))
        ));

        let (pin, _) = open_dir_pin_no_delete(&root).expect("pin root");
        assert!(matches!(
            open_write_verified(&pin, &ads, &ads, &allowed),
            Err(PlatformError::Denied(_))
        ));

        // Reserved DOS name rejected before CreateFileW.
        let con = root.join("CON.txt");
        assert!(matches!(
            open_write_verified(&pin, &con, &con, &allowed),
            Err(PlatformError::Denied(_))
        ));

        // Pinned parent outside write_roots rejected BEFORE CreateFileW creates any file.
        let (outside_pin, _) = open_dir_pin_no_delete(&outside).expect("pin outside");
        let escaped = outside.join("never_created.txt");
        assert!(matches!(
            open_write_verified(&outside_pin, &escaped, &escaped, &allowed),
            Err(PlatformError::Denied(_))
        ));
        assert!(!escaped.exists());

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn hardlinked_files_are_rejected_for_read_and_write() {
        let root = fresh_dir("hardlink_root");
        let outside = fresh_dir("hardlink_outside");
        let canon = resolve_existing_final_path(&root).expect("resolve root");
        let root_canon = PathBuf::from(&canon);
        let allowed = vec![ResolvedRoot {
            lexical: canon.clone(),
            canonical: canon,
        }];

        let secret = outside.join("secret.txt");
        std::fs::write(&secret, b"top-secret").expect("write secret");

        let linked = root_canon.join("linked.txt");
        std::fs::hard_link(&secret, &linked).expect("create hard link");

        assert!(matches!(
            open_read_verified(&linked, &allowed),
            Err(PlatformError::Denied(_))
        ));

        let (pin, _) = open_dir_pin_no_delete(&root_canon).expect("pin root");
        assert!(matches!(
            open_write_verified(&pin, &linked, &linked, &allowed),
            Err(PlatformError::Denied(_))
        ));
        assert_eq!(
            std::fs::read(&secret).expect("read secret"),
            b"top-secret",
            "rejected write to hardlink must not truncate or mutate target"
        );

        // Removing the external link drops nlink back to 1, allowing normal read/write.
        std::fs::remove_file(&secret).expect("remove external link");
        let (rf, _) = open_read_verified(&linked, &allowed).expect("single-link read succeeds");
        drop(rf);
        let (wf, _) = open_write_verified(&pin, &linked, &linked, &allowed)
            .expect("single-link write succeeds");
        drop(wf);

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
