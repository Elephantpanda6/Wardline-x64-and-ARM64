#[cfg(not(windows))]
use std::fs::OpenOptions;
#[cfg(not(windows))]
use std::io::Write;
use std::path::Path;

use crate::PlatformError;

#[cfg(windows)]
mod win_acl {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::ptr::{addr_of, null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, BOOL, GENERIC_WRITE, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetAce, GetSecurityDescriptorDacl, GetTokenInformation, InitializeSecurityDescriptor,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TokenUser, ACCESS_ALLOWED_ACE,
        ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
        CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::PlatformError;

    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    struct OwnedWinHandle(HANDLE);

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedLocalSd(PSECURITY_DESCRIPTOR);

    impl Drop for OwnedLocalSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    fn sid_to_string(sid: PSID) -> Result<String, PlatformError> {
        if sid.is_null() {
            return Err(PlatformError::Win32(87, "null SID pointer".into()));
        }
        let mut sid_w: *mut u16 = null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_w) };
        if ok == 0 || sid_w.is_null() {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "ConvertSidToStringSidW failed".into(),
            ));
        }
        let sid_str = wide_ptr_to_string(sid_w);
        unsafe {
            let _ = LocalFree(sid_w as HLOCAL);
        }
        Ok(sid_str)
    }

    fn open_no_follow_checked(
        path: &Path,
        desired_access: u32,
        op_name: &str,
    ) -> Result<(OwnedWinHandle, BY_HANDLE_FILE_INFORMATION), PlatformError> {
        let path_w = to_wide_nul(path.as_os_str());
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                format!("{op_name}: CreateFileW failed on {}", path.display()),
            ));
        }
        let handle = OwnedWinHandle(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                format!(
                    "{op_name}: GetFileInformationByHandle failed on {}",
                    path.display()
                ),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::ReparseBlocked(format!(
                "path '{}' must not be a symlink or reparse point",
                path.display()
            )));
        }
        Ok((handle, info))
    }

    fn build_owner_only_dacl(is_dir: bool) -> Result<(OwnedLocalSd, *mut ACL), PlatformError> {
        let user_sid = current_user_sid_string()?;
        let sddl = if is_dir {
            format!("D:P(A;OICI;GA;;;{user_sid})(A;OICI;GA;;;SY)")
        } else {
            format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)")
        };
        let sddl_w = to_wide_nul(OsStr::new(&sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into(),
            ));
        }
        let owned_sd = OwnedLocalSd(sd);

        let mut dacl_present: BOOL = 0;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: BOOL = 0;
        let ok = unsafe {
            GetSecurityDescriptorDacl(
                owned_sd.0,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "GetSecurityDescriptorDacl failed".into(),
            ));
        }
        Ok((owned_sd, dacl))
    }

    pub fn current_user_sid_string() -> Result<String, PlatformError> {
        let mut token: HANDLE = null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "OpenProcessToken failed".into(),
            ));
        }
        let token = OwnedWinHandle(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            let err = unsafe { GetLastError() };
            return Err(PlatformError::Win32(
                err,
                "GetTokenInformation size query failed".into(),
            ));
        }

        let word_count = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; word_count];
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut returned,
            )
        };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        drop(token);
        if ok == 0 {
            return Err(PlatformError::Win32(
                err,
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }
        if (returned as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(PlatformError::Win32(
                122,
                "GetTokenInformation(TokenUser) returned truncated struct".into(),
            ));
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    pub fn protect_path_owner_only(path: &Path) -> Result<(), PlatformError> {
        let (handle, info) = open_no_follow_checked(
            path,
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            "protect_path_owner_only",
        )?;
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let (_owned_sd, dacl) = build_owner_only_dacl(is_dir)?;

        let win32_err = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if win32_err != 0 {
            return Err(PlatformError::Win32(
                win32_err,
                format!("SetSecurityInfo failed on {}", path.display()),
            ));
        }
        Ok(())
    }

    pub(super) unsafe fn validate_dacl_aces(
        dacl: *const ACL,
        my_sid: &str,
        path: &Path,
    ) -> Result<(), PlatformError> {
        if dacl.is_null() {
            return Err(PlatformError::InsecurePermissions(format!(
                "{} has NULL DACL (world-accessible)",
                path.display()
            )));
        }
        let ace_count = (*dacl).AceCount;
        for i in 0..ace_count {
            let mut ace_ptr: *mut core::ffi::c_void = null_mut();
            if GetAce(dacl, u32::from(i), &mut ace_ptr) == 0 || ace_ptr.is_null() {
                return Err(PlatformError::InsecurePermissions(format!(
                    "{} failed to inspect DACL ACE #{i}",
                    path.display()
                )));
            }
            let hdr = &*(ace_ptr.cast::<ACE_HEADER>());
            match hdr.AceType {
                ACCESS_ALLOWED_ACE_TYPE_U8 => {
                    if usize::from(hdr.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                        return Err(PlatformError::InsecurePermissions(format!(
                            "{} contains truncated ACCESS_ALLOWED_ACE at index {i}",
                            path.display()
                        )));
                    }
                    let ace = &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>());
                    let trustee_sid = addr_of!(ace.SidStart) as PSID;
                    let sid_str = sid_to_string(trustee_sid).map_err(|e| {
                        PlatformError::InsecurePermissions(format!(
                            "{} has unreadable trustee SID in ACE #{i}: {e}",
                            path.display()
                        ))
                    })?;
                    let trusted = sid_str.eq_ignore_ascii_case(my_sid)
                        || sid_str.eq_ignore_ascii_case("S-1-5-18") // LOCAL SYSTEM
                        || sid_str.eq_ignore_ascii_case("S-1-5-32-544"); // Administrators
                    if !trusted {
                        return Err(PlatformError::InsecurePermissions(format!(
                            "{} grants access to non-owner SID {}",
                            path.display(),
                            sid_str
                        )));
                    }
                }
                ACCESS_DENIED_ACE_TYPE_U8 => {}
                other => {
                    return Err(PlatformError::InsecurePermissions(format!(
                        "{} contains disallowed or unknown ACE type {other} at index {i}",
                        path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn verify_owner_only_file_win(path: &Path) -> Result<(), PlatformError> {
        let (handle, _info) = open_no_follow_checked(
            path,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            "verify_owner_only_file",
        )?;

        let my_sid = current_user_sid_string()?;
        let mut owner_sid: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 || sd.is_null() {
            return Err(PlatformError::Win32(
                rc,
                format!("GetSecurityInfo failed on {}", path.display()),
            ));
        }
        let _owned_sd = OwnedLocalSd(sd);

        let owner_str = sid_to_string(owner_sid)?;
        if !owner_str.eq_ignore_ascii_case(&my_sid)
            && !owner_str.eq_ignore_ascii_case("S-1-5-18")
            && !owner_str.eq_ignore_ascii_case("S-1-5-32-544")
        {
            return Err(PlatformError::InsecurePermissions(format!(
                "{} owned by foreign SID {}",
                path.display(),
                owner_str
            )));
        }
        unsafe { validate_dacl_aces(dacl, &my_sid, path) }
    }

    pub fn write_secret_file_owner_only_win(
        path: &Path,
        tmp_path: &Path,
        bytes: &[u8],
    ) -> Result<(), PlatformError> {
        let (_sddl_sd, dacl) = build_owner_only_dacl(false)?;

        let mut abs_sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let abs_sd_ptr: PSECURITY_DESCRIPTOR = (&mut abs_sd as *mut SECURITY_DESCRIPTOR).cast();
        if unsafe { InitializeSecurityDescriptor(abs_sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "InitializeSecurityDescriptor failed".into(),
            ));
        }
        if unsafe { SetSecurityDescriptorDacl(abs_sd_ptr, 1, dacl, 0) } == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "SetSecurityDescriptorDacl failed".into(),
            ));
        }
        if unsafe { SetSecurityDescriptorControl(abs_sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
            == 0
        {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed".into(),
            ));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: abs_sd_ptr,
            bInheritHandle: 0,
        };

        let tmp_w = to_wide_nul(tmp_path.as_os_str());
        let h = unsafe {
            CreateFileW(
                tmp_w.as_ptr(),
                GENERIC_WRITE | WRITE_DAC | FILE_READ_ATTRIBUTES,
                0,
                &sa,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32,
            )));
        }

        let mut file = unsafe { File::from_raw_handle(h as _) };
        let write_res = file.write_all(bytes).and_then(|_| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(tmp_path);
            return Err(PlatformError::Io(e));
        }

        // Re-check destination is not a reparse point or directory before atomic replace.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                let _ = std::fs::remove_file(tmp_path);
                return Err(PlatformError::ReparseBlocked(format!(
                    "secret file '{}' must not be a symlink or reparse point",
                    path.display()
                )));
            }
            if meta.is_dir() {
                let _ = std::fs::remove_file(tmp_path);
                return Err(PlatformError::Denied(format!(
                    "secret file target '{}' is a directory",
                    path.display()
                )));
            }
        }

        let dst_w = to_wide_nul(path.as_os_str());
        let moved = unsafe {
            MoveFileExW(
                tmp_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let err = unsafe { GetLastError() };
            let _ = std::fs::remove_file(tmp_path);
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                err as i32,
            )));
        }

        protect_path_owner_only(path)?;
        Ok(())
    }
}

pub fn current_user_sid_string() -> Result<String, PlatformError> {
    #[cfg(windows)]
    {
        win_acl::current_user_sid_string()
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        Ok(format!("uid:{uid}"))
    }
}

pub fn protect_path_owner_only(path: &Path) -> Result<(), PlatformError> {
    #[cfg(windows)]
    {
        win_acl::protect_path_owner_only(path)
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::RawFd;

        struct OwnedFd(RawFd);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        let _ = libc::close(self.0);
                    }
                }
            }
        }

        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| PlatformError::Denied("embedded NUL in path".into()))?;
        let raw_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            let is_symlink_err = err.raw_os_error() == Some(libc::ELOOP);
            #[cfg(target_os = "freebsd")]
            let is_symlink_err = is_symlink_err || err.raw_os_error() == Some(libc::EMLINK);
            if is_symlink_err {
                return Err(PlatformError::ReparseBlocked(format!(
                    "path '{}' must not be a symlink",
                    path.display()
                )));
            }
            return Err(PlatformError::Io(err));
        }
        let fd = OwnedFd(raw_fd);

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.0, &mut st) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let mode: libc::mode_t = match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => 0o600,
            libc::S_IFDIR => 0o700,
            libc::S_IFLNK => {
                return Err(PlatformError::ReparseBlocked(format!(
                    "path '{}' must not be a symlink",
                    path.display()
                )));
            }
            _ => {
                return Err(PlatformError::Denied(format!(
                    "refusing to chmod non-regular/non-directory path '{}'",
                    path.display()
                )));
            }
        };
        if unsafe { libc::fchmod(fd.0, mode) } != 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

/// Verifies a secret or key input file is not a symlink/reparse point and has owner-only ACLs/modes.
pub fn verify_owner_only_file(path: &Path) -> Result<(), PlatformError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PlatformError::ReparseBlocked(format!(
            "secret file '{}' must not be a symlink",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        win_acl::verify_owner_only_file_win(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(PlatformError::InsecurePermissions(format!(
                "{} (mode {:o})",
                path.display(),
                mode
            )));
        }
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err(PlatformError::InsecurePermissions(format!(
                "{} (uid {} != {})",
                path.display(),
                meta.uid(),
                my_uid
            )));
        }
    }
    Ok(())
}

/// Atomically writes secret bytes to `path` with owner-only permissions from file creation.
///
/// Creates a randomly named sibling temp file with owner-only ACL/mode from creation (passing
/// an explicit protected owner-only `SECURITY_DESCRIPTOR` via `SECURITY_ATTRIBUTES` on Windows,
/// and `0o600` + `O_NOFOLLOW` on Unix so bytes are never exposed with default permissions),
/// flushes with `sync_all()`, and atomically replaces `path` (`MoveFileExW` on Windows, `rename`
/// on Unix).
pub fn write_secret_file_owner_only(path: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PlatformError::ReparseBlocked(format!(
                "secret file '{}' must not be a symlink",
                path.display()
            )));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0 {
                return Err(PlatformError::ReparseBlocked(format!(
                    "secret file '{}' must not be a reparse point",
                    path.display()
                )));
            }
        }
        if meta.is_dir() {
            return Err(PlatformError::Denied(format!(
                "secret file target '{}' is a directory",
                path.display()
            )));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}", uuid::Uuid::new_v4()));

    #[cfg(windows)]
    {
        win_acl::write_secret_file_owner_only_win(path, &tmp_path, bytes)
    }

    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }

        let mut file = opts.open(&tmp_path)?;
        let write_res = file.write_all(bytes).and_then(|_| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PlatformError::Io(e));
        }

        if let Err(e) = protect_path_owner_only(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PlatformError::Io(e));
        }

        protect_path_owner_only(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_secret_file_owner_only_roundtrip_and_atomic_overwrite() {
        let dir =
            std::env::temp_dir().join(format!("wardline_acl_secret_{}", uuid::Uuid::new_v4()));
        let secret_path = dir.join("nested").join("key.bin");

        let payload_v1 = b"super-secret-key-material-v1";
        write_secret_file_owner_only(&secret_path, payload_v1).expect("initial secret write");
        assert_eq!(std::fs::read(&secret_path).expect("read v1"), payload_v1);
        verify_owner_only_file(&secret_path).expect("verify v1 owner-only");

        let payload_v2 = b"rotated-secret-key-material-v2";
        write_secret_file_owner_only(&secret_path, payload_v2).expect("overwrite secret write");
        assert_eq!(std::fs::read(&secret_path).expect("read v2"), payload_v2);
        verify_owner_only_file(&secret_path).expect("verify v2 owner-only");

        // Ensure no leftover temporary sibling files remain.
        let entries: Vec<_> = std::fs::read_dir(secret_path.parent().expect("parent"))
            .expect("read dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "key.bin");

        // Refuses writing onto an existing directory.
        assert!(matches!(
            write_secret_file_owner_only(&dir, b"nope"),
            Err(PlatformError::Denied(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_owner_only_creates_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("wardline_acl_unix_0600_{}", uuid::Uuid::new_v4()));
        let secret_path = dir.join("secret.key");

        write_secret_file_owner_only(&secret_path, b"unix-secret-bytes")
            .expect("write unix secret");
        let meta = std::fs::symlink_metadata(&secret_path).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        verify_owner_only_file(&secret_path).expect("verify owner-only");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn protect_path_owner_only_blocks_symlink_and_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_acl_unix_reparse_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");

        let target = dir.join("real.txt");
        std::fs::write(&target, b"real").expect("write target");
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        assert!(matches!(
            protect_path_owner_only(&link),
            Err(PlatformError::ReparseBlocked(_))
        ));

        let fifo = dir.join("pipe.fifo");
        let cfifo = CString::new(fifo.as_os_str().as_bytes()).expect("cstr");
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            protect_path_owner_only(&fifo),
            Err(PlatformError::Denied(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win_acl_blocks_junction_reparse_and_validates_dacl_ace_types() {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;

        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, ACE_HEADER, ACL, PSECURITY_DESCRIPTOR,
        };

        // 1. Reparse point / NTFS junction blocked in protect_path_owner_only, verify_owner_only_file,
        //    and write_secret_file_owner_only.
        let dir =
            std::env::temp_dir().join(format!("wardline_acl_win_reparse_{}", uuid::Uuid::new_v4()));
        let target_dir = dir.join("target");
        let junction = dir.join("junction");
        std::fs::create_dir_all(&target_dir).expect("create target dir");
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
            protect_path_owner_only(&junction),
            Err(PlatformError::ReparseBlocked(_))
        ));
        assert!(matches!(
            verify_owner_only_file(&junction),
            Err(PlatformError::ReparseBlocked(_))
        ));
        assert!(matches!(
            write_secret_file_owner_only(&junction, b"secret"),
            Err(PlatformError::ReparseBlocked(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // 2. Validate DACL ACE inspection rejects unknown/callback/object/compound/foreign/truncated ACEs
        //    while allowing pure ACCESS_DENIED_ACE (type 1) alongside trusted owner ACEs.
        let my_sid = current_user_sid_string().expect("current user sid");
        let check_sddl = |sddl: &str| -> Result<(), PlatformError> {
            let sddl_w: Vec<u16> = OsStr::new(sddl)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            };
            assert!(ok != 0 && !sd.is_null(), "SDDL parse failed for {sddl}");
            let mut present = 0;
            let mut dacl: *mut ACL = null_mut();
            let mut defaulted = 0;
            assert_ne!(
                unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) },
                0
            );
            let res = unsafe { win_acl::validate_dacl_aces(dacl, &my_sid, Path::new("synthetic")) };
            unsafe {
                let _ = LocalFree(sd as HLOCAL);
            }
            res
        };

        // Pure owner + SYSTEM + explicit DENY Everyone is accepted.
        let ok_sddl = format!("D:P(D;;GA;;;WD)(A;;GA;;;{my_sid})(A;;GA;;;SY)");
        check_sddl(&ok_sddl).expect("owner + deny ACE should pass");

        // Foreign Everyone allow ACE rejected.
        let bad_everyone = format!("D:P(A;;GA;;;{my_sid})(A;;GR;;;WD)");
        assert!(matches!(
            check_sddl(&bad_everyone),
            Err(PlatformError::InsecurePermissions(_))
        ));

        // Synthetic ACL with disallowed ACE types (compound=4, object=5, callback=9, callback_object=11),
        // truncated ACCESS_ALLOWED_ACE (type=0, size=4), and corrupt SID (type=0, size=16, invalid SID
        // revision 0xFF) MUST all fail closed.
        #[repr(C, align(4))]
        struct SyntheticAcl {
            acl: ACL,
            ace_hdr: ACE_HEADER,
            payload: [u8; 16],
        }
        for (ace_type, ace_size, payload) in [
            (4u8, 12u16, [0u8; 16]),
            (5, 12, [0u8; 16]),
            (9, 12, [0u8; 16]),
            (11, 12, [0u8; 16]),
            (0, 4, [0u8; 16]),
            (0, 16, [0, 0, 0, 0, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let syn = SyntheticAcl {
                acl: ACL {
                    AclRevision: 4,
                    Sbz1: 0,
                    AclSize: (std::mem::size_of::<ACL>() + usize::from(ace_size)) as u16,
                    AceCount: 1,
                    Sbz2: 0,
                },
                ace_hdr: ACE_HEADER {
                    AceType: ace_type,
                    AceFlags: 0,
                    AceSize: ace_size,
                },
                payload,
            };
            let res = unsafe {
                win_acl::validate_dacl_aces(
                    &syn.acl as *const ACL,
                    &my_sid,
                    Path::new("synthetic_ace"),
                )
            };
            assert!(
                matches!(res, Err(PlatformError::InsecurePermissions(_))),
                "expected InsecurePermissions for ace_type={ace_type} ace_size={ace_size}, got {res:?}"
            );
        }
    }
}
