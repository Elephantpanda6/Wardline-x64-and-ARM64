use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use crate::PlatformError;

#[cfg(windows)]
mod win_acl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, BOOL, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetAce, GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::PlatformError;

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

    pub fn current_user_sid_string() -> Result<String, PlatformError> {
        let mut token: HANDLE = null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "OpenProcessToken failed".into(),
            ));
        }

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            let err = unsafe { GetLastError() };
            unsafe { CloseHandle(token) };
            return Err(PlatformError::Win32(
                err,
                "GetTokenInformation size query failed".into(),
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    pub fn protect_path_owner_only(path: &Path) -> Result<(), PlatformError> {
        let user_sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;OICI;GA;;;{user_sid})(A;OICI;GA;;;SY)");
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

        let mut dacl_present: BOOL = 0;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: BOOL = 0;
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            let err = unsafe { GetLastError() };
            unsafe { LocalFree(sd as HLOCAL) };
            return Err(PlatformError::Win32(
                err,
                "GetSecurityDescriptorDacl failed".into(),
            ));
        }

        let path_w = to_wide_nul(path.as_os_str());
        let win32_err = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr().cast_mut(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        unsafe {
            let _ = LocalFree(sd as HLOCAL);
        }
        if win32_err != 0 {
            return Err(PlatformError::Win32(
                win32_err,
                format!("SetNamedSecurityInfoW failed on {}", path.display()),
            ));
        }
        Ok(())
    }

    pub fn verify_owner_only_file_win(path: &Path) -> Result<(), PlatformError> {
        let path_w = to_wide_nul(path.as_os_str());
        let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(PlatformError::Win32(
                unsafe { GetLastError() },
                format!("GetFileAttributesW failed on {}", path.display()),
            ));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::ReparseBlocked(format!(
                "secret file '{}' must not be a symlink or reparse point",
                path.display()
            )));
        }

        let my_sid = current_user_sid_string()?;
        let mut owner_sid: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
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
                format!("GetNamedSecurityInfoW failed on {}", path.display()),
            ));
        }

        let check_res = (|| -> Result<(), PlatformError> {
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
            if dacl.is_null() {
                return Err(PlatformError::InsecurePermissions(format!(
                    "{} has NULL DACL (world-accessible)",
                    path.display()
                )));
            }
            let ace_count = unsafe { (*dacl).AceCount };
            for i in 0..ace_count {
                let mut ace_ptr: *mut core::ffi::c_void = null_mut();
                if unsafe { GetAce(dacl, u32::from(i), &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    continue;
                }
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                if ace.Header.AceType == ACCESS_ALLOWED_ACE_TYPE_U8 {
                    let trustee_sid = (&ace.SidStart as *const u32) as PSID;
                    if let Ok(sid_str) = sid_to_string(trustee_sid) {
                        let trusted = sid_str.eq_ignore_ascii_case(&my_sid)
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
                }
            }
            Ok(())
        })();

        unsafe {
            let _ = LocalFree(sd as HLOCAL);
        }
        check_res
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
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)?;
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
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
/// Creates a randomly named sibling temp file using `create_new(true)` (and `0o600` mode on Unix
/// so bytes are never exposed with default `0644` permissions), flushes with `sync_all()`, applies
/// strict owner-only ACLs/modes, atomically renames into `path`, and re-applies owner-only
/// protection on the destination.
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

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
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

    let rename_res = match std::fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            #[cfg(windows)]
            {
                if let Ok(meta) = std::fs::symlink_metadata(path) {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
                    if !meta.file_type().is_symlink()
                        && !meta.is_dir()
                        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) == 0
                    {
                        let _ = std::fs::remove_file(path);
                        std::fs::rename(&tmp_path, path)
                    } else {
                        Err(first_err)
                    }
                } else {
                    Err(first_err)
                }
            }
            #[cfg(not(windows))]
            {
                Err(first_err)
            }
        }
    };

    if let Err(e) = rename_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(PlatformError::Io(e));
    }

    protect_path_owner_only(path)?;
    Ok(())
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
}
