use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::driver::SandboxInitError;

const IMAGE_SIG_DOMAIN: &[u8] = b"wardline.image.v2\0";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenImageManifest {
    pub format_version: u32,
    pub arch: String,
    pub kernel_file: String,
    pub kernel_sha256: String,
    pub rootfs_file: String,
    pub rootfs_sha256: String,
    #[serde(default)]
    pub snapshot_file: Option<String>,
    #[serde(default)]
    pub snapshot_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_file_sha256: Option<String>,
    pub build_epoch: u64,
}

fn ensure_safe_rel_filename(name: &str) -> Result<(), SandboxInitError> {
    if name.is_empty() || name.contains(['/', '\\', '\0', ':']) || name == "." || name == ".." {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "invalid relative image filename '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SandboxInitError::ImageVerificationFailed(format!(
            "invalid relative image filename '{name}'"
        ))),
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(target_os = "macos")]
fn is_macos_os_root_alias(path: &Path) -> bool {
    let expected = if path == Path::new("/var") {
        "private/var"
    } else if path == Path::new("/tmp") {
        "private/tmp"
    } else if path == Path::new("/etc") {
        "private/etc"
    } else {
        return false;
    };
    fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_os_root_alias(_path: &Path) -> bool {
    false
}

fn reject_dir_and_ancestor_symlinks(dir: &Path) -> Result<(), SandboxInitError> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        if matches!(comp, Component::Prefix(_)) {
            continue;
        }
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            SandboxInitError::ImageVerificationFailed(format!(
                "failed inspecting golden image path '{}': {e}",
                cur.display()
            ))
        })?;
        if is_symlink_or_reparse(&meta) && !is_macos_os_root_alias(&cur) {
            return Err(SandboxInitError::ImageVerificationFailed(format!(
                "symlink or reparse point rejected in golden image path '{}'",
                cur.display()
            )));
        }
    }
    let dir_meta = fs::symlink_metadata(dir).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!(
            "failed inspecting golden image dir '{}': {e}",
            dir.display()
        ))
    })?;
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "golden image dir '{}' must be a regular directory",
            dir.display()
        )));
    }
    Ok(())
}

fn inspect_regular_no_symlink(path: &Path) -> Result<fs::Metadata, SandboxInitError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!(
            "failed inspecting '{}': {e}",
            path.display()
        ))
    })?;
    if is_symlink_or_reparse(&meta) {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "symlink or reparse point rejected in golden image asset '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "non-regular file rejected in golden image asset '{}'",
            path.display()
        )));
    }
    Ok(meta)
}

fn open_regular_no_symlink(path: &Path) -> Result<File, SandboxInitError> {
    let pre_meta = inspect_regular_no_symlink(path)?;
    let f = File::open(path).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!(
            "failed opening '{}': {e}",
            path.display()
        ))
    })?;
    let fd_meta = f.metadata().map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!(
            "failed inspecting opened '{}': {e}",
            path.display()
        ))
    })?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "opened golden image asset '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != fd_meta.dev() || pre_meta.ino() != fd_meta.ino() {
            return Err(SandboxInitError::ImageVerificationFailed(format!(
                "TOCTOU file identity mismatch while opening '{}'",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;
    Ok(f)
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SandboxInitError> {
    let f = open_regular_no_symlink(path)?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            SandboxInitError::ImageVerificationFailed(format!(
                "failed reading '{}': {e}",
                path.display()
            ))
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "golden image metadata file '{}' exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Validates that a manifest asset filename is a safe single relative component (no empty name,
/// no `/`, `\`, `:`, `..`, or NUL byte) and that the resolved path under `dir` exists as a
/// regular non-symlink, non-reparse file.
pub fn validate_manifest_rel_filename(dir: &Path, name: &str) -> Result<PathBuf, SandboxInitError> {
    ensure_safe_rel_filename(name)?;
    let path = dir.join(name);
    inspect_regular_no_symlink(&path)?;
    Ok(path)
}

pub fn sha256_file_hex(path: &Path) -> Result<String, SandboxInitError> {
    let mut f = open_regular_no_symlink(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            SandboxInitError::ImageVerificationFailed(format!(
                "failed reading '{}': {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn manifest_signing_bytes(manifest: &GoldenImageManifest) -> Result<Vec<u8>, SandboxInitError> {
    let canonical = serde_json::to_vec(manifest).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!("manifest serialize error: {e}"))
    })?;
    let mut msg = Vec::with_capacity(IMAGE_SIG_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(IMAGE_SIG_DOMAIN);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_golden_image_dir(
    dir: &Path,
    arch: &str,
    kernel_file: &str,
    rootfs_file: &str,
    snapshot_file: Option<&str>,
    build_epoch: u64,
    signing_seed: [u8; 32],
) -> Result<GoldenImageManifest, SandboxInitError> {
    sign_golden_image_dir_with_mem(
        dir,
        arch,
        kernel_file,
        rootfs_file,
        snapshot_file,
        None,
        build_epoch,
        signing_seed,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_golden_image_dir_with_mem(
    dir: &Path,
    arch: &str,
    kernel_file: &str,
    rootfs_file: &str,
    snapshot_file: Option<&str>,
    mem_file: Option<&str>,
    build_epoch: u64,
    signing_seed: [u8; 32],
) -> Result<GoldenImageManifest, SandboxInitError> {
    reject_dir_and_ancestor_symlinks(dir)?;
    ensure_safe_rel_filename(kernel_file)?;
    ensure_safe_rel_filename(rootfs_file)?;
    if let Some(s) = snapshot_file {
        ensure_safe_rel_filename(s)?;
    }
    if let Some(m) = mem_file {
        ensure_safe_rel_filename(m)?;
    }

    let kernel_sha256 = sha256_file_hex(&dir.join(kernel_file))?;
    let rootfs_sha256 = sha256_file_hex(&dir.join(rootfs_file))?;
    let snapshot_sha256 = match snapshot_file {
        Some(s) => Some(sha256_file_hex(&dir.join(s))?),
        None => None,
    };
    let mem_file_sha256 = match mem_file {
        Some(m) => Some(sha256_file_hex(&dir.join(m))?),
        None => None,
    };

    let manifest = GoldenImageManifest {
        format_version: 2,
        arch: arch.to_string(),
        kernel_file: kernel_file.to_string(),
        kernel_sha256,
        rootfs_file: rootfs_file.to_string(),
        rootfs_sha256,
        snapshot_file: snapshot_file.map(ToOwned::to_owned),
        snapshot_sha256,
        mem_file: mem_file.map(ToOwned::to_owned),
        mem_file_sha256,
        build_epoch,
    };

    let msg = manifest_signing_bytes(&manifest)?;
    let sk = SigningKey::from_bytes(&signing_seed);
    let sig = sk.sign(&msg);

    let json = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!("manifest serialize error: {e}"))
    })?;
    fs::write(dir.join("manifest.json"), json).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!("failed writing manifest.json: {e}"))
    })?;
    fs::write(dir.join("signature.bin"), sig.to_bytes()).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!("failed writing signature.bin: {e}"))
    })?;

    Ok(manifest)
}

pub fn verify_golden_image_dir(
    dir: &Path,
    pubkey_bytes: &[u8; 32],
) -> Result<GoldenImageManifest, SandboxInitError> {
    reject_dir_and_ancestor_symlinks(dir)?;
    let manifest_path = dir.join("manifest.json");
    let sig_path = dir.join("signature.bin");

    let manifest_raw = read_regular_file_capped(&manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: GoldenImageManifest = serde_json::from_slice(&manifest_raw).map_err(|e| {
        SandboxInitError::ImageVerificationFailed(format!("invalid manifest.json: {e}"))
    })?;
    if manifest.format_version != 2 {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "unsupported manifest version {}",
            manifest.format_version
        )));
    }

    let sig_raw = read_regular_file_capped(&sig_path, MAX_SIGNATURE_BYTES)?;
    let sig = Signature::from_slice(&sig_raw).map_err(|_| {
        SandboxInitError::ImageVerificationFailed(
            "signature.bin is not a valid Ed25519 signature".into(),
        )
    })?;
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| {
        SandboxInitError::ImageVerificationFailed("invalid Ed25519 image verifying key".into())
    })?;
    let msg = manifest_signing_bytes(&manifest)?;
    vk.verify_strict(&msg, &sig).map_err(|_| {
        SandboxInitError::ImageVerificationFailed("Ed25519 image signature check failed".into())
    })?;

    ensure_safe_rel_filename(&manifest.kernel_file)?;
    ensure_safe_rel_filename(&manifest.rootfs_file)?;
    let actual_kernel = sha256_file_hex(&dir.join(&manifest.kernel_file))?;
    if !actual_kernel.eq_ignore_ascii_case(manifest.kernel_sha256.trim()) {
        return Err(SandboxInitError::ImageVerificationFailed(
            "kernel SHA-256 mismatch".into(),
        ));
    }
    let actual_rootfs = sha256_file_hex(&dir.join(&manifest.rootfs_file))?;
    if !actual_rootfs.eq_ignore_ascii_case(manifest.rootfs_sha256.trim()) {
        return Err(SandboxInitError::ImageVerificationFailed(
            "rootfs SHA-256 mismatch".into(),
        ));
    }
    match (&manifest.snapshot_file, &manifest.snapshot_sha256) {
        (Some(snap), Some(expected)) => {
            ensure_safe_rel_filename(snap)?;
            let actual_snap = sha256_file_hex(&dir.join(snap))?;
            if !actual_snap.eq_ignore_ascii_case(expected.trim()) {
                return Err(SandboxInitError::ImageVerificationFailed(
                    "snapshot SHA-256 mismatch".into(),
                ));
            }
        }
        (None, None) => {}
        _ => {
            return Err(SandboxInitError::ImageVerificationFailed(
                "manifest snapshot_file and snapshot_sha256 must both be present or both absent"
                    .into(),
            ));
        }
    }
    match (&manifest.mem_file, &manifest.mem_file_sha256) {
        (Some(mem), Some(expected)) => {
            ensure_safe_rel_filename(mem)?;
            let actual_mem = sha256_file_hex(&dir.join(mem))?;
            if !actual_mem.eq_ignore_ascii_case(expected.trim()) {
                return Err(SandboxInitError::ImageVerificationFailed(
                    "mem_file SHA-256 mismatch".into(),
                ));
            }
        }
        (None, None) => {}
        _ => {
            return Err(SandboxInitError::ImageVerificationFailed(
                "manifest mem_file and mem_file_sha256 must both be present or both absent".into(),
            ));
        }
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_golden_image_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("wardline_img_t_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("vmlinux"), b"kernel-bytes-v1").unwrap();
        fs::write(dir.join("rootfs.ext4"), b"rootfs-bytes-v1").unwrap();

        let seed = [0x42u8; 32];
        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

        let manifest = sign_golden_image_dir(
            &dir,
            "arm64",
            "vmlinux",
            "rootfs.ext4",
            None,
            1_750_000_000,
            seed,
        )
        .unwrap();
        assert_eq!(manifest.format_version, 2);

        let verified = verify_golden_image_dir(&dir, &pubkey).unwrap();
        assert_eq!(verified, manifest);

        // Tamper one byte in rootfs -> rejected
        fs::write(dir.join("rootfs.ext4"), b"rootfs-bytes-X1").unwrap();
        assert!(matches!(
            verify_golden_image_dir(&dir, &pubkey),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mem_file_sha256_verified_and_half_specified_manifests_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_img_mem_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("vmlinux"), b"kernel-bytes-v1").unwrap();
        fs::write(dir.join("rootfs.ext4"), b"rootfs-bytes-v1").unwrap();
        fs::write(dir.join("vm.snap"), b"snap-bytes-v1").unwrap();
        fs::write(dir.join("vm.mem"), b"mem-bytes-v1").unwrap();

        let seed = [0x43u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey = sk.verifying_key().to_bytes();

        let manifest = sign_golden_image_dir_with_mem(
            &dir,
            "x64",
            "vmlinux",
            "rootfs.ext4",
            Some("vm.snap"),
            Some("vm.mem"),
            1_750_000_001,
            seed,
        )
        .unwrap();
        assert_eq!(manifest.mem_file.as_deref(), Some("vm.mem"));
        assert!(manifest.mem_file_sha256.is_some());

        let verified = verify_golden_image_dir(&dir, &pubkey).unwrap();
        assert_eq!(verified, manifest);

        // Tamper mem_file -> rejected
        fs::write(dir.join("vm.mem"), b"mem-bytes-TAMPERED").unwrap();
        assert!(matches!(
            verify_golden_image_dir(&dir, &pubkey),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));
        fs::write(dir.join("vm.mem"), b"mem-bytes-v1").unwrap();

        // Half-specified: mem_file without mem_file_sha256 -> rejected even if validly signed!
        let mut half_a = manifest.clone();
        half_a.mem_file_sha256 = None;
        let sig_a = sk.sign(&manifest_signing_bytes(&half_a).unwrap());
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&half_a).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("signature.bin"), sig_a.to_bytes()).unwrap();
        assert!(matches!(
            verify_golden_image_dir(&dir, &pubkey),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        // Half-specified: mem_file_sha256 without mem_file -> rejected even if validly signed!
        let mut half_b = manifest.clone();
        half_b.mem_file = None;
        let sig_b = sk.sign(&manifest_signing_bytes(&half_b).unwrap());
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&half_b).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("signature.bin"), sig_b.to_bytes()).unwrap();
        assert!(matches!(
            verify_golden_image_dir(&dir, &pubkey),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_drive_prefix_non_regular_files_and_accepts_uppercase_digests() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_img_m5_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for bad_name in [
            "",
            ".",
            "..",
            "../vmlinux",
            "sub/vmlinux",
            "sub\\vmlinux",
            "C:vmlinux",
            "C:\\vmlinux",
            "vmlinux:ads",
            "bad\0name",
        ] {
            assert!(
                matches!(
                    ensure_safe_rel_filename(bad_name),
                    Err(SandboxInitError::ImageVerificationFailed(_))
                ),
                "expected rejection for '{bad_name}'"
            );
        }
        assert!(ensure_safe_rel_filename("vmlinux-6.1").is_ok());

        // Non-regular file (directory) must be rejected by sha256_file_hex and validate_manifest_rel_filename.
        let subdir = dir.join("not_a_file");
        fs::create_dir_all(&subdir).unwrap();
        assert!(matches!(
            sha256_file_hex(&subdir),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));
        assert!(matches!(
            validate_manifest_rel_filename(&dir, "not_a_file"),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        // Uppercase SHA-256 digests in kernel_sha256 and rootfs_sha256 verify cleanly.
        fs::write(dir.join("vmlinux"), b"kernel-upper-v1").unwrap();
        fs::write(dir.join("rootfs.ext4"), b"rootfs-upper-v1").unwrap();
        let seed = [0x44u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey = sk.verifying_key().to_bytes();
        let mut manifest = sign_golden_image_dir(
            &dir,
            "x64",
            "vmlinux",
            "rootfs.ext4",
            None,
            1_750_000_002,
            seed,
        )
        .unwrap();
        manifest.kernel_sha256 = manifest.kernel_sha256.to_ascii_uppercase();
        manifest.rootfs_sha256 = manifest.rootfs_sha256.to_ascii_uppercase();
        let sig = sk.sign(&manifest_signing_bytes(&manifest).unwrap());
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("signature.bin"), sig.to_bytes()).unwrap();
        assert!(verify_golden_image_dir(&dir, &pubkey).is_ok());

        // Ancestor symlink on dir must be rejected fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = fs::canonicalize(&dir).unwrap();
            let real_parent = base.join("real_parent");
            let real_img = real_parent.join("img");
            fs::create_dir_all(&real_img).unwrap();
            fs::write(real_img.join("vmlinux"), b"k").unwrap();
            fs::write(real_img.join("rootfs.ext4"), b"r").unwrap();
            sign_golden_image_dir(&real_img, "x64", "vmlinux", "rootfs.ext4", None, 1, seed)
                .unwrap();

            let sym_parent = base.join("sym_parent");
            symlink(&real_parent, &sym_parent).unwrap();
            assert!(matches!(
                verify_golden_image_dir(&sym_parent.join("img"), &pubkey),
                Err(SandboxInitError::ImageVerificationFailed(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
