#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_core::{
    classify_executable_for_os, classify_executable_name, inspect_binary_bytes, inspect_pe_bytes,
    validate_architecture_policy, validate_binary_policy, ArchExecutionMode, BinaryFormat, PeClass,
    TargetArch, TargetOs,
};

const ALL_OS: [TargetOs; 5] = [
    TargetOs::Windows,
    TargetOs::Linux,
    TargetOs::MacOs,
    TargetOs::FreeBsd,
    TargetOs::Other,
];
const ALL_ARCH: [TargetArch; 2] = [TargetArch::X64, TargetArch::Arm64];
const ALL_MODES: [ArchExecutionMode; 3] = [
    ArchExecutionMode::StrictNative,
    ArchExecutionMode::AllowArm64Ec,
    ArchExecutionMode::AllowPrismX64,
];

fn exercise_binary_sample(sample: &[u8]) {
    let bin = inspect_binary_bytes(sample);
    let pe = inspect_pe_bytes(sample);

    if pe.class != PeClass::NotPe {
        assert_eq!(
            bin.format,
            BinaryFormat::Pe,
            "valid PE image must classify as BinaryFormat::Pe"
        );
        assert_eq!(
            bin.to_pe_class(),
            pe.class,
            "BinaryInfo::to_pe_class diverged from inspect_pe_bytes"
        );
    }

    for &os in &ALL_OS {
        for &arch in &ALL_ARCH {
            for &mode in &ALL_MODES {
                let res = validate_binary_policy(&bin, os, arch, mode);
                if bin.format == BinaryFormat::ScriptOrRaw {
                    assert!(
                        !res.allowed,
                        "ScriptOrRaw must always be rejected by validate_binary_policy"
                    );
                }
            }
        }
    }

    for &arch in &ALL_ARCH {
        for &mode in &ALL_MODES {
            let _ = validate_architecture_policy(pe.class, arch, mode);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Direct inspection of arbitrary fuzz bytes.
    exercise_binary_sample(data);

    // 2. Magic-prefixed variants to reach deep PE, ELF, Mach-O, and Mach-O FAT header parsers.
    let bounded = &data[..data.len().min(4096)];
    let magics: &[&[u8]] = &[
        b"MZ",
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ];
    let mut prefixed = Vec::with_capacity(bounded.len() + 4);
    for magic in magics {
        prefixed.clear();
        prefixed.extend_from_slice(magic);
        prefixed.extend_from_slice(bounded);
        exercise_binary_sample(&prefixed);
    }

    // 3. Fuzz OS-aware LOLBin/executable classifier on arbitrary UTF-8 names/paths.
    if let Ok(exe) = std::str::from_utf8(data) {
        let _ = classify_executable_name(exe);
        for &os in &ALL_OS {
            let _ = classify_executable_for_os(exe, os);
        }
    }
});
