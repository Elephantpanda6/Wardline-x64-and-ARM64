#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::path::looks_like_windows_path;
use crate::TargetOs;

const BLOCKED_WINDOWS_LOLBINS: &[&str] = &[
    "cmd.exe",
    "cmd",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "wscript.exe",
    "wscript",
    "cscript.exe",
    "cscript",
    "mshta.exe",
    "mshta",
    "rundll32.exe",
    "rundll32",
    "regsvr32.exe",
    "regsvr32",
    "certutil.exe",
    "certutil",
    "bitsadmin.exe",
    "bitsadmin",
    "msiexec.exe",
    "msiexec",
    "wmic.exe",
    "wmic",
    "forfiles.exe",
    "forfiles",
    "pcalua.exe",
    "pcalua",
    "installutil.exe",
    "installutil",
    "msbuild.exe",
    "msbuild",
    "bash.exe",
    "bash",
    "sh.exe",
    "sh",
    "python.exe",
    "python",
    "python3.exe",
    "python3",
    "perl.exe",
    "perl",
    "ruby.exe",
    "ruby",
    "php.exe",
    "php",
    "lua.exe",
    "lua",
    "wsl.exe",
    "wsl",
    "reg.exe",
    "reg",
    "schtasks.exe",
    "schtasks",
    "sc.exe",
    "sc",
    "netsh.exe",
    "netsh",
    "odbcconf.exe",
    "odbcconf",
    "mavinject.exe",
    "mavinject",
    "cmstp.exe",
    "cmstp",
];

const BLOCKED_WINDOWS_SCRIPT_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sct",
    "lnk", "com", "scr", "pif", "msi", "cpl",
];

const BLOCKED_UNIX_LOLBINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "pwsh",
    "osascript",
    "perl",
    "ruby",
    "python",
    "python3",
    "php",
    "lua",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "runuser",
    "nsenter",
    "unshare",
    "chroot",
    "expect",
    "tclsh",
    "env",
    "xargs",
    "nohup",
    "setsid",
    "script",
    "strace",
    "ltrace",
    "gdb",
    "lldb",
    "watch",
    "ionice",
    "taskset",
    "chrt",
    "flock",
];

const BLOCKED_UNIX_SCRIPT_EXTENSIONS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "csh",
    "ksh",
    "fish",
    "command",
    "applescript",
    "scpt",
    "py",
    "rb",
    "pl",
    "php",
    "lua",
];

const VERSIONED_INTERPRETER_FAMILIES: &[&str] = &[
    "python", "perl", "ruby", "php", "lua", "bash", "zsh", "ksh", "tclsh", "pwsh",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableRisk {
    Clean,
    LolBin(String),
    ScriptExtension(String),
}

fn clean_executable_basename(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || c == '\\' || c == '/');
    let last = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let b = last.as_bytes();
    let without_drive = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &last[2..]
    } else {
        last
    };
    let without_ads = without_drive
        .split_once(':')
        .map_or(without_drive, |(head, _)| head);
    without_ads
        .trim()
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase()
}

fn is_version_suffix(suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    let bytes = suffix.as_bytes();
    let mut i = 0usize;
    let mut saw_digit = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            i += 1;
        } else if b == b'.' || b == b'-' {
            if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                i += 1;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    saw_digit
}

fn is_versioned_blocked_interpreter(stem: &str) -> bool {
    VERSIONED_INTERPRETER_FAMILIES
        .iter()
        .any(|base| stem.strip_prefix(base).is_some_and(is_version_suffix))
}

pub fn classify_executable_for_os(executable: &str, os: TargetOs) -> ExecutableRisk {
    let clean = clean_executable_basename(executable);
    if clean.is_empty() {
        return ExecutableRisk::Clean;
    }

    let check_windows =
        os == TargetOs::Windows || looks_like_windows_path(executable) || clean.ends_with(".exe");
    if check_windows && BLOCKED_WINDOWS_LOLBINS.contains(&clean.as_str()) {
        return ExecutableRisk::LolBin(clean);
    }

    if os.is_unix() && BLOCKED_UNIX_LOLBINS.contains(&clean.as_str()) {
        return ExecutableRisk::LolBin(clean);
    }

    let version_stem = if check_windows {
        clean.strip_suffix(".exe").unwrap_or(&clean)
    } else {
        clean.as_str()
    };
    if is_versioned_blocked_interpreter(version_stem) {
        return ExecutableRisk::LolBin(clean);
    }

    if let Some((_, ext)) = clean.rsplit_once('.') {
        if BLOCKED_WINDOWS_SCRIPT_EXTENSIONS.contains(&ext) {
            return ExecutableRisk::ScriptExtension(ext.to_string());
        }
        if os.is_unix() && BLOCKED_UNIX_SCRIPT_EXTENSIONS.contains(&ext) {
            return ExecutableRisk::ScriptExtension(ext.to_string());
        }
    }

    ExecutableRisk::Clean
}

pub fn classify_executable_name(executable: &str) -> ExecutableRisk {
    classify_executable_for_os(executable, TargetOs::host())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_lolbins_including_trailing_dot_evasion() {
        assert!(matches!(
            classify_executable_name(r"C:\Windows\System32\cmd.exe. "),
            ExecutableRisk::LolBin(_)
        ));
        assert!(matches!(
            classify_executable_name("PowerShell.EXE"),
            ExecutableRisk::LolBin(_)
        ));
        assert!(matches!(
            classify_executable_name(r"D:\tools\payload.Ps1."),
            ExecutableRisk::ScriptExtension(_)
        ));
        assert_eq!(
            classify_executable_name(r"C:\Tools\rg.exe"),
            ExecutableRisk::Clean
        );
    }

    #[test]
    fn blocks_unix_lolbins_and_scripts() {
        assert!(matches!(
            classify_executable_for_os("/bin/sh", TargetOs::Linux),
            ExecutableRisk::LolBin(_)
        ));
        assert!(matches!(
            classify_executable_for_os("/usr/bin/python3", TargetOs::MacOs),
            ExecutableRisk::LolBin(_)
        ));
        assert!(matches!(
            classify_executable_for_os("helper.py", TargetOs::Linux),
            ExecutableRisk::ScriptExtension(_)
        ));
        assert_eq!(
            classify_executable_for_os("/usr/bin/id", TargetOs::Linux),
            ExecutableRisk::Clean
        );
        for trampoline in [
            "strace", "ltrace", "gdb", "lldb", "pkexec", "su", "runuser", "xargs", "script",
            "watch", "ionice", "taskset", "chrt", "flock",
        ] {
            assert!(
                matches!(
                    classify_executable_for_os(&format!("/usr/bin/{trampoline}"), TargetOs::Linux),
                    ExecutableRisk::LolBin(_)
                ),
                "expected Unix trampoline/tracer '{trampoline}' to be classified as LolBin"
            );
        }
    }

    #[test]
    fn blocks_versioned_interpreters_cross_os_lolbins_and_basename_evasion() {
        for exe in [
            "/usr/bin/python3.12",
            "python3.11",
            "python-3.12",
            "/usr/bin/perl5.38",
            "/usr/bin/ruby3.2",
            "/usr/bin/php8.3",
            "/usr/bin/lua5.4",
            "/usr/bin/pwsh",
            "/usr/bin/pwsh7",
            "/bin/bash5",
            "/bin/zsh5.9",
            "/bin/ksh93",
            "/usr/bin/tclsh8.6",
            " /usr/bin/python3.12/ ",
        ] {
            assert!(
                matches!(
                    classify_executable_for_os(exe, TargetOs::Linux),
                    ExecutableRisk::LolBin(_)
                ),
                "expected Unix interpreter/evasion '{exe}' to be LolBin"
            );
        }

        for exe in [
            r"C:\Windows\System32\cmd.exe\",
            r"C:\Windows\System32\cmd.exe::$DATA",
            r"C:\Windows\System32\cmd.exe:hidden",
            r"C:\Python312\python.exe",
            r"C:\Python312\python3.12.exe",
            r"C:\msys64\usr\bin\sh.exe",
            r"C:\Strawberry\perl\bin\perl.exe",
            r"C:\Ruby32\bin\ruby.exe",
            r"C:\php\php.exe",
            r"C:\lua\lua.exe",
            r"C:\Program Files\PowerShell\7\pwsh7.exe",
        ] {
            assert!(
                matches!(
                    classify_executable_for_os(exe, TargetOs::Windows),
                    ExecutableRisk::LolBin(_)
                ),
                "expected Windows LOLBin/evasion '{exe}' to be LolBin"
            );
        }

        assert_eq!(
            classify_executable_for_os("/usr/bin/python-config", TargetOs::Linux),
            ExecutableRisk::Clean
        );
        assert_eq!(
            classify_executable_for_os("/usr/bin/pythonista", TargetOs::Linux),
            ExecutableRisk::Clean
        );
        assert!(matches!(
            classify_executable_for_os("python3.py", TargetOs::Linux),
            ExecutableRisk::ScriptExtension(_)
        ));
    }
}
