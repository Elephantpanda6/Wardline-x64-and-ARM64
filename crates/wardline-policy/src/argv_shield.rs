#![forbid(unsafe_code)]

use std::path::Path;

const MAX_WRAPPER_UNWRAP_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedCommand {
    pub executable: String,
    pub args: Vec<String>,
    pub wrapper_chain: Vec<String>,
    pub wrapper_paths: Vec<String>,
}

pub fn normalize_bin_stem(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || c == '/' || c == '\\');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let without_drive = {
        let bytes = base.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &base[2..]
        } else {
            base
        }
    };
    let without_ads = without_drive
        .split_once(':')
        .map_or(without_drive, |(head, _)| head);
    let lower = without_ads
        .trim()
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = lower.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    lower
}

fn bin_matches_normalized(cand: &str, canon: &str) -> bool {
    if cand.is_empty() || canon.is_empty() {
        return false;
    }
    if cand == canon {
        return true;
    }
    let allow_free_threaded_t = matches!(canon, "python" | "python3" | "pythonw" | "pythonw3");
    if let Some(rest) = cand.strip_prefix(canon) {
        if allow_free_threaded_t && canon.ends_with(|c: char| c.is_ascii_digit()) && rest == "t" {
            return true;
        }
        if let Some(first) = rest.chars().next() {
            let tail_opt = if first.is_ascii_digit() {
                Some(rest)
            } else if (first == '-' || first == '.') && rest.len() > 1 {
                Some(&rest[1..])
            } else {
                None
            };
            if let Some(raw_tail) = tail_opt {
                let tail = if allow_free_threaded_t {
                    raw_tail.strip_suffix('t').unwrap_or(raw_tail)
                } else {
                    raw_tail
                };
                return tail.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && tail
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '.' || c == '-');
            }
        }
    }
    false
}

/// Version-tolerant basename matcher (e.g. `python3.12`, `python3`, or PEP 703 `python3.13t`
/// matches `python`), rejecting unrelated prefix or suffix collisions (e.g. `pythonista`,
/// `shred`, `git-1evil`, `git.0shell`).
pub fn bin_matches(candidate: &str, canonical: &str) -> bool {
    let cand = normalize_bin_stem(candidate);
    let canon = normalize_bin_stem(canonical);
    bin_matches_normalized(&cand, &canon)
}

fn is_env_assignment(tok: &str) -> bool {
    !tok.starts_with('-') && tok.contains('=') && !tok.starts_with('=')
}

/// Strict POSIX identifier `KEY=VALUE` matcher for `sudo` (rejects path separators or invalid keys
/// like `./evil=1` or `C:\evil\a=b` so paths containing `=` are never skipped as env vars).
fn is_posix_env_assignment(tok: &str) -> bool {
    let Some((key, _)) = tok.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_dangerous_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") || upper.starts_with("BASH_FUNC_") {
        return true;
    }
    matches!(
        upper.as_str(),
        "PATH"
            | "IFS"
            | "BASH_ENV"
            | "ENV"
            | "CDPATH"
            | "SHELLOPTS"
            | "PS4"
            | "PROMPT_COMMAND"
            | "ZDOTDIR"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "PYTHONHOME"
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "PERL5OPT"
            | "PERL5LIB"
            | "RUBYOPT"
            | "RUBYLIB"
            | "GIT_SSH_COMMAND"
            | "GIT_EXTERNAL_DIFF"
            | "GIT_EXEC_PATH"
            | "COMSPEC"
            | "PATHEXT"
            | "GCONV_PATH"
            | "HOSTALIASES"
            | "LOCALDOMAIN"
            | "RES_OPTIONS"
            | "MALLOC_CONF"
    )
}

fn is_known_wrapper(exe: &str) -> bool {
    if bin_matches(exe, "busybox") || bin_matches(exe, "toybox") {
        return true;
    }
    matches!(
        normalize_bin_stem(exe).as_str(),
        "env"
            | "timeout"
            | "nice"
            | "nohup"
            | "stdbuf"
            | "sudo"
            | "doas"
            | "busybox"
            | "toybox"
            | "command"
            | "chroot"
            | "ionice"
            | "taskset"
            | "chrt"
            | "flock"
            | "time"
            | "strace"
            | "ltrace"
            | "setsid"
            | "setarch"
            | "linux32"
            | "linux64"
            | "prlimit"
            | "xargs"
            | "watch"
            | "script"
            | "su"
            | "pkexec"
            | "runuser"
    )
}

fn parse_short_cluster(
    stem: &str,
    args: &[String],
    idx: usize,
    no_arg: &[char],
    val_arg: &[char],
    forbidden: &[char],
) -> Result<usize, String> {
    let tok = &args[idx];
    let body = &tok[1..];
    if body.is_empty() {
        return Err(format!(
            "wrapper '{stem}' unexpected bare '-' flag; denied fail-closed"
        ));
    }
    for (byte_off, ch) in body.char_indices() {
        if forbidden.contains(&ch) {
            return Err(format!(
                "wrapper '{stem}' forbidden flag '-{ch}' in '{tok}' blocked by argv shield"
            ));
        }
        if no_arg.contains(&ch) {
            continue;
        }
        if val_arg.contains(&ch) {
            let after = &body[byte_off + ch.len_utf8()..];
            if !after.is_empty() {
                return Ok(idx + 1);
            }
            if idx + 1 >= args.len() {
                return Err(format!(
                    "wrapper '{stem}' flag '-{ch}' missing required argument; denied fail-closed"
                ));
            }
            return Ok(idx + 2);
        }
        return Err(format!(
            "wrapper '{stem}' unrecognized short flag '-{ch}' in '{tok}'; denied fail-closed"
        ));
    }
    Ok(idx + 1)
}

fn parse_long_option(
    stem: &str,
    args: &[String],
    idx: usize,
    no_arg: &[&str],
    val_arg: &[&str],
    forbidden: &[&str],
) -> Result<usize, String> {
    let tok = &args[idx];
    let (opt_name, has_eq) = match tok.split_once('=') {
        Some((name, _)) => (name, true),
        None => (tok.as_str(), false),
    };
    if forbidden.contains(&opt_name) {
        return Err(format!(
            "wrapper '{stem}' forbidden flag '{tok}' blocked by argv shield"
        ));
    }
    if no_arg.contains(&opt_name) {
        if has_eq {
            return Err(format!(
                "wrapper '{stem}' flag '{opt_name}' does not accept a value; denied fail-closed"
            ));
        }
        return Ok(idx + 1);
    }
    if val_arg.contains(&opt_name) {
        if has_eq {
            return Ok(idx + 1);
        }
        if idx + 1 >= args.len() {
            return Err(format!(
                "wrapper '{stem}' flag '{opt_name}' missing required argument; denied fail-closed"
            ));
        }
        return Ok(idx + 2);
    }
    Err(format!(
        "wrapper '{stem}' unrecognized long flag '{tok}'; denied fail-closed"
    ))
}

/// Recursively unwraps known wrapper commands up to `MAX_WRAPPER_UNWRAP_DEPTH`, failing closed on
/// unknown flags, dangerous `env` assignments, forbidden trampoline wrappers, or depth exhaustion.
pub fn unwrap_command(executable: &str, args: &[String]) -> Result<UnwrappedCommand, String> {
    let mut cur_exe = executable.to_string();
    let mut cur_args: Vec<String> = args.to_vec();
    let mut chain = Vec::new();
    let mut wrapper_paths = Vec::new();

    for step in 0..=MAX_WRAPPER_UNWRAP_DEPTH {
        if !is_known_wrapper(&cur_exe) {
            break;
        }
        if step == MAX_WRAPPER_UNWRAP_DEPTH {
            return Err("wrapper nesting depth exceeded maximum (8); denied fail-closed".into());
        }

        let stem = normalize_bin_stem(&cur_exe);

        if matches!(
            stem.as_str(),
            "strace" | "ltrace" | "xargs" | "watch" | "script" | "su" | "pkexec" | "runuser"
        ) {
            return Err(format!(
                "command trampoline/tracer wrapper '{stem}' is blocked by argv shield"
            ));
        }

        if stem == "env" {
            let mut i = 0usize;
            let mut next_cmd: Option<usize> = None;
            while i < cur_args.len() {
                let al = cur_args[i].as_str();
                if al == "--" {
                    i += 1;
                    while i < cur_args.len() {
                        let tok = cur_args[i].as_str();
                        if is_env_assignment(tok) {
                            let key = tok.split_once('=').map(|(k, _)| k).unwrap_or("");
                            if is_dangerous_env_key(key) {
                                return Err(format!(
                                    "wrapper 'env' assignment to dangerous variable '{key}' is blocked by argv shield"
                                ));
                            }
                            i += 1;
                            continue;
                        }
                        next_cmd = Some(i);
                        break;
                    }
                    break;
                }
                if al == "-" {
                    i += 1;
                    continue;
                }
                if al.starts_with("--") {
                    i = parse_long_option(
                        "env",
                        &cur_args,
                        i,
                        &["--ignore-environment", "--null", "--debug"],
                        &["--unset", "--chdir", "--argv0"],
                        &["--split-string"],
                    )?;
                    continue;
                }
                if al.starts_with('-') {
                    i = parse_short_cluster(
                        "env",
                        &cur_args,
                        i,
                        &['i', '0', 'v'],
                        &['u', 'C', 'a'],
                        &['S'],
                    )?;
                    continue;
                }
                if is_env_assignment(al) {
                    let key = al.split_once('=').map(|(k, _)| k).unwrap_or("");
                    if is_dangerous_env_key(key) {
                        return Err(format!(
                            "wrapper 'env' assignment to dangerous variable '{key}' is blocked by argv shield"
                        ));
                    }
                    i += 1;
                    continue;
                }
                next_cmd = Some(i);
                break;
            }
            let Some(idx) = next_cmd else {
                break;
            };
            chain.push(stem);
            wrapper_paths.push(cur_exe);
            cur_exe = cur_args[idx].clone();
            cur_args = cur_args[idx + 1..].to_vec();
            continue;
        }

        if stem == "timeout" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "timeout",
                        &cur_args,
                        i,
                        &["--preserve-status", "--foreground", "--verbose"],
                        &["--signal", "--kill-after"],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "timeout",
                        &cur_args,
                        i,
                        &['v', 'f'],
                        &['s', 'k'],
                        &[],
                    )?;
                } else {
                    break;
                }
            }
            // Skip duration token (e.g., "10", "5s") before target command.
            if i + 1 < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i + 1].clone();
                cur_args = cur_args[i + 2..].to_vec();
                continue;
            }
            break;
        }

        if stem == "nice" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option("nice", &cur_args, i, &[], &["--adjustment"], &[])?;
                } else if a.starts_with('-')
                    && a.len() > 1
                    && a[1..].bytes().all(|b| b.is_ascii_digit())
                {
                    // Legacy numeric priority adjustment (e.g., `nice -10 cmd`).
                    i += 1;
                } else if a.starts_with('-') {
                    i = parse_short_cluster("nice", &cur_args, i, &[], &['n'], &[])?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "nohup" {
            let mut i = 0usize;
            if let Some(first) = cur_args.first() {
                if first == "--" {
                    i = 1;
                } else if first.starts_with('-') {
                    return Err(format!(
                        "wrapper 'nohup' unrecognized flag '{first}'; denied fail-closed"
                    ));
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "stdbuf" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "stdbuf",
                        &cur_args,
                        i,
                        &[],
                        &["--input", "--output", "--error"],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster("stdbuf", &cur_args, i, &[], &['i', 'o', 'e'], &[])?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "sudo" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    while i < cur_args.len() {
                        let tok = cur_args[i].as_str();
                        if let Some((key, _)) = tok.split_once('=') {
                            if !key.contains(['/', '\\']) && is_dangerous_env_key(key) {
                                return Err(format!(
                                    "wrapper 'sudo' assignment to dangerous variable '{key}' is blocked by argv shield"
                                ));
                            }
                        }
                        if is_posix_env_assignment(tok) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "sudo",
                        &cur_args,
                        i,
                        &[
                            "--askpass",
                            "--background",
                            "--bell",
                            "--set-home",
                            "--non-interactive",
                            "--preserve-groups",
                            "--stdin",
                            "--reset-timestamp",
                            "--remove-timestamp",
                            "--validate",
                        ],
                        &[
                            "--user",
                            "--group",
                            "--close-from",
                            "--prompt",
                            "--role",
                            "--type",
                            "--other-user",
                            "--host",
                            "--chdir",
                            "--chroot",
                            "--command-timeout",
                            "--auth-type",
                            "--login-class",
                        ],
                        &["--shell", "--login", "--preserve-env"],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "sudo",
                        &cur_args,
                        i,
                        &['A', 'b', 'B', 'H', 'k', 'K', 'n', 'P', 'S', 'v', 'L'],
                        &[
                            'u', 'g', 'C', 'p', 'r', 't', 'U', 'h', 'D', 'R', 'T', 'a', 'c',
                        ],
                        &['s', 'i', 'E'],
                    )?;
                } else if let Some((key, _)) = a.split_once('=') {
                    if !key.contains(['/', '\\']) && is_dangerous_env_key(key) {
                        return Err(format!(
                            "wrapper 'sudo' assignment to dangerous variable '{key}' is blocked by argv shield"
                        ));
                    }
                    if is_posix_env_assignment(a) {
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "doas" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    return Err(format!(
                        "wrapper 'doas' unrecognized long flag '{a}'; denied fail-closed"
                    ));
                }
                if a.starts_with('-') {
                    i = parse_short_cluster(
                        "doas",
                        &cur_args,
                        i,
                        &['L', 'n'],
                        &['C', 'u'],
                        &['s'],
                    )?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if bin_matches(&cur_exe, "busybox") {
            let Some(first) = cur_args.first() else {
                break;
            };
            if first.starts_with('-') {
                return Err(format!(
                    "wrapper 'busybox' unrecognized flag '{first}' before applet; denied fail-closed"
                ));
            }
            let next_exe = first.clone();
            chain.push(stem);
            wrapper_paths.push(cur_exe);
            cur_exe = next_exe;
            cur_args = cur_args[1..].to_vec();
            continue;
        }

        if bin_matches(&cur_exe, "toybox") {
            let Some(first) = cur_args.first() else {
                return Err("wrapper 'toybox' missing applet operand; denied fail-closed".into());
            };
            if first.starts_with('-') {
                return Err(format!(
                    "wrapper 'toybox' unrecognized flag '{first}' before applet; denied fail-closed"
                ));
            }
            let next_exe = first.clone();
            chain.push(stem);
            wrapper_paths.push(cur_exe);
            cur_exe = next_exe;
            cur_args = cur_args[1..].to_vec();
            continue;
        }

        if stem == "command" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    return Err(format!(
                        "wrapper 'command' unrecognized long flag '{a}'; denied fail-closed"
                    ));
                }
                if a.starts_with('-') {
                    i = parse_short_cluster("command", &cur_args, i, &['p'], &[], &[])?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "chroot" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "chroot",
                        &cur_args,
                        i,
                        &["--skip-chdir"],
                        &["--userspec", "--groups"],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster("chroot", &cur_args, i, &[], &[], &[])?;
                } else {
                    break;
                }
            }
            // Skip <newroot> operand at `i`; target command is at `i + 1`.
            // Omitting <cmd> makes GNU chroot implicitly spawn `${SHELL:-/bin/sh} -i`.
            if i + 1 < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i + 1].clone();
                cur_args = cur_args[i + 2..].to_vec();
                continue;
            }
            return Err(
                "wrapper 'chroot' without target command implicitly spawns /bin/sh (blocked fail-closed)"
                    .into(),
            );
        }

        if stem == "ionice" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "ionice",
                        &cur_args,
                        i,
                        &["--ignore"],
                        &["--class", "--classdata", "--pid", "--pgid", "--uid"],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "ionice",
                        &cur_args,
                        i,
                        &['t'],
                        &['c', 'n', 'p', 'P', 'u'],
                        &[],
                    )?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "taskset" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "taskset",
                        &cur_args,
                        i,
                        &["--cpu-list", "--pid", "--all-tasks"],
                        &[],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster("taskset", &cur_args, i, &['c', 'p', 'a'], &[], &[])?;
                } else {
                    break;
                }
            }
            // Skip CPU mask token before target command.
            if i + 1 < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i + 1].clone();
                cur_args = cur_args[i + 2..].to_vec();
                continue;
            }
            break;
        }

        if stem == "chrt" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "chrt",
                        &cur_args,
                        i,
                        &[
                            "--fifo",
                            "--rr",
                            "--other",
                            "--batch",
                            "--idle",
                            "--deadline",
                            "--all-tasks",
                            "--reset-on-fork",
                        ],
                        &[],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "chrt",
                        &cur_args,
                        i,
                        &['f', 'r', 'o', 'b', 'i', 'd', 'a', 'R'],
                        &[],
                        &[],
                    )?;
                } else {
                    break;
                }
            }
            // Skip priority token before target command.
            if i + 1 < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i + 1].clone();
                cur_args = cur_args[i + 2..].to_vec();
                continue;
            }
            break;
        }

        if stem == "flock" {
            const FLOCK_LONG_NO_ARG: &[&str] = &[
                "--shared",
                "--exclusive",
                "--unlock",
                "--nonblock",
                "--nb",
                "--close",
                "--no-fork",
            ];
            const FLOCK_LONG_VAL_ARG: &[&str] = &["--conflict-exit-code", "--timeout", "--wait"];
            const FLOCK_LONG_FORBIDDEN: &[&str] = &["--command"];
            const FLOCK_SHORT_NO_ARG: &[char] = &['s', 'x', 'u', 'n', 'o', 'F'];
            const FLOCK_SHORT_VAL_ARG: &[char] = &['E', 'w'];
            const FLOCK_SHORT_FORBIDDEN: &[char] = &['c'];

            let mut i = 0usize;
            let mut saw_double_dash = false;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    saw_double_dash = true;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "flock",
                        &cur_args,
                        i,
                        FLOCK_LONG_NO_ARG,
                        FLOCK_LONG_VAL_ARG,
                        FLOCK_LONG_FORBIDDEN,
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "flock",
                        &cur_args,
                        i,
                        FLOCK_SHORT_NO_ARG,
                        FLOCK_SHORT_VAL_ARG,
                        FLOCK_SHORT_FORBIDDEN,
                    )?;
                } else {
                    break;
                }
            }
            // Skip lockfile token at `i`, then parse any trailing GNU flags (rejecting -c/--command).
            if i + 1 < cur_args.len() {
                let mut cmd_idx = i + 1;
                while !saw_double_dash && cmd_idx < cur_args.len() {
                    let a = cur_args[cmd_idx].as_str();
                    if a == "--" {
                        cmd_idx += 1;
                        break;
                    }
                    if a.starts_with("--") {
                        cmd_idx = parse_long_option(
                            "flock",
                            &cur_args,
                            cmd_idx,
                            FLOCK_LONG_NO_ARG,
                            FLOCK_LONG_VAL_ARG,
                            FLOCK_LONG_FORBIDDEN,
                        )?;
                    } else if a.starts_with('-') {
                        cmd_idx = parse_short_cluster(
                            "flock",
                            &cur_args,
                            cmd_idx,
                            FLOCK_SHORT_NO_ARG,
                            FLOCK_SHORT_VAL_ARG,
                            FLOCK_SHORT_FORBIDDEN,
                        )?;
                    } else {
                        break;
                    }
                }
                if cmd_idx < cur_args.len() {
                    chain.push(stem);
                    wrapper_paths.push(cur_exe);
                    cur_exe = cur_args[cmd_idx].clone();
                    cur_args = cur_args[cmd_idx + 1..].to_vec();
                    continue;
                }
            }
            break;
        }

        if stem == "time" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "time",
                        &cur_args,
                        i,
                        &["--portability", "--verbose", "--quiet", "--append"],
                        &["--output", "--format"],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(
                        "time",
                        &cur_args,
                        i,
                        &['p', 'v', 'q', 'a'],
                        &['o', 'f'],
                        &[],
                    )?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if stem == "setsid" {
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(
                        "setsid",
                        &cur_args,
                        i,
                        &["--ctty", "--fork", "--wait"],
                        &[],
                        &[],
                    )?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster("setsid", &cur_args, i, &['c', 'f', 'w'], &[], &[])?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        if matches!(stem.as_str(), "setarch" | "linux32" | "linux64") {
            const SETARCH_LONG_NO_ARG: &[&str] = &[
                "--verbose",
                "--addr-no-randomize",
                "--fdpic-funcptrs",
                "--mmap-page-zero",
                "--addr-compat-layout",
                "--read-implies-exec",
                "--addr-limit-32bit",
                "--short-inode",
                "--whole-seconds",
                "--sticky-timeouts",
                "--addr-limit-3gb",
                "--uname-2.6",
            ];
            const SETARCH_SHORT_NO_ARG: &[char] =
                &['v', 'R', 'F', 'Z', 'L', 'B', 'I', 'T', 'X', '3', 'u'];
            const SETARCH_KNOWN_ARCHES: &[&str] = &[
                "x86_64",
                "i386",
                "i486",
                "i586",
                "i686",
                "linux32",
                "linux64",
                "uname26",
                "aarch64",
                "arm64",
                "arm",
                "armv7l",
                "armv8l",
                "ppc",
                "ppc64",
                "ppc64le",
                "s390",
                "s390x",
                "riscv64",
                "sparc",
                "sparc64",
                "mips",
                "mips64",
                "alpha",
                "ia64",
                "parisc",
                "parisc64",
                "loongarch64",
            ];
            let mut i = 0usize;
            let mut saw_double_dash = false;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    saw_double_dash = true;
                    break;
                }
                if a.starts_with("--") {
                    i = parse_long_option(&stem, &cur_args, i, SETARCH_LONG_NO_ARG, &[], &[])?;
                } else if a.starts_with('-') {
                    i = parse_short_cluster(&stem, &cur_args, i, SETARCH_SHORT_NO_ARG, &[], &[])?;
                } else {
                    break;
                }
            }
            if stem == "setarch" {
                // Only advance past the architecture operand if it matches a known util-linux arch;
                // otherwise `setarch -R <cmd>` omits arch and <cmd> starts directly at `i`.
                if i < cur_args.len() && SETARCH_KNOWN_ARCHES.contains(&cur_args[i].as_str()) {
                    i += 1;
                }
                while !saw_double_dash && i < cur_args.len() {
                    let a = cur_args[i].as_str();
                    if a == "--" {
                        i += 1;
                        break;
                    }
                    if a.starts_with("--") {
                        i = parse_long_option(&stem, &cur_args, i, SETARCH_LONG_NO_ARG, &[], &[])?;
                    } else if a.starts_with('-') {
                        i = parse_short_cluster(
                            &stem,
                            &cur_args,
                            i,
                            SETARCH_SHORT_NO_ARG,
                            &[],
                            &[],
                        )?;
                    } else {
                        break;
                    }
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            return Err(
                "setarch/linux32/linux64 without command implicitly spawns /bin/sh (blocked fail-closed)"
                    .into(),
            );
        }

        if stem == "prlimit" {
            // In util-linux prlimit, all 16 long and 17 short resource flags are GNU getopt
            // `optional_argument`: values may ONLY be attached inline (`--nofile=1024`, `-n1024`)
            // and NEVER consume `cur_args[i + 1]`. Only `--pid`/`-p` and `--output`/`-o` take a
            // separate required argument.
            const PRLIMIT_LONG_OPT_ARG: &[&str] = &[
                "--as",
                "--core",
                "--cpu",
                "--data",
                "--fsize",
                "--locks",
                "--memlock",
                "--msgqueue",
                "--nice",
                "--nofile",
                "--nproc",
                "--rss",
                "--rtprio",
                "--rttime",
                "--sigpending",
                "--stack",
            ];
            const PRLIMIT_SHORT_OPT_ARG: &[char] = &[
                'c', 'd', 'e', 'f', 'i', 'l', 'm', 'n', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y',
            ];
            let mut i = 0usize;
            while i < cur_args.len() {
                let a = cur_args[i].as_str();
                if a == "--" {
                    i += 1;
                    break;
                }
                if a.starts_with("--") {
                    let opt_name = a.split_once('=').map(|(n, _)| n).unwrap_or(a);
                    if PRLIMIT_LONG_OPT_ARG.contains(&opt_name) {
                        i += 1;
                    } else {
                        i = parse_long_option(
                            "prlimit",
                            &cur_args,
                            i,
                            &["--noheadings", "--raw", "--verbose"],
                            &["--pid", "--output"],
                            &[],
                        )?;
                    }
                } else if let Some(body) = a.strip_prefix('-') {
                    if let Some(first) = body.chars().next() {
                        if PRLIMIT_SHORT_OPT_ARG.contains(&first) {
                            i += 1;
                            continue;
                        }
                    }
                    i = parse_short_cluster("prlimit", &cur_args, i, &[], &['o', 'p'], &[])?;
                } else {
                    break;
                }
            }
            if i < cur_args.len() {
                chain.push(stem);
                wrapper_paths.push(cur_exe);
                cur_exe = cur_args[i].clone();
                cur_args = cur_args[i + 1..].to_vec();
                continue;
            }
            break;
        }

        break;
    }

    Ok(UnwrappedCommand {
        executable: cur_exe,
        args: cur_args,
        wrapper_chain: chain,
        wrapper_paths,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellFamily {
    Posix,
    Cmd,
    PowerShell,
    Fish,
}

impl ShellFamily {
    const fn bit(self) -> u8 {
        match self {
            Self::Posix => 1 << 0,
            Self::Cmd => 1 << 1,
            Self::PowerShell => 1 << 2,
            Self::Fish => 1 << 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InterpFamily {
    Python,
    Node,
    DenoBun,
    Php,
    Perl,
    Lua,
    Ruby,
}

impl InterpFamily {
    const fn bit(self) -> u8 {
        match self {
            Self::Python => 1 << 0,
            Self::Node => 1 << 1,
            Self::DenoBun => 1 << 2,
            Self::Php => 1 << 3,
            Self::Perl => 1 << 4,
            Self::Lua => 1 << 5,
            Self::Ruby => 1 << 6,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgBinClass {
    Other,
    Shell(ShellFamily),
    Interp(InterpFamily),
    Awk,
    Env,
    Busybox,
    Find,
}

fn classify_bin_stem(stem: &str) -> ArgBinClass {
    if stem.is_empty() {
        return ArgBinClass::Other;
    }
    if bin_matches_normalized(stem, "cmd") {
        return ArgBinClass::Shell(ShellFamily::Cmd);
    }
    if bin_matches_normalized(stem, "powershell") || bin_matches_normalized(stem, "pwsh") {
        return ArgBinClass::Shell(ShellFamily::PowerShell);
    }
    if bin_matches_normalized(stem, "fish") {
        return ArgBinClass::Shell(ShellFamily::Fish);
    }
    const POSIX_SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh"];
    if POSIX_SHELLS.iter().any(|s| bin_matches_normalized(stem, s)) {
        return ArgBinClass::Shell(ShellFamily::Posix);
    }

    const PYTHONS: &[&str] = &[
        "py", "python", "python2", "python3", "pythonw", "pythonw3", "pypy", "pypy3",
    ];
    if PYTHONS.iter().any(|s| bin_matches_normalized(stem, s)) {
        return ArgBinClass::Interp(InterpFamily::Python);
    }
    if bin_matches_normalized(stem, "node") || bin_matches_normalized(stem, "nodejs") {
        return ArgBinClass::Interp(InterpFamily::Node);
    }
    if bin_matches_normalized(stem, "deno") || bin_matches_normalized(stem, "bun") {
        return ArgBinClass::Interp(InterpFamily::DenoBun);
    }
    if bin_matches_normalized(stem, "php") {
        return ArgBinClass::Interp(InterpFamily::Php);
    }
    if bin_matches_normalized(stem, "perl") {
        return ArgBinClass::Interp(InterpFamily::Perl);
    }
    if bin_matches_normalized(stem, "lua") || bin_matches_normalized(stem, "luajit") {
        return ArgBinClass::Interp(InterpFamily::Lua);
    }
    if bin_matches_normalized(stem, "ruby") {
        return ArgBinClass::Interp(InterpFamily::Ruby);
    }

    const AWKS: &[&str] = &["awk", "gawk", "nawk", "mawk"];
    if AWKS.iter().any(|a| bin_matches_normalized(stem, a)) {
        return ArgBinClass::Awk;
    }
    if bin_matches_normalized(stem, "env") {
        return ArgBinClass::Env;
    }
    if bin_matches_normalized(stem, "busybox") || bin_matches_normalized(stem, "toybox") {
        return ArgBinClass::Busybox;
    }
    if stem == "find" {
        return ArgBinClass::Find;
    }
    ArgBinClass::Other
}

/// Detects whitespace-tolerant `system\s*\(` calls in a lowercased AWK program string.
fn has_awk_system_call(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(pos) = rest.find("system") {
        let after = &rest[pos + "system".len()..];
        if after.trim_start().starts_with('(') {
            return true;
        }
        rest = after;
    }
    false
}

fn is_shell_inline_flag_for_family(family: Option<ShellFamily>, arg: &str) -> bool {
    if arg == "-" {
        return true;
    }
    if !arg.starts_with('-') && !arg.starts_with('/') {
        return false;
    }
    let al = arg.to_ascii_lowercase();
    if family == Some(ShellFamily::Cmd)
        && (al.starts_with("/c") || al.starts_with("/k") || al.starts_with("/r"))
    {
        return true;
    }
    if family == Some(ShellFamily::PowerShell) {
        let rest = al.strip_prefix('-').or_else(|| al.strip_prefix('/'));
        if let Some(rest) = rest {
            let key = rest.split_once(':').map(|(k, _)| k).unwrap_or(rest);
            if matches!(
                key,
                "c" | "co"
                    | "com"
                    | "comm"
                    | "comma"
                    | "comman"
                    | "command"
                    | "e"
                    | "ec"
                    | "en"
                    | "enc"
                    | "enco"
                    | "encod"
                    | "encode"
                    | "encoded"
                    | "encodedc"
                    | "encodedco"
                    | "encodedcom"
                    | "encodedcomm"
                    | "encodedcomma"
                    | "encodedcomman"
                    | "encodedcommand"
                    | "f"
                    | "fi"
                    | "fil"
                    | "file"
            ) {
                return true;
            }
        }
    }
    if family == Some(ShellFamily::Fish)
        && (matches!(
            al.as_str(),
            "--command" | "--init-command" | "--interactive"
        ) || al.starts_with("--command=")
            || al.starts_with("--init-command="))
    {
        return true;
    }
    let short_cluster = al.starts_with('-') && !al.starts_with("--") && al.len() > 1;
    let short_has_bad = short_cluster
        && al[1..]
            .chars()
            .any(|ch| matches!(ch, 'c' | 'i' | 's' | 'l'));
    matches!(
        al.as_str(),
        "-c" | "/c"
            | "/k"
            | "/r"
            | "-command"
            | "-encodedcommand"
            | "-enc"
            | "-file"
            | "--rcfile"
            | "--init-file"
            | "--login"
            | "-i"
    ) || al.starts_with("--rcfile=")
        || al.starts_with("--init-file=")
        || al.starts_with("-c=")
        || short_has_bad
}

fn is_interpreter_inline_flag_for_family(
    family: InterpFamily,
    arg: &str,
    is_first_non_flag: bool,
    secondary_scan: bool,
) -> bool {
    if arg == "-" {
        return true;
    }
    if (is_first_non_flag || !secondary_scan)
        && family == InterpFamily::DenoBun
        && (arg.eq_ignore_ascii_case("eval") || arg.eq_ignore_ascii_case("repl"))
    {
        return true;
    }
    if !arg.starts_with('-') {
        return false;
    }
    let is_python = family == InterpFamily::Python;
    let is_node = family == InterpFamily::Node;
    let is_php = family == InterpFamily::Php;
    let is_perl = family == InterpFamily::Perl;
    let is_lua = family == InterpFamily::Lua;
    let al = arg.to_ascii_lowercase();
    if matches!(
        al.as_str(),
        "-c" | "-e"
            | "-p"
            | "-r"
            | "-x"
            | "-i"
            | "--eval"
            | "--interactive"
            | "--print"
            | "--require"
            | "--import"
            | "--loader"
            | "--experimental-loader"
            | "--preload"
            | "--run"
            | "--input-type"
    ) || (is_node && arg == "-P")
        || al.starts_with("-c=")
        || al.starts_with("-e=")
        || al.starts_with("-p=")
        || al.starts_with("--eval=")
        || al.starts_with("--print=")
        || al.starts_with("--require=")
        || al.starts_with("--import=")
        || al.starts_with("--loader=")
        || al.starts_with("--experimental-loader=")
        || al.starts_with("--preload=")
        || al.starts_with("--run=")
        || al.starts_with("--input-type=")
        || ((is_python || secondary_scan) && (al == "-m" || al.starts_with("-m=")))
    {
        return true;
    }
    if !arg.starts_with("--") && arg.len() > 1 {
        for ch in arg[1..].chars() {
            let bad = matches!(ch, 'c' | 'e' | 'E' | 'p' | 'r' | 'R' | 'x' | 'i')
                || (is_node && ch == 'P')
                || (is_python && ch == 'm')
                || (is_php && matches!(ch, 'B' | 'a' | 'd'))
                || (is_perl && matches!(ch, 'M' | 'm'))
                || (is_lua && ch == 'l');
            if bad {
                return true;
            }
        }
    }
    false
}

/// Inspects an unwrapped command and argv for inline code execution, shell flags, `find -exec`,
/// AWK escapes, and embedded shells/interpreters hidden behind unknown wrappers.
/// Returns `Err((reason, remediation))` on violation.
pub fn inspect_argv(
    cmd: &UnwrappedCommand,
    allow_inline_shell: bool,
) -> Result<(), (String, String)> {
    let exe = cmd.executable.as_str();
    let stem = normalize_bin_stem(exe);
    let exe_class = classify_bin_stem(&stem);

    if exe_class == ArgBinClass::Find {
        for arg in &cmd.args {
            let al = arg.to_ascii_lowercase();
            if matches!(al.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                return Err((
                    format!("'find' command-execution predicate '{arg}' blocked by argv shield"),
                    "Use 'find' strictly for path listing without -exec/-execdir/-ok/-okdir predicates.".into(),
                ));
            }
        }
    }

    if exe_class == ArgBinClass::Awk {
        return Err((
            format!("'{stem}' blocked outright: inline AWK programs can invoke system() shell escapes"),
            "Replace inline awk text processing with an allowlisted fixed binary or host file broker read.".into(),
        ));
    }

    if let ArgBinClass::Shell(shell_family) = exe_class {
        if !allow_inline_shell {
            let mut saw_double_dash = false;
            let mut i = 0usize;
            while i < cmd.args.len() {
                let arg = &cmd.args[i];
                if arg == "--" {
                    saw_double_dash = true;
                    i += 1;
                    continue;
                }
                if !saw_double_dash {
                    let al = arg.to_ascii_lowercase();
                    if is_shell_inline_flag_for_family(Some(shell_family), arg) {
                        return Err((
                            format!("shell '{stem}' inline/startup/interactive flag '{arg}' blocked by argv shield"),
                            "Set [execution].allow_inline_shell = true only if inline shell evaluation is strictly intended.".into(),
                        ));
                    }
                    if matches!(al.as_str(), "-o" | "+o") {
                        i += 2;
                        continue;
                    }
                    if al.starts_with('-') || (stem == "cmd" && al.starts_with('/')) {
                        i += 1;
                        continue;
                    }
                }
                // Positional script path passed to a shell executes arbitrary shell code (e.g. `sh ./payload.sh`).
                return Err((
                    format!(
                        "shell '{stem}' positional script argument '{arg}' blocked when allow_inline_shell = false"
                    ),
                    "Invoke a compiled allowlisted binary directly, or set [execution].allow_inline_shell = true only if shell execution is intended.".into(),
                ));
            }
        }
    }

    if let ArgBinClass::Interp(interp_family) = exe_class {
        for arg in &cmd.args {
            if arg == "--" {
                break;
            }
            if is_interpreter_inline_flag_for_family(
                interp_family,
                arg,
                !arg.starts_with('-'),
                false,
            ) {
                return Err((
                    format!(
                        "interpreter '{stem}' inline-execution flag '{arg}' blocked by argv shield"
                    ),
                    "Invoke an audited script path instead of inline code execution or Python -m CWD imports.".into(),
                ));
            }
        }
    }

    // Secondary full-argv scan: catches embedded shells, interpreters, AWK programs,
    // `env`/`busybox` wrappers, and `find -exec` trampolines hidden behind unknown wrappers
    // (e.g. `eatmydata`, `faketime`). Pre-classify each token once and track per-category
    // visited state so each category performs at most one tail scan -> O(N) total.
    let arg_classes: Vec<ArgBinClass> = cmd
        .args
        .iter()
        .map(|tok| classify_bin_stem(&normalize_bin_stem(tok)))
        .collect();

    let mut scanned_shell_families: u8 = 0;
    let mut scanned_interp_families: u8 = 0;
    let mut scanned_awk = false;
    let mut scanned_env = false;
    let mut scanned_busybox = false;
    let mut scanned_find = false;
    let mut deno_bun_seen_count = 0usize;
    let mut deno_bun_visited: Option<Vec<u8>> = None;

    for (k, &tok_class) in arg_classes.iter().enumerate() {
        if k + 1 >= cmd.args.len() {
            break;
        }
        let tok = &cmd.args[k];

        match tok_class {
            ArgBinClass::Other => {}
            ArgBinClass::Shell(family) => {
                let bit = family.bit();
                if !allow_inline_shell && (scanned_shell_families & bit) == 0 {
                    scanned_shell_families |= bit;
                    let mut saw_double_dash = false;
                    for next_arg in &cmd.args[k + 1..] {
                        if saw_double_dash {
                            return Err((
                                format!(
                                    "embedded shell '{tok}' positional script argument '{next_arg}' after '--' blocked by full-argv shield"
                                ),
                                "Invoke an approved binary directly without wrapping a shell script.".into(),
                            ));
                        }
                        if next_arg == "--" {
                            saw_double_dash = true;
                            continue;
                        }
                        if is_shell_inline_flag_for_family(Some(family), next_arg) {
                            return Err((
                                format!(
                                    "embedded shell '{tok}' with inline/startup/interactive flag '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an approved binary directly without wrapping an inline shell command.".into(),
                            ));
                        }
                        let nl = next_arg.to_ascii_lowercase();
                        let is_script_path = next_arg.contains('/')
                            || next_arg.contains('\\')
                            || [
                                ".sh", ".bash", ".zsh", ".ksh", ".ash", ".ps1", ".bat", ".cmd",
                            ]
                            .iter()
                            .any(|ext| nl.ends_with(ext));
                        if is_script_path {
                            return Err((
                                format!(
                                    "embedded shell '{tok}' with script path '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an approved binary directly without wrapping a shell script.".into(),
                            ));
                        }
                    }
                }
            }
            ArgBinClass::Interp(family) => {
                let bit = family.bit();
                if (scanned_interp_families & bit) == 0 {
                    scanned_interp_families |= bit;
                    for next_arg in &cmd.args[k + 1..] {
                        if is_interpreter_inline_flag_for_family(family, next_arg, false, true) {
                            return Err((
                                format!(
                                    "embedded interpreter '{tok}' with inline-execution flag '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an audited script path directly without wrapping inline interpreter code.".into(),
                            ));
                        }
                    }
                }
                if family == InterpFamily::DenoBun {
                    deno_bun_seen_count += 1;
                    if deno_bun_seen_count == 2 {
                        deno_bun_visited = Some(vec![0u8; cmd.args.len()]);
                    }
                    let mut prev_was_long_flag = false;
                    for (j, next_arg) in cmd.args.iter().enumerate().skip(k + 1) {
                        if let Some(ref mut vis) = deno_bun_visited {
                            let state_bit = 1u8 << u8::from(prev_was_long_flag);
                            if (vis[j] & state_bit) != 0 {
                                break;
                            }
                            vis[j] |= state_bit;
                        }
                        if !next_arg.starts_with('-')
                            && (next_arg.eq_ignore_ascii_case("eval")
                                || next_arg.eq_ignore_ascii_case("repl"))
                        {
                            return Err((
                                format!(
                                    "embedded interpreter '{tok}' with inline-execution flag '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an audited script path directly without wrapping inline interpreter code.".into(),
                            ));
                        }
                        if next_arg.starts_with("--")
                            && next_arg.len() > 2
                            && !next_arg.contains('=')
                        {
                            prev_was_long_flag = true;
                        } else if prev_was_long_flag && !next_arg.starts_with('-') {
                            prev_was_long_flag = false;
                        } else {
                            prev_was_long_flag = false;
                            if !next_arg.starts_with('-') {
                                break;
                            }
                        }
                    }
                }
            }
            ArgBinClass::Awk => {
                if !scanned_awk {
                    scanned_awk = true;
                    for next_arg in &cmd.args[k + 1..] {
                        let nl = next_arg.to_ascii_lowercase();
                        let short_cluster_bad = next_arg.starts_with('-')
                            && !next_arg.starts_with("--")
                            && next_arg[1..]
                                .chars()
                                .any(|ch| matches!(ch.to_ascii_lowercase(), 'f' | 'e' | 'l' | 'i'));
                        if next_arg.contains('{')
                            || has_awk_system_call(&nl)
                            || nl.contains("getline")
                            || nl.starts_with("-f")
                            || nl.starts_with("-e")
                            || nl.starts_with("-l")
                            || nl.starts_with("-i")
                            || nl.starts_with("--source")
                            || nl.starts_with("--file")
                            || nl.starts_with("--load")
                            || nl.starts_with("--include")
                            || nl == "--exec"
                            || nl.starts_with("--exec=")
                            || short_cluster_bad
                        {
                            return Err((
                                format!(
                                    "embedded AWK invocation '{tok}' with program/flag '{next_arg}' blocked by full-argv shield"
                                ),
                                "Replace embedded awk text processing with an allowlisted fixed binary or host file broker read.".into(),
                            ));
                        }
                    }
                }
            }
            ArgBinClass::Env => {
                if !scanned_env {
                    scanned_env = true;
                    for next_arg in &cmd.args[k + 1..] {
                        let nl = next_arg.to_ascii_lowercase();
                        let is_split_flag = nl == "--split-string"
                            || nl.starts_with("--split-string=")
                            || (next_arg.starts_with('-')
                                && !next_arg.starts_with("--")
                                && next_arg[1..].contains('S'));
                        if is_split_flag {
                            return Err((
                                format!(
                                    "embedded 'env' split-string flag '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an approved binary directly without wrapping 'env -S/--split-string'.".into(),
                            ));
                        }
                        if is_env_assignment(next_arg) {
                            let key = next_arg.split_once('=').map(|(k, _)| k).unwrap_or("");
                            if is_dangerous_env_key(key) {
                                return Err((
                                    format!(
                                        "embedded 'env' assignment to dangerous variable '{key}' blocked by full-argv shield"
                                    ),
                                    "Remove dangerous environment overrides such as LD_PRELOAD/PYTHONPATH/BASH_ENV.".into(),
                                ));
                            }
                        }
                    }
                }
            }
            ArgBinClass::Busybox => {
                if !scanned_busybox {
                    scanned_busybox = true;
                    for (j, next_arg) in cmd.args.iter().enumerate().skip(k + 1) {
                        let nl = next_arg.to_ascii_lowercase();
                        if matches!(
                            arg_classes[j],
                            ArgBinClass::Shell(_) | ArgBinClass::Awk | ArgBinClass::Interp(_)
                        ) || is_shell_inline_flag_for_family(None, next_arg)
                            || next_arg.starts_with("./")
                            || next_arg.starts_with(".\\")
                            || next_arg.starts_with('/')
                            || nl.ends_with(".sh")
                        {
                            return Err((
                                format!(
                                    "embedded 'busybox'/'toybox' invocation '{tok}' with applet/argument '{next_arg}' blocked by full-argv shield"
                                ),
                                "Invoke an approved binary directly without wrapping busybox/toybox applets.".into(),
                            ));
                        }
                    }
                }
            }
            ArgBinClass::Find => {
                if !scanned_find {
                    scanned_find = true;
                    for next_arg in &cmd.args[k + 1..] {
                        let nl = next_arg.to_ascii_lowercase();
                        if matches!(nl.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                            return Err((
                                format!(
                                    "embedded 'find' command-execution predicate '{next_arg}' blocked by full-argv shield"
                                ),
                                "Use 'find' strictly for path listing without -exec/-execdir/-ok/-okdir predicates.".into(),
                            ));
                        }
                    }
                }
            }
        }
    }

    let _ = Path::new(exe);
    Ok(())
}

/// Validates HTTP method per RFC 9110 `token` (`1*tchar`).
pub fn method_is_token(method: &str) -> bool {
    !method.is_empty()
        && method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validates an HTTP origin-form request target is free of CRLF, whitespace, NULs, backslashes,
/// angle brackets/quotes, encoded slash/dot tricks, or dot-segment path traversal.
pub fn request_target_is_clean(target: &str) -> bool {
    if target.is_empty() || (!target.starts_with('/') && !target.starts_with('?')) {
        return false;
    }
    if target
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'#' | b'\\' | b'"' | b'<' | b'>'))
    {
        return false;
    }
    let lower = target.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%0d")
        || lower.contains("%0a")
        || lower.contains("%00")
    {
        return false;
    }
    let path_part = target.split('?').next().unwrap_or(target);
    !path_part.split('/').any(|seg| seg == "." || seg == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_matches_version_tolerant_without_prefix_confusion() {
        assert!(bin_matches("/usr/bin/python3.12", "python"));
        assert!(bin_matches("python3", "python"));
        assert!(bin_matches(r"C:\Python312\python.exe", "python"));
        assert!(!bin_matches("pythonista", "python"));
        assert!(!bin_matches("shred", "sh"));
        assert!(!bin_matches("sha256sum", "sh"));
    }

    #[test]
    fn unwraps_nested_wrappers_and_blocks_env_split_string() {
        let u = unwrap_command(
            "/usr/bin/env",
            &[
                "FOO=bar".into(),
                "timeout".into(),
                "10s".into(),
                "nice".into(),
                "-n".into(),
                "5".into(),
                "busybox".into(),
                "sh".into(),
                "-c".into(),
                "id".into(),
            ],
        )
        .unwrap();
        assert_eq!(u.executable, "sh");
        assert_eq!(u.wrapper_chain, vec!["env", "timeout", "nice", "busybox"]);
        assert!(inspect_argv(&u, false).is_err());

        let env_split = unwrap_command("env", &["-S".into(), "python3 -c 'print(1)'".into()]);
        assert!(env_split.is_err());
    }

    #[test]
    fn detects_bundled_interpreter_flags_and_awk_and_rfc9110() {
        let py_bundled = UnwrappedCommand {
            executable: "python3.11".into(),
            args: vec!["-uc".into(), "import os".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&py_bundled, false).is_err());

        let py_mod = UnwrappedCommand {
            executable: "python3".into(),
            args: vec!["-m".into(), "http.server".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&py_mod, false).is_err());

        let awk = UnwrappedCommand {
            executable: "/usr/bin/gawk".into(),
            args: vec!["{print}".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&awk, true).is_err());

        assert!(method_is_token("GET"));
        assert!(!method_is_token("GET HTTP/1.1"));
        assert!(request_target_is_clean("/repos/acme/app/issues?state=open"));
        assert!(!request_target_is_clean("/repos/../admin"));
        assert!(!request_target_is_clean("/repos/./admin"));
        assert!(!request_target_is_clean("/repos/%2e/admin"));
        assert!(!request_target_is_clean("/repos/%2fadmin"));
        assert!(!request_target_is_clean("/repos/%5cadmin"));
        assert!(!request_target_is_clean("/repos\\admin"));
        assert!(!request_target_is_clean("/repos/\"quoted\""));
        assert!(!request_target_is_clean("/repos/<tag>"));
        assert!(!request_target_is_clean("/a\r\nHost: evil"));

        // Node -P flag blocked
        let node_p = UnwrappedCommand {
            executable: "node".into(),
            args: vec!["-P".into(), "process.exit(0)".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&node_p, false).is_err());

        // Positional shell script arg blocked when allow_inline_shell = false
        let sh_script = UnwrappedCommand {
            executable: "sh".into(),
            args: vec!["./evil.sh".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&sh_script, false).is_err());
        assert!(inspect_argv(&sh_script, true).is_ok());

        // B-H1: POSIX absolute script paths are denied while `cmd /D` stays allowed.
        for (shell, path) in [
            ("sh", "/workspace/evil.sh"),
            ("/bin/bash", "/tmp/pwn.sh"),
            ("dash", "/workspace/run.sh"),
        ] {
            let cmd = UnwrappedCommand {
                executable: shell.into(),
                args: vec![path.into()],
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_err(),
                "expected {shell} {path} to be denied"
            );
        }
        let cmd_d = UnwrappedCommand {
            executable: "cmd.exe".into(),
            args: vec!["/D".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&cmd_d, false).is_ok());
    }

    #[test]
    fn b_h2_wrapper_double_dash_flock_versioned_bins_and_secondary_scanner() {
        // env -- LD_PRELOAD=... rejected; env -- FOO=bar sh ./evil.sh unwraps to sh ./evil.sh
        assert!(unwrap_command(
            "env",
            &[
                "--".into(),
                "LD_PRELOAD=/tmp/evil.so".into(),
                "git".into(),
                "status".into()
            ]
        )
        .is_err());
        assert!(unwrap_command(
            "env",
            &[
                "--".into(),
                "FOO=1".into(),
                "PYTHONPATH=/tmp/pwn".into(),
                "python3".into(),
            ]
        )
        .is_err());
        let env_dd = unwrap_command(
            "env",
            &[
                "--".into(),
                "FOO=bar".into(),
                "sh".into(),
                "./evil.sh".into(),
            ],
        )
        .unwrap();
        assert_eq!(env_dd.executable, "sh");
        assert!(inspect_argv(&env_dd, false).is_err());

        // sudo -- env assignments checked & unwrapped; doas never skips VAR=val tokens (S2B-M6)
        assert!(unwrap_command(
            "sudo",
            &["--".into(), "BASH_ENV=/tmp/pwn.sh".into(), "git".into()]
        )
        .is_err());
        let doas_dd = unwrap_command(
            "doas",
            &["--".into(), "LD_PRELOAD=/tmp/evil.so".into(), "id".into()],
        )
        .unwrap();
        assert_eq!(doas_dd.executable, "LD_PRELOAD=/tmp/evil.so");
        let sudo_dd = unwrap_command(
            "sudo",
            &[
                "--".into(),
                "FOO=1".into(),
                "sh".into(),
                "/tmp/pwn.sh".into(),
            ],
        )
        .unwrap();
        assert_eq!(sudo_dd.executable, "sh");
        assert!(inspect_argv(&sudo_dd, false).is_err());

        // flock <lock> <trailing GNU flags> <cmd>
        let flock_trail = unwrap_command(
            "flock",
            &[
                "/tmp/lock".into(),
                "-x".into(),
                "-w".into(),
                "5".into(),
                "sh".into(),
                "-c".into(),
                "id".into(),
            ],
        )
        .unwrap();
        assert_eq!(flock_trail.executable, "sh");
        assert!(inspect_argv(&flock_trail, false).is_err());
        assert!(unwrap_command(
            "flock",
            &["/tmp/lock".into(), "-x".into(), "-c".into(), "id".into()]
        )
        .is_err());
        assert!(unwrap_command(
            "flock",
            &[
                "/tmp/lock".into(),
                "--exclusive".into(),
                "--command=id".into()
            ]
        )
        .is_err());

        // Versioned gawk-5.1 / mawk-1.3 / busybox-1.35
        let gawk_v = UnwrappedCommand {
            executable: "gawk-5.1".into(),
            args: vec!["{print}".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&gawk_v, true).is_err());
        let mawk_v = UnwrappedCommand {
            executable: "mawk-1.3".into(),
            args: vec!["{print}".into()],
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        assert!(inspect_argv(&mawk_v, true).is_err());
        let bb_v = unwrap_command("busybox-1.35", &["sh".into(), "/tmp/evil.sh".into()]).unwrap();
        assert_eq!(bb_v.executable, "sh");
        assert!(inspect_argv(&bb_v, false).is_err());

        // Secondary full-argv scanner catches unknown wrappers around env, busybox, gawk-5.1, shell scripts
        for (exe, args) in [
            ("eatmydata", vec!["gawk-5.1", "-l", "/tmp/evil.so"]),
            ("eatmydata", vec!["gawk-5.1", "--load=/tmp/evil.so"]),
            ("eatmydata", vec!["gawk", "-i", "/tmp/evil.awk"]),
            ("eatmydata", vec!["gawk", "--include", "/tmp/evil.awk"]),
            ("eatmydata", vec!["env", "-S", "sh -c id"]),
            ("eatmydata", vec!["env", "-iS", "sh -c id"]),
            ("eatmydata", vec!["env", "--split-string=sh -c id"]),
            (
                "eatmydata",
                vec!["env", "LD_PRELOAD=/tmp/evil.so", "git", "status"],
            ),
            ("eatmydata", vec!["busybox", "sh", "./evil.sh"]),
            ("eatmydata", vec!["busybox-1.35", "awk", "{print}"]),
            ("eatmydata", vec!["sh", "./evil.sh"]),
            ("eatmydata", vec!["sh", "/tmp/pwn.sh"]),
            ("eatmydata", vec!["sh", "evil.sh"]),
            ("eatmydata", vec!["bash", "--", "run_me"]),
        ] {
            let cmd = UnwrappedCommand {
                executable: exe.into(),
                args: args.into_iter().map(String::from).collect(),
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_err(),
                "expected secondary scanner to block {exe} {:?}",
                cmd.args
            );
        }

        // Benign grep searches stay allowed (no false positives)
        for benign in ["sh", "awk", "env", "busybox"] {
            let cmd = UnwrappedCommand {
                executable: "grep".into(),
                args: vec![benign.into(), "README.md".into()],
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_ok(),
                "expected 'grep {benign} README.md' to remain allowed"
            );
        }
    }

    #[test]
    fn r1_h4_deno_bun_eval_repl_shell_bare_dash_and_normalize_bin_stem_hardening() {
        // Direct and secondary deno/bun eval & repl behind --flag values are blocked.
        for (exe, args) in [
            ("deno", vec!["--config", "deno.json", "eval", "1+1"]),
            ("deno", vec!["--config", "deno.json", "repl"]),
            ("bun", vec!["--cwd", ".", "eval", "console.log(1)"]),
            ("bun", vec!["--cwd", ".", "repl"]),
            (
                "eatmydata",
                vec!["deno", "--config", "deno.json", "eval", "1+1"],
            ),
            (
                "eatmydata",
                vec!["bun", "--cwd", ".", "eval", "console.log(1)"],
            ),
            ("eatmydata", vec!["bun", "--cwd", ".", "repl"]),
        ] {
            let cmd = UnwrappedCommand {
                executable: exe.into(),
                args: args.into_iter().map(String::from).collect(),
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_err(),
                "expected {exe} {:?} to be blocked by argv shield",
                cmd.args
            );
        }

        // Benign deno/bun invocations (including literal "eval" after "--") remain allowed.
        for (exe, args) in [
            ("deno", vec!["run", "script.ts", "--", "eval"]),
            ("bun", vec!["run", "build"]),
            ("grep", vec!["deno", "README.md", "eval"]),
        ] {
            let cmd = UnwrappedCommand {
                executable: exe.into(),
                args: args.into_iter().map(String::from).collect(),
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_ok(),
                "expected benign {exe} {:?} to stay allowed",
                cmd.args
            );
        }

        // Bare "-" shell stdin / POSIX end-of-options bypasses are blocked (direct & secondary).
        for (exe, args) in [
            ("sh", vec!["-", "-foo"]),
            ("sh", vec!["-"]),
            ("bash", vec!["-e", "-", "-foo"]),
            ("eatmydata", vec!["sh", "-", "-foo"]),
            ("eatmydata", vec!["sh", "-"]),
        ] {
            let cmd = UnwrappedCommand {
                executable: exe.into(),
                args: args.into_iter().map(String::from).collect(),
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_err(),
                "expected {exe} {:?} to be blocked by shell bare '-' guard",
                cmd.args
            );
        }

        // normalize_bin_stem strips trailing slashes/whitespace, drive-relative prefix, and NTFS ADS.
        assert_eq!(normalize_bin_stem("/usr/bin/env/"), "env");
        assert_eq!(normalize_bin_stem("/usr/bin/env/  "), "env");
        assert_eq!(
            normalize_bin_stem(r"C:\Python312\python.exe::$DATA"),
            "python"
        );
        assert_eq!(normalize_bin_stem("C:curl.exe"), "curl");
        assert_eq!(normalize_bin_stem("C:python.exe . ::$DATA"), "python");
        assert!(bin_matches("/usr/bin/env/", "env"));
        assert!(bin_matches(r"C:\Python312\python.exe::$DATA", "python"));
        assert!(bin_matches("C:curl.exe", "curl"));

        // Wrapper unwrapping works through trailing-slash executable path too.
        let unwrapped = unwrap_command("/usr/bin/env/", &["sh".into(), "-".into()]).unwrap();
        assert_eq!(unwrapped.executable, "sh");
        assert!(inspect_argv(&unwrapped, false).is_err());
    }

    #[test]
    fn secondary_scanner_is_linear_on_repeated_tokens_and_preserves_deny_behavior() {
        for word in [
            "python", "sh", "awk", "env", "find", "busybox", "deno", "bun",
        ] {
            let cmd = UnwrappedCommand {
                executable: "grep".into(),
                args: vec![word.into(); 5_000],
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            let start = std::time::Instant::now();
            assert!(
                inspect_argv(&cmd, false).is_ok(),
                "expected benign repeated 'grep {word}...' to remain allowed"
            );
            let budget = if cfg!(debug_assertions) {
                std::time::Duration::from_secs(1)
            } else {
                std::time::Duration::from_millis(200)
            };
            assert!(
                start.elapsed() < budget,
                "secondary scan for 5000x '{word}' took {:?}",
                start.elapsed()
            );
        }

        // Adversarial interleaved `deno --flag deno --flag ...` must also stay linear.
        let mut interleaved = Vec::with_capacity(5_000);
        for _ in 0..2_500 {
            interleaved.push("deno".to_string());
            interleaved.push("--quiet".to_string());
        }
        let deno_cmd = UnwrappedCommand {
            executable: "grep".into(),
            args: interleaved,
            wrapper_chain: vec![],
            wrapper_paths: vec![],
        };
        let start = std::time::Instant::now();
        assert!(inspect_argv(&deno_cmd, false).is_ok());
        let deno_budget = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(1)
        } else {
            std::time::Duration::from_millis(200)
        };
        assert!(
            start.elapsed() < deno_budget,
            "interleaved deno --quiet scan took {:?}",
            start.elapsed()
        );

        // Preserve 100% of deny behavior even after many repeated benign tokens and across families.
        let deny_cases: Vec<Vec<&str>> = vec![
            {
                let mut v = vec!["python"; 50];
                v.extend(["-c", "import os"]);
                v
            },
            {
                let mut v = vec!["sh"; 50];
                v.extend(["-c", "id"]);
                v
            },
            {
                let mut v = vec!["sh"; 50];
                v.extend(["pwsh", "-enc", "AAAA"]);
                v
            },
            {
                let mut v = vec!["ruby"; 50];
                v.extend(["php", "-a"]);
                v
            },
            {
                let mut v = vec!["deno", "README.md"];
                v.extend(["deno"; 50]);
                v.extend(["--config", "deno.json", "eval", "1+1"]);
                v
            },
            {
                let mut v = vec!["awk"; 50];
                v.push("{print}");
                v
            },
            {
                let mut v = vec!["env"; 50];
                v.extend(["-S", "sh -c id"]);
                v
            },
            {
                let mut v = vec!["find"; 50];
                v.extend(["-exec", "id"]);
                v
            },
            {
                let mut v = vec!["busybox"; 50];
                v.push("sh");
                v
            },
        ];
        for args in deny_cases {
            let cmd = UnwrappedCommand {
                executable: "grep".into(),
                args: args.into_iter().map(String::from).collect(),
                wrapper_chain: vec![],
                wrapper_paths: vec![],
            };
            assert!(
                inspect_argv(&cmd, false).is_err(),
                "expected secondary scanner to block trailing payload in {:?}",
                &cmd.args[cmd.args.len().saturating_sub(4)..]
            );
        }
    }
}
