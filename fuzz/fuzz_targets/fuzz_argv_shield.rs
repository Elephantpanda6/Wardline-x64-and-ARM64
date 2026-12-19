#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_policy::argv_shield::{inspect_argv, unwrap_command};

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let mut parts = raw.split('\0');
        let exe = parts.next().unwrap_or("");
        let args: Vec<String> = parts.map(ToOwned::to_owned).collect();
        if let Ok(unwrapped) = unwrap_command(exe, &args) {
            assert!(
                unwrapped.wrapper_chain.len() <= 8,
                "wrapper_chain length {} exceeded max depth 8",
                unwrapped.wrapper_chain.len()
            );
            assert_eq!(
                unwrapped.wrapper_chain.len(),
                unwrapped.wrapper_paths.len(),
                "wrapper_chain and wrapper_paths lengths must match"
            );

            let second = unwrap_command(&unwrapped.executable, &unwrapped.args)
                .expect("unwrap_command must be idempotent on an already-unwrapped command");
            assert_eq!(second.executable, unwrapped.executable);
            assert_eq!(second.args, unwrapped.args);
            assert!(
                second.wrapper_chain.is_empty(),
                "second unwrap_command pass must not unwrap additional wrappers"
            );

            let _ = inspect_argv(&unwrapped, false);
            let _ = inspect_argv(&unwrapped, true);
        }
    }
});
