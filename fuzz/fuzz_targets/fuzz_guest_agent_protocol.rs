#![no_main]

use std::io::Cursor;
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use wardline_guest_agent::{
    read_guest_frame, resolve_confined_workspace_path, validate_exec_request, GuestRequest,
};

fuzz_target!(|data: &[u8]| {
    let workspace = Path::new("/wardline-fuzz-workspace");
    let mut cur = Cursor::new(data);
    while let Ok(Some(req)) = read_guest_frame(&mut cur) {
        match &req {
            GuestRequest::Exec {
                executable,
                args,
                working_dir,
                env,
                ..
            } => {
                let _ = validate_exec_request(executable, args, working_dir.as_deref(), env);
                if let Some(wd) = working_dir {
                    let _ = resolve_confined_workspace_path(workspace, wd);
                }
            }
            GuestRequest::PutFile { rel_path, .. } | GuestRequest::GetFile { rel_path, .. } => {
                let _ = resolve_confined_workspace_path(workspace, rel_path);
            }
            GuestRequest::Metrics | GuestRequest::Heartbeat | GuestRequest::Shutdown => {}
        }
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let parts: Vec<String> = s.split('\n').map(str::to_string).collect();
        if let Some((exe, args)) = parts.split_first() {
            let env_pair = vec![("API_KEY".to_string(), exe.clone())];
            let _ = validate_exec_request(exe, args, parts.get(1).map(String::as_str), &env_pair);
        }
        let _ = resolve_confined_workspace_path(workspace, s);
    }
});
