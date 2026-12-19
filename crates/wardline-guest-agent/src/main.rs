#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{self, BufReader, BufWriter};
use std::path::PathBuf;

use wardline_guest_agent::GuestAgentHandler;

#[derive(Debug, PartialEq, Eq)]
enum Transport {
    Stdio,
    Device(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
struct CliConfig {
    workspace: PathBuf,
    transport: Transport,
}

fn parse_cli_args<I, S>(args: I) -> io::Result<CliConfig>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut workspace = PathBuf::from("/workspace");
    let mut transport = Transport::Stdio;
    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--workspace" => {
                let p = iter.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--workspace requires a path")
                })?;
                if p.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--workspace path must be non-empty",
                    ));
                }
                workspace = PathBuf::from(p);
            }
            "--device" => {
                let p = iter.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--device requires a path")
                })?;
                if p.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--device path must be non-empty",
                    ));
                }
                transport = Transport::Device(PathBuf::from(p));
            }
            "--stdio" => {
                transport = Transport::Stdio;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unrecognized argument '{other}'"),
                ));
            }
        }
    }
    Ok(CliConfig {
        workspace,
        transport,
    })
}

fn main() -> io::Result<()> {
    let cfg = parse_cli_args(std::env::args().skip(1))?;
    let mut handler = GuestAgentHandler::new(cfg.workspace);
    match cfg.transport {
        Transport::Stdio => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            handler.serve_framed(&mut reader, &mut writer)
        }
        Transport::Device(path) => {
            let file = OpenOptions::new().read(true).write(true).open(&path)?;
            let writer_file = file.try_clone()?;
            let mut reader = BufReader::new(file);
            let mut writer = BufWriter::new(writer_file);
            handler.serve_framed(&mut reader, &mut writer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_default_to_workspace_and_stdio() {
        let cfg = parse_cli_args(Vec::<String>::new()).expect("empty args");
        assert_eq!(cfg.workspace, PathBuf::from("/workspace"));
        assert_eq!(cfg.transport, Transport::Stdio);
    }

    #[test]
    fn cli_args_parse_workspace_device_and_stdio_flags() {
        let cfg = parse_cli_args(["--workspace", "/tmp/wl", "--device", "/dev/vport0p0"])
            .expect("device args");
        assert_eq!(cfg.workspace, PathBuf::from("/tmp/wl"));
        assert_eq!(
            cfg.transport,
            Transport::Device(PathBuf::from("/dev/vport0p0"))
        );

        let cfg_stdio = parse_cli_args(["--device", "/dev/vport0p0", "--stdio"])
            .expect("stdio overrides device");
        assert_eq!(cfg_stdio.transport, Transport::Stdio);
    }

    #[test]
    fn cli_args_reject_missing_values_and_unknown_flags() {
        assert_eq!(
            parse_cli_args(["--workspace"]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            parse_cli_args(["--device"]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            parse_cli_args(["--device", ""]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            parse_cli_args(["--unknown"]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
