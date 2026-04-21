// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::{load_app_config, load_ioc_database};
use claw_daemon::runtime::{
    async_daemon_loop::AsyncDaemonLoopHandle,
    daemon_loop::DaemonCommandEnvelope,
    ipc::{IpcCommandEnvelope, IpcEventEnvelope},
};
use claw_daemon::transport;
use std::{
    env,
    io::{self, BufRead, Write},
    path::PathBuf,
    process::ExitCode,
};

struct Args {
    config_path: Option<PathBuf>,
    ioc_path: Option<PathBuf>,
    mode: Mode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Stdio,
    Serve,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    let config = match load_app_config(args.config_path.as_deref()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("failed to load config: {error}");
            return ExitCode::FAILURE;
        }
    };
    let ioc_database = match args.ioc_path {
        Some(path) => match load_ioc_database(&path) {
            Ok(database) => Some(database),
            Err(error) => {
                eprintln!("failed to load IOC database: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    match args.mode {
        Mode::Stdio => {
            let stdin = io::stdin();
            let stdout = io::stdout();

            let mut stdout = stdout.lock();
            let mut handle = AsyncDaemonLoopHandle::spawn(config, ioc_database);

            for line in stdin.lock().lines() {
                let line = match line {
                    Ok(line) => line,
                    Err(error) => {
                        eprintln!("failed to read stdin: {error}");
                        let _ = handle.shutdown().await;
                        return ExitCode::FAILURE;
                    }
                };

                let response = process_line(&mut handle, &line).await;
                let encoded = match response.to_json_line() {
                    Ok(line) => line,
                    Err(error) => {
                        eprintln!("failed to encode daemon response: {error}");
                        let _ = handle.shutdown().await;
                        return ExitCode::FAILURE;
                    }
                };

                if let Err(error) = stdout.write_all(encoded.as_bytes()) {
                    eprintln!("failed to write stdout: {error}");
                    let _ = handle.shutdown().await;
                    return ExitCode::FAILURE;
                }

                if let Err(error) = stdout.flush() {
                    eprintln!("failed to flush stdout: {error}");
                    let _ = handle.shutdown().await;
                    return ExitCode::FAILURE;
                }
            }

            handle.shutdown().await;
            ExitCode::SUCCESS
        }
        Mode::Serve => match transport::serve(config, ioc_database).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("failed to serve daemon transport: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

async fn process_line(handle: &mut AsyncDaemonLoopHandle, line: &str) -> IpcEventEnvelope {
    let command = match IpcCommandEnvelope::from_json_line(line) {
        Ok(command) => command,
        Err(error) => {
            return IpcEventEnvelope::failed(
                IpcCommandEnvelope::extract_command_id(line),
                error.to_string(),
            );
        }
    };

    let command_id = command.id;

    if handle
        .submit_envelope(DaemonCommandEnvelope::from(command))
        .is_none()
    {
        return IpcEventEnvelope::failed(command_id, "daemon command channel is closed");
    }

    let event = match handle.recv().await {
        Some(event) => event,
        None => return IpcEventEnvelope::failed(command_id, "daemon event channel is closed"),
    };

    match IpcEventEnvelope::try_from(event) {
        Ok(event) => event,
        Err(error) => IpcEventEnvelope::failed(command_id, error.to_string()),
    }
}

fn parse_args() -> Result<Args, String> {
    let mut args = env::args().skip(1);
    let mut config_path = None;
    let mut ioc_path = None;
    let mut mode = Mode::Stdio;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "serve" => {
                mode = Mode::Serve;
            }
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| String::from("missing value for --config"))?;
                config_path = Some(PathBuf::from(value));
            }
            "--ioc" => {
                let value = args
                    .next()
                    .ok_or_else(|| String::from("missing value for --ioc"))?;
                ioc_path = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                return Err(String::from(
                    "usage: claw-daemon [serve] [--config <path>] [--ioc <path>]",
                ));
            }
            other => {
                return Err(format!("unexpected argument: {other}"));
            }
        }
    }

    Ok(Args {
        config_path,
        ioc_path,
        mode,
    })
}
