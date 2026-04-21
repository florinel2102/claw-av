// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::runtime::{
    async_daemon_loop::AsyncDaemonLoopHandle,
    daemon_loop::{DaemonCommandEnvelope, DaemonCommandId, DaemonEventEnvelope},
    ipc::{IpcCommand, IpcCommandEnvelope, IpcEventEnvelope},
    submission::ScanJobSubmission,
};
use claw_app::api::{AppConfig, IocDatabase};
use claw_scanner::{ClawError, Result};
use std::{collections::BTreeMap, io, path::Path};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{broadcast, mpsc, oneshot, watch},
    time::{self, Duration},
};

pub(crate) struct BrokerRequest {
    pub(crate) envelope: IpcCommandEnvelope,
    pub(crate) response_tx: oneshot::Sender<IpcEventEnvelope>,
}

pub(crate) struct PendingResponse {
    pub(crate) client_command_id: u64,
    pub(crate) response_tx: Option<oneshot::Sender<IpcEventEnvelope>>,
}

// Sends one IPC command and waits for the matching daemon response.
pub(crate) async fn request_response<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    path: &Path,
    next_command_id: &mut u64,
    command: IpcCommand,
) -> Result<IpcEventEnvelope>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    *next_command_id += 1;

    let command_id = *next_command_id;
    let envelope = IpcCommandEnvelope::new(command_id, command);

    let line = envelope.to_json_line()?;

    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    writer.flush().await.map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut line = String::new();

    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    if read == 0 {
        return Err(io_error(path, "daemon closed the connection"));
    }

    let event = IpcEventEnvelope::from_json_line(&line)?;
    validate_protocol_version(path, event.protocol_version)?;

    if event.command_id == command_id {
        return Ok(event);
    }

    Err(io_error(
        path,
        format!(
            "daemon response command id mismatch: expected {command_id}, got {}",
            event.command_id
        ),
    ))
}

// Serves one transport connection using the shared JSON line protocol.
pub(crate) async fn serve_connection<R, W>(
    reader: R,
    mut writer: W,
    request_tx: mpsc::UnboundedSender<BrokerRequest>,
    stream_tx: broadcast::Sender<claw_ipc::IpcStreamEnvelope>,
    path: &Path,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(reader);

    loop {
        let mut line = String::new();

        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        if read == 0 {
            return Ok(());
        }

        let command = match IpcCommandEnvelope::from_json_line(&line) {
            Ok(command) => command,
            Err(error) => {
                let response = IpcEventEnvelope::failed(
                    IpcCommandEnvelope::extract_command_id(&line),
                    error.to_string(),
                );
                let encoded = response.to_json_line()?;
                writer
                    .write_all(encoded.as_bytes())
                    .await
                    .map_err(|source| ClawError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;

                writer.flush().await.map_err(|source| ClawError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
                continue;
            }
        };

        if command.protocol_version != claw_ipc::IPC_PROTOCOL_VERSION {
            let response = IpcEventEnvelope::failed(
                command.id,
                format!(
                    "protocol version mismatch: expected {}, got {}",
                    claw_ipc::IPC_PROTOCOL_VERSION,
                    command.protocol_version
                ),
            );
            let encoded = response.to_json_line()?;
            writer
                .write_all(encoded.as_bytes())
                .await
                .map_err(|source| ClawError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;

            writer.flush().await.map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            continue;
        }

        if matches!(command.command, IpcCommand::SubscribeEvents) {
            let response = IpcEventEnvelope::subscribed(command.id, 0);
            let encoded = response.to_json_line()?;
            writer
                .write_all(encoded.as_bytes())
                .await
                .map_err(|source| ClawError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;

            writer.flush().await.map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            })?;

            let mut stream_rx = stream_tx.subscribe();
            return serve_subscription_stream(writer, &mut stream_rx, path).await;
        }

        let response = process_line(&request_tx, &command).await;
        let encoded = response.to_json_line()?;

        writer
            .write_all(encoded.as_bytes())
            .await
            .map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        writer.flush().await.map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
}

// Converts a raw JSON line into a broker request and waits for the reply.
pub(crate) async fn process_line(
    request_tx: &mpsc::UnboundedSender<BrokerRequest>,
    command: &IpcCommandEnvelope,
) -> IpcEventEnvelope {
    let (response_tx, response_rx) = oneshot::channel();
    let command_id = command.id;

    if request_tx
        .send(BrokerRequest {
            envelope: command.clone(),
            response_tx,
        })
        .is_err()
    {
        return IpcEventEnvelope::failed(command_id, "daemon command channel is closed");
    }

    match response_rx.await {
        Ok(event) => event,
        Err(_) => IpcEventEnvelope::failed(command_id, "daemon response channel is closed"),
    }
}

async fn serve_subscription_stream<W>(
    mut writer: W,
    stream_rx: &mut broadcast::Receiver<claw_ipc::IpcStreamEnvelope>,
    path: &Path,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut next_sequence_id = 0_u64;

    loop {
        let event = match stream_rx.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return Ok(()),
        };

        next_sequence_id += 1;
        let envelope = claw_ipc::IpcStreamEnvelope {
            protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
            sequence_id: next_sequence_id,
            event: event.event,
        };
        let encoded = envelope.to_json_line()?;
        writer
            .write_all(encoded.as_bytes())
            .await
            .map_err(|source| ClawError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        writer.flush().await.map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
}

// Owns the daemon loop and routes client or watcher submissions into it.
pub(crate) async fn run_broker(
    config: AppConfig,
    ioc_database: Option<IocDatabase>,
    stream_tx: broadcast::Sender<claw_ipc::IpcStreamEnvelope>,
    mut request_rx: mpsc::UnboundedReceiver<BrokerRequest>,
    mut submission_rx: mpsc::UnboundedReceiver<ScanJobSubmission>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut handle =
        AsyncDaemonLoopHandle::spawn_with_event_sink(config, ioc_database, stream_tx.clone());
    let mut next_internal_id = 0_u64;
    let mut pending = BTreeMap::<DaemonCommandId, PendingResponse>::new();
    let mut health_tick = time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            Some(request) = request_rx.recv() => {
                next_internal_id += 1;

                let internal_id = DaemonCommandId(next_internal_id);
                pending.insert(internal_id, PendingResponse {
                    client_command_id: request.envelope.id,
                    response_tx: Some(request.response_tx),
                });

                let envelope = DaemonCommandEnvelope {
                    id: internal_id,
                    command: request.envelope.command.into(),
                };

                submit_envelope(&mut handle, &mut pending, internal_id, envelope);
            }

            Some(submission) = submission_rx.recv() => {
                next_internal_id += 1;

                let internal_id = DaemonCommandId(next_internal_id);
                pending.insert(internal_id, PendingResponse {
                    client_command_id: internal_id.0,
                    response_tx: None,
                });

                let envelope = DaemonCommandEnvelope {
                    id: internal_id,
                    command: crate::runtime::service::WorkerCommand::Submit { submission },
                };

                submit_envelope(&mut handle, &mut pending, internal_id, envelope);
            }

            _ = health_tick.tick() => {
                next_internal_id += 1;

                let internal_id = DaemonCommandId(next_internal_id);
                pending.insert(internal_id, PendingResponse {
                    client_command_id: internal_id.0,
                    response_tx: None,
                });

                let envelope = DaemonCommandEnvelope {
                    id: internal_id,
                    command: crate::runtime::service::WorkerCommand::QueryRuntimeHealth,
                };

                submit_envelope(&mut handle, &mut pending, internal_id, envelope);
            }

            event = handle.recv(), if !pending.is_empty() => {
                let Some(event) = event else {
                    fail_pending(
                        &mut pending,
                        String::from("daemon event channel is closed"),
                    );
                    break;
                };
                route_event(event, &mut pending, &stream_tx, &shutdown_tx);
            }

            _ = shutdown_rx.changed() => {
                fail_pending(
                    &mut pending,
                    String::from("daemon shutdown requested"),
                );
                break;
            }
            else => {
                break;
            }
        }
    }
}

// Submits a command to the daemon loop and fails fast if the loop is gone.
fn submit_envelope(
    handle: &mut AsyncDaemonLoopHandle,
    pending: &mut BTreeMap<DaemonCommandId, PendingResponse>,
    internal_id: DaemonCommandId,
    envelope: DaemonCommandEnvelope,
) {
    if handle.submit_envelope(envelope).is_none() {
        if let Some(pending_response) = pending.remove(&internal_id) {
            send_failure(
                pending_response,
                String::from("daemon command channel is closed"),
            );
        }
    }
}

// Maps one daemon loop event back to the waiting client request.
fn route_event(
    event: DaemonEventEnvelope,
    pending: &mut BTreeMap<DaemonCommandId, PendingResponse>,
    stream_tx: &broadcast::Sender<claw_ipc::IpcStreamEnvelope>,
    shutdown_tx: &watch::Sender<bool>,
) {
    let command_id = event.command_id;
    let Some(pending_response) = pending.remove(&command_id) else {
        return;
    };

    let response = match IpcEventEnvelope::try_from(event) {
        Ok(event) => event,
        Err(error) => {
            IpcEventEnvelope::failed(pending_response.client_command_id, error.to_string())
        }
    };
    let response_kind = response.kind.clone();

    if let Some(response_tx) = pending_response.response_tx {
        let mut response = response;
        response.command_id = pending_response.client_command_id;
        let _ = response_tx.send(response);
    }

    if let crate::runtime::ipc::IpcEventKind::Completed {
        event: crate::runtime::ipc::IpcEvent::RuntimeHealth { health },
    } = response_kind.clone()
    {
        let _ = stream_tx.send(claw_ipc::IpcStreamEnvelope {
            protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
            sequence_id: 0,
            event: claw_ipc::IpcStreamEvent::RuntimeHealth { health },
        });
    }

    if matches!(
        response_kind,
        crate::runtime::ipc::IpcEventKind::Completed {
            event: crate::runtime::ipc::IpcEvent::ShutdownRequested
        }
    ) {
        let _ = shutdown_tx.send(true);
    }
}

// Fails every in-flight request when the daemon loop goes away.
fn fail_pending(pending: &mut BTreeMap<DaemonCommandId, PendingResponse>, message: String) {
    let drained = std::mem::take(pending);

    for (_, pending_response) in drained {
        send_failure(pending_response, message.clone());
    }
}

// Delivers a synthesized failure back to a waiting client, if any.
fn send_failure(pending_response: PendingResponse, message: String) {
    if let Some(response_tx) = pending_response.response_tx {
        let _ = response_tx.send(IpcEventEnvelope::failed(
            pending_response.client_command_id,
            message,
        ));
    }
}

// Wraps an ad-hoc transport message in the repo's IO error shape.
pub(crate) fn io_error(path: &Path, message: impl Into<String>) -> ClawError {
    ClawError::Io {
        path: path.to_path_buf(),
        source: io::Error::other(message.into()),
    }
}

pub(crate) fn protocol_error(
    path: &Path,
    expected: u16,
    actual: u16,
) -> ClawError {
    ClawError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidData,
            format!("protocol version mismatch: expected {expected}, got {actual}"),
        ),
    }
}

pub(crate) fn validate_protocol_version(path: &Path, actual: u16) -> Result<()> {
    if actual == claw_ipc::IPC_PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(protocol_error(
            path,
            claw_ipc::IPC_PROTOCOL_VERSION,
            actual,
        ))
    }
}

pub(crate) fn validate_runtime_dir(path: &Path) -> Result<()> {
    claw_store::validate_secure_directory(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use claw_ipc::{IpcRuntimeHealth, IpcScanProgress, IpcScanProgressPhase, IpcYaraRuntimeState};
    use std::path::Path;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn subscription_stream_rewrites_sequence_ids_and_serializes_events() {
        let (stream_tx, mut stream_rx) = broadcast::channel(8);
        let (reader, writer) = tokio::io::duplex(1024);
        let path = Path::new("/tmp/claw-subscription-test");

        let task = tokio::spawn(async move {
            serve_subscription_stream(writer, &mut stream_rx, path)
                .await
                .expect("subscription stream");
        });

        let health = IpcRuntimeHealth {
            pending_jobs: 2,
            max_queue_depth: 8,
            remaining_capacity: 6,
            yara_status: claw_ipc::IpcYaraRuntimeStatus {
                enabled: true,
                rules_path: std::path::PathBuf::from("/tmp/rules.yar"),
                state: IpcYaraRuntimeState::Loaded,
                compile_attempts: 1,
                files_tracked: 4,
                last_error: None,
            },
        };
        let event = claw_ipc::IpcStreamEnvelope {
            protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
            sequence_id: 99,
            event: claw_ipc::IpcStreamEvent::RuntimeHealth { health },
        };

        stream_tx.send(event).expect("send stream event");
        drop(stream_tx);

        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let read = reader.read_line(&mut line).await.expect("read stream");
        assert!(read > 0);

        let envelope = claw_ipc::IpcStreamEnvelope::from_json_line(&line).expect("decode");
        assert_eq!(envelope.protocol_version, claw_ipc::IPC_PROTOCOL_VERSION);
        assert_eq!(envelope.sequence_id, 1);
        match envelope.event {
            claw_ipc::IpcStreamEvent::RuntimeHealth { health } => {
                assert_eq!(health.pending_jobs, 2);
                assert_eq!(health.yara_status.state, IpcYaraRuntimeState::Loaded);
            }
            other => panic!("expected runtime health event, got {other:?}"),
        }

        task.await.expect("join subscription task");
    }

    #[tokio::test]
    async fn subscription_stream_serializes_progress_events() {
        let (stream_tx, mut stream_rx) = broadcast::channel(8);
        let (reader, writer) = tokio::io::duplex(1024);
        let path = Path::new("/tmp/claw-subscription-test");

        let task = tokio::spawn(async move {
            serve_subscription_stream(writer, &mut stream_rx, path)
                .await
                .expect("subscription stream");
        });

        let event = claw_ipc::IpcStreamEnvelope {
            protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
            sequence_id: 42,
            event: claw_ipc::IpcStreamEvent::ScanProgress {
                progress: IpcScanProgress {
                    target_path: std::path::PathBuf::from("/tmp/sample"),
                    recursive: true,
                    phase: IpcScanProgressPhase::Running,
                    processed_entries: 7,
                    discovered_files: 3,
                    scanned_files: 2,
                    issues: 1,
                    current_path: Some(std::path::PathBuf::from("/tmp/sample/file.bin")),
                },
            },
        };

        stream_tx.send(event).expect("send stream event");
        drop(stream_tx);

        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read stream");

        let envelope = claw_ipc::IpcStreamEnvelope::from_json_line(&line).expect("decode");
        assert_eq!(envelope.sequence_id, 1);
        match envelope.event {
            claw_ipc::IpcStreamEvent::ScanProgress { progress } => {
                assert_eq!(progress.processed_entries, 7);
                assert_eq!(progress.phase, IpcScanProgressPhase::Running);
            }
            other => panic!("expected scan progress event, got {other:?}"),
        }

        task.await.expect("join subscription task");
    }
}
