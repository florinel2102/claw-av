// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    daemon_loop::{DaemonCommandEnvelope, DaemonCommandId, DaemonEventEnvelope, DaemonServiceLoop},
    service::WorkerCommand,
};
use claw_app::api::{AppConfig, IocDatabase};
use tokio::{
    sync::broadcast,
    sync::mpsc,
    task::{self, JoinHandle},
};

pub struct AsyncDaemonLoopHandle {
    next_command_id: u64,
    command_tx: mpsc::UnboundedSender<DaemonCommandEnvelope>,
    event_rx: mpsc::UnboundedReceiver<DaemonEventEnvelope>,
    task: JoinHandle<()>,
}

impl AsyncDaemonLoopHandle {
    pub fn spawn(config: AppConfig, ioc_database: Option<IocDatabase>) -> Self {
        let (command_tx, mut command_rx) = mpsc::unbounded_channel::<DaemonCommandEnvelope>();
        let (loop_event_tx, event_rx) = mpsc::unbounded_channel::<DaemonEventEnvelope>();

        let task = task::spawn(async move {
            let mut daemon_loop = DaemonServiceLoop::new(config, ioc_database);

            while let Some(envelope) = command_rx.recv().await {
                let event = daemon_loop.handle_envelope(envelope);
                if loop_event_tx.send(event).is_err() {
                    break;
                }
            }
        });

        Self {
            next_command_id: 0,
            command_tx,
            event_rx,
            task,
        }
    }

    pub fn spawn_with_event_sink(
        config: AppConfig,
        ioc_database: Option<IocDatabase>,
        stream_tx: broadcast::Sender<claw_ipc::IpcStreamEnvelope>,
    ) -> Self {
        let (command_tx, mut command_rx) = mpsc::unbounded_channel::<DaemonCommandEnvelope>();
        let (loop_event_tx, event_rx) = mpsc::unbounded_channel::<DaemonEventEnvelope>();

        let task = task::spawn(async move {
            let mut daemon_loop =
                DaemonServiceLoop::new_with_event_sink(config, ioc_database, stream_tx);

            while let Some(envelope) = command_rx.recv().await {
                let event = daemon_loop.handle_envelope(envelope);
                if loop_event_tx.send(event).is_err() {
                    break;
                }
            }
        });

        Self {
            next_command_id: 0,
            command_tx,
            event_rx,
            task,
        }
    }

    pub fn submit(&mut self, command: WorkerCommand) -> Option<DaemonCommandId> {
        self.next_command_id += 1;
        let command_id = DaemonCommandId(self.next_command_id);
        self.submit_envelope(DaemonCommandEnvelope {
            id: command_id,
            command,
        })?;
        Some(command_id)
    }

    pub fn submit_envelope(&mut self, envelope: DaemonCommandEnvelope) -> Option<()> {
        self.command_tx.send(envelope).ok()
    }

    pub async fn recv(&mut self) -> Option<DaemonEventEnvelope> {
        self.event_rx.recv().await
    }

    pub fn try_recv(&mut self) -> Option<DaemonEventEnvelope> {
        self.event_rx.try_recv().ok()
    }

    pub async fn shutdown(self) {
        drop(self.command_tx);
        let _ = self.task.await;
    }
}
