// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::service::{ScanWorkerService, WorkerCommand, WorkerEvent};
use claw_app::api::{AppConfig, IocDatabase};
use std::collections::VecDeque;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DaemonCommandId(pub u64);

#[derive(Debug, Clone)]
pub struct DaemonCommandEnvelope {
    pub id: DaemonCommandId,
    pub command: WorkerCommand,
}

#[derive(Debug, Clone)]
pub enum DaemonEventKind {
    Completed { event: WorkerEvent },
    Failed { message: String },
}

#[derive(Debug, Clone)]
pub struct DaemonEventEnvelope {
    pub command_id: DaemonCommandId,
    pub kind: DaemonEventKind,
}

#[derive(Debug)]
pub struct DaemonServiceLoop {
    next_command_id: u64,
    inbox: VecDeque<DaemonCommandEnvelope>,
    outbox: VecDeque<DaemonEventEnvelope>,
    service: ScanWorkerService,
}

impl DaemonServiceLoop {
    pub fn new(config: AppConfig, ioc_database: Option<IocDatabase>) -> Self {
        Self {
            next_command_id: 0,
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            service: ScanWorkerService::new(config, ioc_database),
        }
    }

    pub fn new_with_event_sink(
        config: AppConfig,
        ioc_database: Option<IocDatabase>,
        event_tx: broadcast::Sender<claw_ipc::IpcStreamEnvelope>,
    ) -> Self {
        Self {
            next_command_id: 0,
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            service: ScanWorkerService::new_with_event_sink(config, ioc_database, event_tx),
        }
    }

    pub fn submit(&mut self, command: WorkerCommand) -> DaemonCommandId {
        self.next_command_id += 1;
        let command_id = DaemonCommandId(self.next_command_id);
        self.inbox.push_back(DaemonCommandEnvelope {
            id: command_id,
            command,
        });
        command_id
    }

    pub fn pending_commands_len(&self) -> usize {
        self.inbox.len()
    }

    pub fn pending_events_len(&self) -> usize {
        self.outbox.len()
    }

    pub fn handle_envelope(&mut self, envelope: DaemonCommandEnvelope) -> DaemonEventEnvelope {
        match self.service.handle(envelope.command) {
            Ok(event) => DaemonEventEnvelope {
                command_id: envelope.id,
                kind: DaemonEventKind::Completed { event },
            },
            Err(error) => DaemonEventEnvelope {
                command_id: envelope.id,
                kind: DaemonEventKind::Failed {
                    message: error.to_string(),
                },
            },
        }
    }

    pub fn pump_once(&mut self) -> Option<DaemonEventEnvelope> {
        let envelope = self.inbox.pop_front()?;
        let event = self.handle_envelope(envelope);
        self.outbox.push_back(event.clone());
        Some(event)
    }

    pub fn pump_all(&mut self) -> Vec<DaemonEventEnvelope> {
        let mut events = Vec::new();
        while let Some(event) = self.pump_once() {
            events.push(event);
        }
        events
    }

    pub fn drain_events(&mut self) -> Vec<DaemonEventEnvelope> {
        self.outbox.drain(..).collect()
    }
}
