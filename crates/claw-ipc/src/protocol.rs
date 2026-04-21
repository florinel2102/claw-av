// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    command::IpcCommand,
    event::{IpcEvent, IpcEventKind},
};
use claw_core::{ClawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const IPC_PROTOCOL_VERSION: u16 = 1;

fn default_protocol_version() -> u16 {
    IPC_PROTOCOL_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpcCommandEnvelope {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    pub id: u64,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpcEventEnvelope {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    pub command_id: u64,
    pub kind: IpcEventKind,
}

impl IpcCommandEnvelope {
    pub fn new(id: u64, command: IpcCommand) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            id,
            command,
        }
    }

    pub fn to_json_line(&self) -> Result<String> {
        let mut line = serde_json::to_string(self).map_err(ClawError::Json)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_json_line(line: &str) -> Result<Self> {
        serde_json::from_str(line.trim_end()).map_err(ClawError::Json)
    }

    pub fn extract_command_id(line: &str) -> u64 {
        serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|value| value.get("id").and_then(Value::as_u64))
            .unwrap_or(0)
    }
}

impl IpcEventEnvelope {
    pub fn failed(command_id: u64, message: impl Into<String>) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            command_id,
            kind: IpcEventKind::Failed {
                message: message.into(),
            },
        }
    }

    pub fn subscribed(command_id: u64, subscription_id: u64) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            command_id,
            kind: IpcEventKind::Completed {
                event: IpcEvent::SubscriptionReady { subscription_id },
            },
        }
    }

    pub fn to_json_line(&self) -> Result<String> {
        let mut line = serde_json::to_string(self).map_err(ClawError::Json)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_json_line(line: &str) -> Result<Self> {
        serde_json::from_str(line.trim_end()).map_err(ClawError::Json)
    }
}
