#!/bin/sh
set -eu

CONFIG_DIR="${HOME}/Library/Application Support/Claw"
LOG_DIR="${HOME}/Library/Logs/Claw"
CONFIG_PATH="${CONFIG_DIR}/claw.toml"
DAEMON_BIN="/usr/local/bin/claw-daemon"

mkdir -p "${CONFIG_DIR}" "${LOG_DIR}"

exec >>"${LOG_DIR}/daemon.log" 2>>"${LOG_DIR}/daemon.err"
exec "${DAEMON_BIN}" serve --config "${CONFIG_PATH}"
