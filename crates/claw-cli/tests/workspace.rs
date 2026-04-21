// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0

use chrono::Utc;
use claw_app::api::load_app_config;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf()
}

fn claw_binary() -> &'static str {
    env!("CARGO_BIN_EXE_claw")
}

fn daemon_binary_path() -> PathBuf {
    workspace_root().join(format!(
        "target/debug/claw-daemon{}",
        std::env::consts::EXE_SUFFIX
    ))
}

// Keep unix socket paths short enough to stay under platform limits.
#[cfg(unix)]
fn test_temp_base_dir() -> PathBuf {
    PathBuf::from("/tmp")
}

// Windows named pipes do not have the same filesystem path limit.
#[cfg(windows)]
fn test_temp_base_dir() -> PathBuf {
    std::env::temp_dir()
}

// Creates a short-lived temp root for one integration test case.
fn temp_test_root(name: &str) -> PathBuf {
    let timestamp = Utc::now().timestamp_micros();
    test_temp_base_dir().join(format!("clawd-{name}-{}-{timestamp}", std::process::id()))
}

fn isolated_history_dir(name: &str) -> PathBuf {
    let path = temp_test_root(&format!("cli-history-{name}"));
    fs::create_dir_all(&path).expect("history directory");
    path
}

// Writes a minimal config that enables the persistent daemon but disables yara.
fn write_test_config(name: &str) -> (PathBuf, PathBuf) {
    let root = temp_test_root(name);
    fs::create_dir_all(&root).expect("config root");
    let runtime_dir = root.join("run");
    let history_dir = root.join("history");
    let quarantine_dir = root.join("quarantine");
    let config_path = root.join("claw.toml");
    let config = format!(
        "[history]\npath = {:?}\n\n[quarantine]\npath = {:?}\n\n[daemon]\nruntime_dir = {:?}\nmax_queue_depth = 8\nrecent_jobs_limit = 16\n\n[yara]\nenabled = false\n",
        history_dir, quarantine_dir, runtime_dir,
    );
    fs::write(&config_path, config).expect("write config");
    (config_path, runtime_dir)
}

// Writes a config tailored for watcher tests against one temp directory.
fn write_watch_test_config(
    name: &str,
    watch_path: &Path,
    prefer_polling: bool,
    poll_interval_ms: u64,
) -> (PathBuf, PathBuf) {
    let root = temp_test_root(&format!("watch-{name}"));
    fs::create_dir_all(&root).expect("config root");
    let runtime_dir = root.join("run");
    let history_dir = root.join("history");
    let quarantine_dir = root.join("quarantine");
    let config_path = root.join("claw.toml");
    let config = format!(
        "[history]\npath = {:?}\n\n[quarantine]\npath = {:?}\n\n[daemon]\nruntime_dir = {:?}\nmax_queue_depth = 8\nrecent_jobs_limit = 16\n\n[watch]\nenabled = true\npaths = [{:?}]\nrecursive = false\ndebounce_ms = 50\nprefer_polling = {}\npoll_interval_ms = {}\n\n[yara]\nenabled = false\n",
        history_dir, quarantine_dir, runtime_dir, watch_path, prefer_polling, poll_interval_ms,
    );
    fs::write(&config_path, config).expect("write config");
    (config_path, runtime_dir)
}

// Builds the daemon binary once so the test can spawn it directly.
fn ensure_daemon_binary() {
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args(["build", "-p", "claw-daemon"])
        .output()
        .expect("build claw-daemon");

    assert!(
        output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// Runs the CLI against an explicit config file and captures the output.
fn run_claw_with_config(config_path: &Path, args: &[&str]) -> std::process::Output {
    Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(config_path)
        .args(args)
        .output()
        .expect("run claw command")
}

// Polls a CLI command until its stdout matches the expected condition.
fn wait_for_output(
    config_path: &Path,
    args: &[&str],
    predicate: impl Fn(&str) -> bool,
    description: &str,
) -> String {
    let mut last_stdout = String::new();
    let mut last_stderr = String::new();

    for _ in 0..40 {
        let output = run_claw_with_config(config_path, args);
        assert!(
            output.status.success(),
            "stdout:\n{}\n\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        last_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if predicate(&last_stdout) {
            return last_stdout;
        }

        thread::sleep(Duration::from_millis(100));
    }

    panic!("{description}\nstdout:\n{last_stdout}\n\nstderr:\n{last_stderr}");
}

// Extracts a non-zero pending count from `claw daemon status`.
fn has_non_zero_pending(stdout: &str) -> bool {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Pending:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .is_some_and(|pending| pending > 0)
}

// Resolves the daemon endpoint into the IO-facing representation used in errors.
fn daemon_endpoint_path(config_path: &Path) -> PathBuf {
    let config = load_app_config(Some(config_path)).expect("load daemon test config");
    claw_daemon::transport::endpoint_io_path(&config)
}

// Resolves the daemon endpoint into the display form shown by the CLI.
fn daemon_endpoint_display(config_path: &Path) -> String {
    let config = load_app_config(Some(config_path)).expect("load daemon test config");
    claw_daemon::transport::endpoint(&config).display()
}

// Waits for the unix socket to exist before issuing daemon commands.
#[cfg(unix)]
fn wait_for_daemon_ready(config_path: &Path) -> String {
    let endpoint_path = daemon_endpoint_path(config_path);

    for _ in 0..40 {
        if endpoint_path.exists() {
            let output = run_claw_with_config(config_path, &["daemon", "status"]);
            if output.status.success() {
                return String::from_utf8_lossy(&output.stdout).into_owned();
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    panic!(
        "daemon endpoint did not become ready\nendpoint: {}\nio-path: {}",
        daemon_endpoint_display(config_path),
        endpoint_path.display()
    );
}

// Windows named pipes do not surface as normal paths, so readiness is polled via status.
#[cfg(windows)]
fn wait_for_daemon_ready(config_path: &Path) -> String {
    let endpoint_path = daemon_endpoint_path(config_path);
    let endpoint_display = daemon_endpoint_display(config_path);
    let mut last_stdout = String::new();
    let mut last_stderr = String::new();

    for _ in 0..40 {
        let output = run_claw_with_config(config_path, &["daemon", "status"]);
        last_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if output.status.success() && last_stdout.contains("Claw Daemon Status") {
            return last_stdout;
        }

        thread::sleep(Duration::from_millis(100));
    }

    panic!(
        "daemon endpoint did not become ready\nendpoint: {endpoint_display}\nio-path: {}\nstdout:\n{last_stdout}\n\nstderr:\n{last_stderr}",
        endpoint_path.display()
    );
}

// Waits for the daemon status command to stop succeeding after shutdown.
fn wait_for_daemon_stopped(config_path: &Path) {
    let mut last_stdout = String::new();
    let mut last_stderr = String::new();

    for _ in 0..40 {
        let output = run_claw_with_config(config_path, &["daemon", "status"]);
        last_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !output.status.success() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }

    panic!(
        "daemon status kept succeeding after shutdown\nstdout:\n{}\n\nstderr:\n{}",
        last_stdout, last_stderr
    );
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    // Keep the test daemon from leaking across integration test runs.
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn scans_workspace_fixture_through_cli_binary() {
    let history_dir = isolated_history_dir("scan");
    let output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .env("CLAW_HISTORY_DIR", &history_dir)
        .args([
            "--no-yara",
            "scan",
            "tests/fixtures/suspicious/encoded_command.ps1",
        ])
        .output()
        .expect("run claw scan");

    assert!(
        output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Claw Scan Report"));
    assert!(stdout.contains("encoded_command.ps1"));
    assert!(stdout.contains("Encoded PowerShell invocation"));
    assert!(stdout.contains("Verdict:   SUSPICIOUS"));
}

#[test]
fn validates_workspace_rules_through_cli_binary() {
    let history_dir = isolated_history_dir("rules");
    let output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .env("CLAW_HISTORY_DIR", &history_dir)
        .args(["rules", "validate"])
        .output()
        .expect("run claw rules validate");

    assert!(
        output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Claw Rules Validation"));
    assert!(stdout.contains("Status:      VALID"));
    assert!(stdout.contains("Rules root:"));
    assert!(stdout.contains("/rules"));
}

#[cfg(any(unix, windows))]
#[test]
fn scans_workspace_fixture_through_daemon_mode() {
    // Verifies the end-to-end `scan --daemon` path against a persistent daemon process.
    ensure_daemon_binary();
    let (config_path, _runtime_dir) = write_test_config("daemon-scan");
    let child = Command::new(daemon_binary_path())
        .current_dir(workspace_root())
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn persistent daemon");
    let _child = ChildGuard(child);

    wait_for_daemon_ready(&config_path);

    let output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args([
            "--no-yara",
            "scan",
            "tests/fixtures/suspicious/encoded_command.ps1",
            "--daemon",
        ])
        .output()
        .expect("run claw scan through daemon");

    assert!(
        output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Claw Scan Report"));
    assert!(stdout.contains("encoded_command.ps1"));
    assert!(stdout.contains("Encoded PowerShell invocation"));
    assert!(stdout.contains("Verdict:   SUSPICIOUS"));
}

#[cfg(any(unix, windows))]
#[test]
fn reports_persistent_daemon_status_and_recent_jobs() {
    // Verifies the inspection commands against an idle persistent daemon.
    ensure_daemon_binary();
    let (config_path, _runtime_dir) = write_test_config("daemon-status");
    let child = Command::new(daemon_binary_path())
        .current_dir(workspace_root())
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn persistent daemon");
    let _child = ChildGuard(child);

    let startup_status = wait_for_daemon_ready(&config_path);
    let endpoint_display = daemon_endpoint_display(&config_path);
    assert!(startup_status.contains(&endpoint_display));

    let status_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "status"])
        .output()
        .expect("run claw daemon status");
    assert!(
        status_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&status_output.stdout),
        String::from_utf8_lossy(&status_output.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_output.stdout);
    assert!(status_stdout.contains("Claw Daemon Status"));
    assert!(status_stdout.contains("Status:"));
    assert!(status_stdout.contains("Capacity:"));
    assert!(status_stdout.contains(&endpoint_display));

    let status_json_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "status", "--json"])
        .output()
        .expect("run claw daemon status --json");
    assert!(
        status_json_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&status_json_output.stdout),
        String::from_utf8_lossy(&status_json_output.stderr)
    );
    let status_json = String::from_utf8_lossy(&status_json_output.stdout);
    let parsed: Value = serde_json::from_str(&status_json).expect("parse status json");
    assert_eq!(parsed["endpoint"], endpoint_display);
    assert_eq!(parsed["status_code"], "ready");
    assert_eq!(parsed["pending_jobs"], 0);

    let health_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "health"])
        .output()
        .expect("run claw daemon health");
    assert!(
        health_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&health_output.stdout),
        String::from_utf8_lossy(&health_output.stderr)
    );
    let health_stdout = String::from_utf8_lossy(&health_output.stdout);
    assert!(health_stdout.contains("Claw Daemon Health"));
    assert!(health_stdout.contains("Status:"));
    assert!(health_stdout.contains(&endpoint_display));

    let health_json_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "health", "--json"])
        .output()
        .expect("run claw daemon health --json");
    assert!(
        health_json_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&health_json_output.stdout),
        String::from_utf8_lossy(&health_json_output.stderr)
    );
    let health_json = String::from_utf8_lossy(&health_json_output.stdout);
    let parsed: Value = serde_json::from_str(&health_json).expect("parse health json");
    assert_eq!(parsed["endpoint"], endpoint_display);
    assert_eq!(parsed["status_code"], "ready");
    assert_eq!(parsed["pending_jobs"], 0);

    let stop_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "stop"])
        .output()
        .expect("run claw daemon stop");
    assert!(
        stop_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&stop_output.stdout),
        String::from_utf8_lossy(&stop_output.stderr)
    );
    let stop_stdout = String::from_utf8_lossy(&stop_output.stdout);
    assert!(stop_stdout.contains("Claw daemon stopped"));
    wait_for_daemon_stopped(&config_path);

    let restart_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["--daemon-bin"])
        .arg(daemon_binary_path())
        .args(["daemon", "restart"])
        .output()
        .expect("run claw daemon restart");
    assert!(
        restart_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&restart_output.stdout),
        String::from_utf8_lossy(&restart_output.stderr)
    );
    let restart_stdout = String::from_utf8_lossy(&restart_output.stdout);
    assert!(restart_stdout.contains("Claw daemon restarted"));
    let restarted_status = wait_for_daemon_ready(&config_path);
    assert!(restarted_status.contains(&endpoint_display));

    let jobs_output = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "jobs"])
        .output()
        .expect("run claw daemon jobs");
    assert!(
        jobs_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&jobs_output.stdout),
        String::from_utf8_lossy(&jobs_output.stderr)
    );
    let jobs_stdout = String::from_utf8_lossy(&jobs_output.stdout);
    assert!(jobs_stdout.contains("Claw Daemon Jobs"));
    assert!(jobs_stdout.contains("Recent jobs: none"));

    let cleanup_stop = Command::new(claw_binary())
        .current_dir(workspace_root())
        .args(["--config"])
        .arg(&config_path)
        .args(["daemon", "stop"])
        .output()
        .expect("run claw daemon stop for cleanup");
    assert!(
        cleanup_stop.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&cleanup_stop.stdout),
        String::from_utf8_lossy(&cleanup_stop.stderr)
    );
}

#[cfg(any(unix, windows))]
#[test]
fn handles_parallel_daemon_requests_from_multiple_clients() {
    // Verifies that two CLI clients can talk to the same daemon concurrently.
    ensure_daemon_binary();
    let (config_path, _runtime_dir) = write_test_config("daemon-parallel");
    let child = Command::new(daemon_binary_path())
        .current_dir(workspace_root())
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn persistent daemon");
    let _child = ChildGuard(child);

    wait_for_daemon_ready(&config_path);

    let barrier = Arc::new(Barrier::new(3));
    let status_barrier = Arc::clone(&barrier);
    let status_config = config_path.clone();
    let status_thread = thread::spawn(move || {
        status_barrier.wait();
        Command::new(claw_binary())
            .current_dir(workspace_root())
            .args(["--config"])
            .arg(&status_config)
            .args(["daemon", "status"])
            .output()
            .expect("run claw daemon status")
    });

    let jobs_barrier = Arc::clone(&barrier);
    let jobs_config = config_path.clone();
    let jobs_thread = thread::spawn(move || {
        jobs_barrier.wait();
        Command::new(claw_binary())
            .current_dir(workspace_root())
            .args(["--config"])
            .arg(&jobs_config)
            .args(["daemon", "jobs"])
            .output()
            .expect("run claw daemon jobs")
    });

    barrier.wait();

    let status_output = status_thread.join().expect("status thread");
    assert!(
        status_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&status_output.stdout),
        String::from_utf8_lossy(&status_output.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_output.stdout);
    assert!(status_stdout.contains("Claw Daemon Status"));

    let jobs_output = jobs_thread.join().expect("jobs thread");
    assert!(
        jobs_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&jobs_output.stdout),
        String::from_utf8_lossy(&jobs_output.stderr)
    );
    let jobs_stdout = String::from_utf8_lossy(&jobs_output.stdout);
    assert!(jobs_stdout.contains("Claw Daemon Jobs"));
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn validates_native_watch_backend_through_persistent_daemon() {
    // Verifies that a native watch event becomes a watcher-backed daemon job.
    ensure_daemon_binary();

    let watch_root = temp_test_root("watch-fixture-native");
    fs::create_dir_all(&watch_root).expect("watch root");

    let watched_file = watch_root.join("watched.ps1");
    let (config_path, _runtime_dir) =
        write_watch_test_config("native-backend", &watch_root, false, 1_000);

    let child = Command::new(daemon_binary_path())
        .current_dir(workspace_root())
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn persistent daemon");
    let _child = ChildGuard(child);

    wait_for_daemon_ready(&config_path);
    thread::sleep(Duration::from_millis(100));

    fs::write(&watched_file, "TEST").expect("write watched fixture");

    let status_stdout = wait_for_output(
        &config_path,
        &["daemon", "status"],
        has_non_zero_pending,
        "watch event was not enqueued into daemon",
    );

    assert!(status_stdout.contains("Claw Daemon Status"));

    let flush_output = run_claw_with_config(
        &config_path,
        &[
            "scan",
            "tests/fixtures/suspicious/encoded_command.ps1",
            "--daemon",
        ],
    );
    assert!(
        flush_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&flush_output.stdout),
        String::from_utf8_lossy(&flush_output.stderr)
    );

    let jobs_stdout = wait_for_output(
        &config_path,
        &["daemon", "jobs"],
        |stdout| stdout.contains("Watcher") && stdout.contains("watched.ps1"),
        "watcher-backed scan job did not appear in daemon jobs output",
    );
    assert!(jobs_stdout.contains("Claw Daemon Jobs"));
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn validates_poll_watch_backend_when_preferred() {
    // Verifies the polling watcher path when native notifications are bypassed.
    ensure_daemon_binary();

    let watch_root = temp_test_root("watch-fixture-poll");
    fs::create_dir_all(&watch_root).expect("watch root");

    let watched_file = watch_root.join("polled.ps1");
    let (config_path, _runtime_dir) =
        write_watch_test_config("poll-backend", &watch_root, true, 50);

    let child = Command::new(daemon_binary_path())
        .current_dir(workspace_root())
        .args(["serve", "--config"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn persistent daemon");
    let _child = ChildGuard(child);

    wait_for_daemon_ready(&config_path);
    thread::sleep(Duration::from_millis(100));

    fs::write(&watched_file, "powershell -EncodedCommand SQBlAHgA").expect("write watched fixture");

    let status_stdout = wait_for_output(
        &config_path,
        &["daemon", "status"],
        has_non_zero_pending,
        "poll watcher event was not enqueued into daemon",
    );
    assert!(status_stdout.contains("Claw Daemon Status"));

    let flush_output = run_claw_with_config(
        &config_path,
        &[
            "scan",
            "tests/fixtures/suspicious/encoded_command.ps1",
            "--daemon",
        ],
    );
    assert!(
        flush_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&flush_output.stdout),
        String::from_utf8_lossy(&flush_output.stderr)
    );

    let jobs_stdout = wait_for_output(
        &config_path,
        &["daemon", "jobs"],
        |stdout| stdout.contains("Watcher") && stdout.contains("polled.ps1"),
        "poll-backed scan job did not appear in daemon jobs output",
    );
    assert!(jobs_stdout.contains("Claw Daemon Jobs"));
}
