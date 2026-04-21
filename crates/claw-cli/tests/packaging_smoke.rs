// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use chrono::Utc;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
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

#[cfg(unix)]
fn test_temp_base_dir() -> PathBuf {
    PathBuf::from("/tmp/c")
}

#[cfg(windows)]
fn test_temp_base_dir() -> PathBuf {
    std::env::temp_dir()
}

fn temp_install_root(name: &str) -> PathBuf {
    let timestamp = Utc::now().timestamp_micros();
    let base = test_temp_base_dir();
    fs::create_dir_all(&base).expect("create temp base");
    base.join(format!("i-{name}-{}-{timestamp}", std::process::id()))
}

fn copy_binary(source: &Path, destination: &Path) {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).expect("create destination parent");
    }
    fs::copy(source, destination).expect("copy binary");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let permissions = fs::Permissions::from_mode(0o755);
        fs::set_permissions(destination, permissions).expect("set executable permissions");
    }
}

fn write_installed_config(root: &Path) -> PathBuf {
    let etc_dir = root.join("etc/claw");
    let runtime_dir = root.join("var/lib/claw/run");
    let history_dir = root.join("var/lib/claw/history");
    let quarantine_dir = root.join("var/lib/claw/quarantine");

    fs::create_dir_all(&etc_dir).expect("create config dir");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    fs::create_dir_all(&history_dir).expect("create history dir");
    fs::create_dir_all(&quarantine_dir).expect("create quarantine dir");

    let config_path = etc_dir.join("claw.toml");
    let config = format!(
        "[history]\npath = {:?}\n\n[quarantine]\npath = {:?}\n\n[daemon]\nruntime_dir = {:?}\nmax_queue_depth = 8\nrecent_jobs_limit = 16\n\n[yara]\nenabled = false\n",
        history_dir, quarantine_dir, runtime_dir,
    );
    fs::write(&config_path, config).expect("write installed config");
    config_path
}

fn run_installed_claw(
    root: &Path,
    config_path: &Path,
    daemon_bin: &Path,
    args: &[&str],
) -> std::process::Output {
    Command::new(root.join("bin/claw"))
        .current_dir(root)
        .args(["--config"])
        .arg(config_path)
        .args(["--daemon-bin"])
        .arg(daemon_bin)
        .args(args)
        .output()
        .expect("run installed claw")
}

fn wait_for_daemon_ready(root: &Path, config_path: &Path, daemon_bin: &Path) {
    let mut last_stdout = String::new();
    let mut last_stderr = String::new();

    for _ in 0..40 {
        let output = run_installed_claw(root, config_path, daemon_bin, &["daemon", "status"]);
        last_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if output.status.success() && last_stdout.contains("Claw Daemon Status") {
            return;
        }

        thread::sleep(Duration::from_millis(100));
    }

    panic!("daemon did not become ready\nstdout:\n{last_stdout}\nstderr:\n{last_stderr}");
}

fn wait_for_daemon_stopped(root: &Path, config_path: &Path, daemon_bin: &Path) {
    let mut last_stdout = String::new();
    let mut last_stderr = String::new();

    for _ in 0..40 {
        let output = run_installed_claw(root, config_path, daemon_bin, &["daemon", "status"]);
        last_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !output.status.success() {
            return;
        }

        thread::sleep(Duration::from_millis(100));
    }

    panic!("daemon kept responding after stop\nstdout:\n{last_stdout}\nstderr:\n{last_stderr}");
}

#[test]
fn install_upgrade_and_uninstall_flow_uses_packaged_layout() {
    ensure_daemon_binary();

    let install_root = temp_install_root("v1");
    let upgrade_root = temp_install_root("v2");

    fs::create_dir_all(install_root.join("bin")).expect("create install bin dir");
    fs::create_dir_all(install_root.join("share/claw")).expect("create install share dir");
    fs::create_dir_all(upgrade_root.join("bin")).expect("create upgrade bin dir");

    let claw_source = Path::new(claw_binary());
    let daemon_source = daemon_binary_path();
    let install_claw = install_root.join("bin/claw");
    let install_daemon = install_root.join("bin/claw-daemon");
    let upgrade_daemon = upgrade_root.join("bin/claw-daemon");
    let upgrade_claw = upgrade_root.join("bin/claw");

    copy_binary(claw_source, &install_claw);
    copy_binary(&daemon_source, &install_daemon);
    copy_binary(claw_source, &upgrade_claw);
    copy_binary(&daemon_source, &upgrade_daemon);

    let config_path = write_installed_config(&install_root);
    let scan_target = workspace_root().join("tests/fixtures/suspicious/encoded_command.ps1");

    let start_output = run_installed_claw(
        &install_root,
        &config_path,
        &install_daemon,
        &["daemon", "start"],
    );
    assert!(
        start_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&start_output.stdout),
        String::from_utf8_lossy(&start_output.stderr)
    );
    wait_for_daemon_ready(&install_root, &config_path, &install_daemon);

    let status_output = run_installed_claw(
        &install_root,
        &config_path,
        &install_daemon,
        &["daemon", "status"],
    );
    assert!(
        status_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&status_output.stdout),
        String::from_utf8_lossy(&status_output.stderr)
    );

    let scan_output = Command::new(&install_claw)
        .current_dir(&install_root)
        .args(["--config"])
        .arg(&config_path)
        .args(["--daemon-bin"])
        .arg(&install_daemon)
        .args(["--no-yara", "scan"])
        .arg(&scan_target)
        .output()
        .expect("run installed scan");
    assert!(
        scan_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&scan_output.stdout),
        String::from_utf8_lossy(&scan_output.stderr)
    );

    let store_db = install_root.join("var/lib/claw/store.db");
    assert!(store_db.exists(), "installed store.db should be created");

    let stop_output = run_installed_claw(
        &install_root,
        &config_path,
        &install_daemon,
        &["daemon", "stop"],
    );
    assert!(
        stop_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&stop_output.stdout),
        String::from_utf8_lossy(&stop_output.stderr)
    );
    wait_for_daemon_stopped(&install_root, &config_path, &install_daemon);

    copy_binary(&upgrade_daemon, &install_daemon);
    copy_binary(&upgrade_claw, &install_claw);

    let restart_output = run_installed_claw(
        &install_root,
        &config_path,
        &install_daemon,
        &["daemon", "start"],
    );
    assert!(
        restart_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&restart_output.stdout),
        String::from_utf8_lossy(&restart_output.stderr)
    );
    wait_for_daemon_ready(&install_root, &config_path, &install_daemon);

    let upgraded_scan_output = Command::new(&install_claw)
        .current_dir(&install_root)
        .args(["--config"])
        .arg(&config_path)
        .args(["--daemon-bin"])
        .arg(&install_daemon)
        .args(["--no-yara", "scan"])
        .arg(&scan_target)
        .output()
        .expect("run upgraded installed scan");
    assert!(
        upgraded_scan_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&upgraded_scan_output.stdout),
        String::from_utf8_lossy(&upgraded_scan_output.stderr)
    );

    let uninstall_output = run_installed_claw(
        &install_root,
        &config_path,
        &install_daemon,
        &["daemon", "stop"],
    );
    assert!(
        uninstall_output.status.success(),
        "stdout:\n{}\n\nstderr:\n{}",
        String::from_utf8_lossy(&uninstall_output.stdout),
        String::from_utf8_lossy(&uninstall_output.stderr)
    );
    wait_for_daemon_stopped(&install_root, &config_path, &install_daemon);

    fs::remove_dir_all(&install_root).expect("remove installed layout");
    assert!(!install_root.exists(), "install root should be removed");
}
