// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "claw",
    version,
    about = "Static malware scanner for file and directory analysis"
)]
pub struct Cli {
    #[arg(long, global = true, help = "Enable debug logging to stderr")]
    pub debug: bool,

    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Load application config from a file"
    )]
    pub config: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Override the rules directory path"
    )]
    pub rules: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        help = "Disable YARA-related features even when configured"
    )]
    pub no_yara: bool,

    #[arg(
        long,
        global = true,
        env = "CLAW_DAEMON_BIN",
        value_name = "PATH",
        hide = true,
        help = "Override the claw-daemon binary path"
    )]
    pub daemon_bin: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Scan(ScanArgs),
    Daemon(DaemonArgs),
    Quarantine(QuarantineArgs),
    Rules(RulesArgs),
    Signatures(SignaturesArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliScanProfile {
    Balanced,
    Strict,
    Paranoid,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    #[arg(value_name = "TARGET")]
    pub target: PathBuf,

    #[arg(
        long,
        help = "Send the scan request through the persistent local claw-daemon service"
    )]
    pub daemon: bool,

    #[arg(
        short = 'q',
        long,
        conflicts_with = "verbose",
        help = "Emit a minimal terminal summary for scan output"
    )]
    pub quiet: bool,

    #[arg(
        short = 'v',
        long,
        conflicts_with = "quiet",
        help = "Emit a more detailed terminal report for scan output"
    )]
    pub verbose: bool,

    #[arg(
        long,
        value_name = "MB",
        help = "Skip files larger than this size in megabytes and report them as scan errors"
    )]
    pub max_file_size: Option<u64>,

    #[arg(
        long,
        help = "Recursively scan subdirectories when the target is a directory"
    )]
    pub recursive: bool,

    #[arg(
        long,
        value_enum,
        help = "Apply a named scan profile preset before explicit scan flags"
    )]
    pub profile: Option<CliScanProfile>,

    #[arg(long, help = "Emit the scan report as formatted JSON")]
    pub json: bool,

    #[arg(
        long,
        help = "Copy suspicious or malicious scan results into the local quarantine store"
    )]
    pub quarantine: bool,
}

#[derive(Debug, Args)]
pub struct QuarantineArgs {
    #[command(subcommand)]
    pub command: QuarantineCommands,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub command: DaemonCommands,
}

#[derive(Debug, Subcommand)]
pub enum DaemonCommands {
    Start,
    Reload,
    Status(DaemonStatusArgs),
    Health(DaemonHealthArgs),
    Stop,
    Restart,
    Jobs(DaemonJobsArgs),
    Events(DaemonEventsArgs),
}

#[derive(Debug, Args)]
pub struct DaemonStatusArgs {
    #[arg(long, help = "Emit daemon status as formatted JSON")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DaemonHealthArgs {
    #[arg(long, help = "Emit daemon health as formatted JSON")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DaemonJobsArgs {
    #[arg(
        long,
        value_name = "N",
        help = "Maximum number of recent daemon jobs to show (defaults to daemon.recent_jobs_limit)"
    )]
    pub limit: Option<usize>,

    #[arg(
        long,
        value_name = "ID",
        help = "Return jobs older than this daemon_jobs cursor id"
    )]
    pub before_id: Option<u64>,
}

#[derive(Debug, Args)]
pub struct DaemonEventsArgs {
    #[arg(
        long,
        value_name = "N",
        default_value_t = 20,
        help = "Maximum number of recent daemon lifecycle events to show"
    )]
    pub limit: usize,

    #[arg(
        long,
        value_name = "ID",
        help = "Return events older than this daemon_events cursor id"
    )]
    pub before_id: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCommands {
    List,
    Restore(RestoreArgs),
    Export(ExportArgs),
    Delete(DeleteArgs),
    Rescan(RescanArgs),
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    #[arg(value_name = "ARTIFACT_ID")]
    pub artifact_id: String,

    #[arg(
        long,
        value_name = "PATH",
        help = "Restore to a different file path or into an existing directory"
    )]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DeleteArgs {
    #[arg(value_name = "ARTIFACT_ID")]
    pub artifact_id: String,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    #[arg(value_name = "ARTIFACT_ID")]
    pub artifact_id: String,

    #[arg(
        long,
        value_name = "PATH",
        help = "Export into a target directory; the command creates a subdirectory named after the artifact id"
    )]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RescanArgs {
    #[arg(value_name = "ARTIFACT_ID")]
    pub artifact_id: String,

    #[arg(
        short = 'q',
        long,
        conflicts_with = "verbose",
        help = "Emit a minimal terminal summary for rescan output"
    )]
    pub quiet: bool,

    #[arg(
        short = 'v',
        long,
        conflicts_with = "quiet",
        help = "Emit a more detailed terminal report for rescan output"
    )]
    pub verbose: bool,

    #[arg(long, help = "Emit the rescan report as formatted JSON")]
    pub json: bool,

    #[arg(
        long,
        value_enum,
        help = "Apply a named scan profile preset before rescan output flags"
    )]
    pub profile: Option<CliScanProfile>,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub command: RulesCommands,
}

#[derive(Debug, Subcommand)]
pub enum RulesCommands {
    Validate,
}

#[derive(Debug, Args)]
pub struct SignaturesArgs {
    #[command(subcommand)]
    pub command: SignatureCommands,
}

#[derive(Debug, Subcommand)]
pub enum SignatureCommands {
    Import(SignatureImportArgs),
}

#[derive(Debug, Args)]
pub struct SignatureImportArgs {
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_debug_flag_for_scan() {
        let cli = Cli::parse_from(["claw", "--debug", "scan", "sample.bin"]);

        assert!(cli.debug);
        assert!(matches!(cli.command, Commands::Scan(_)));
    }

    #[test]
    fn parses_scan_max_file_size_flag() {
        let cli = Cli::parse_from(["claw", "scan", "sample.bin", "--max-file-size", "10"]);

        let Commands::Scan(args) = cli.command else {
            panic!("expected scan command");
        };

        assert_eq!(args.max_file_size, Some(10));
    }

    #[test]
    fn parses_scan_daemon_flag() {
        let cli = Cli::parse_from(["claw", "scan", "sample.bin", "--daemon"]);

        let Commands::Scan(args) = cli.command else {
            panic!("expected scan command");
        };

        assert!(args.daemon);
    }

    #[test]
    fn parses_daemon_status_command() {
        let cli = Cli::parse_from(["claw", "daemon", "status"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        assert!(matches!(args.command, DaemonCommands::Status(_)));
    }

    #[test]
    fn parses_daemon_status_command_with_json_flag() {
        let cli = Cli::parse_from(["claw", "daemon", "status", "--json"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Status(status) = args.command else {
            panic!("expected daemon status command");
        };

        assert!(status.json);
    }

    #[test]
    fn parses_daemon_health_command() {
        let cli = Cli::parse_from(["claw", "daemon", "health"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        assert!(matches!(args.command, DaemonCommands::Health(_)));
    }

    #[test]
    fn parses_daemon_health_command_with_json_flag() {
        let cli = Cli::parse_from(["claw", "daemon", "health", "--json"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Health(health) = args.command else {
            panic!("expected daemon health command");
        };

        assert!(health.json);
    }

    #[test]
    fn parses_daemon_stop_command() {
        let cli = Cli::parse_from(["claw", "daemon", "stop"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        assert!(matches!(args.command, DaemonCommands::Stop));
    }

    #[test]
    fn parses_daemon_restart_command() {
        let cli = Cli::parse_from(["claw", "daemon", "restart"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        assert!(matches!(args.command, DaemonCommands::Restart));
    }

    #[test]
    fn parses_daemon_reload_command() {
        let cli = Cli::parse_from(["claw", "daemon", "reload"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        assert!(matches!(args.command, DaemonCommands::Reload));
    }

    #[test]
    fn parses_daemon_events_command_with_limit() {
        let cli = Cli::parse_from(["claw", "daemon", "events", "--limit", "15"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Events(events) = args.command else {
            panic!("expected daemon events command");
        };

        assert_eq!(events.limit, 15);
        assert_eq!(events.before_id, None);
    }

    #[test]
    fn parses_daemon_events_command_with_before_id() {
        let cli = Cli::parse_from(["claw", "daemon", "events", "--before-id", "123"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Events(events) = args.command else {
            panic!("expected daemon events command");
        };

        assert_eq!(events.limit, 20);
        assert_eq!(events.before_id, Some(123));
    }

    #[test]
    fn parses_daemon_jobs_command_with_pagination_flags() {
        let cli = Cli::parse_from([
            "claw",
            "daemon",
            "jobs",
            "--limit",
            "10",
            "--before-id",
            "77",
        ]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Jobs(jobs) = args.command else {
            panic!("expected daemon jobs command");
        };

        assert_eq!(jobs.limit, Some(10));
        assert_eq!(jobs.before_id, Some(77));
    }

    #[test]
    fn parses_daemon_jobs_command_without_flags() {
        let cli = Cli::parse_from(["claw", "daemon", "jobs"]);

        let Commands::Daemon(args) = cli.command else {
            panic!("expected daemon command");
        };

        let DaemonCommands::Jobs(jobs) = args.command else {
            panic!("expected daemon jobs command");
        };

        assert_eq!(jobs.limit, None);
        assert_eq!(jobs.before_id, None);
    }

    #[test]
    fn parses_scan_quiet_flag() {
        let cli = Cli::parse_from(["claw", "scan", "sample.bin", "--quiet"]);

        let Commands::Scan(args) = cli.command else {
            panic!("expected scan command");
        };

        assert!(args.quiet);
        assert!(!args.verbose);
    }

    #[test]
    fn parses_scan_verbose_flag() {
        let cli = Cli::parse_from(["claw", "scan", "sample.bin", "--verbose"]);

        let Commands::Scan(args) = cli.command else {
            panic!("expected scan command");
        };

        assert!(args.verbose);
        assert!(!args.quiet);
    }

    #[test]
    fn parses_scan_profile_flag() {
        let cli = Cli::parse_from(["claw", "scan", "sample.bin", "--profile", "strict"]);

        let Commands::Scan(args) = cli.command else {
            panic!("expected scan command");
        };

        assert_eq!(args.profile, Some(CliScanProfile::Strict));
    }

    #[test]
    fn parses_quarantine_delete_command() {
        let cli = Cli::parse_from(["claw", "quarantine", "delete", "artifact-123"]);

        let Commands::Quarantine(args) = cli.command else {
            panic!("expected quarantine command");
        };
        let QuarantineCommands::Delete(args) = args.command else {
            panic!("expected delete command");
        };

        assert_eq!(args.artifact_id, "artifact-123");
    }

    #[test]
    fn parses_signatures_import_command() {
        let cli = Cli::parse_from(["claw", "signatures", "import", "iocs.txt"]);

        let Commands::Signatures(args) = cli.command else {
            panic!("expected signatures command");
        };
        let args = match args.command {
            SignatureCommands::Import(args) => args,
        };

        assert_eq!(args.path, PathBuf::from("iocs.txt"));
    }

    #[test]
    fn parses_quarantine_export_command() {
        let cli = Cli::parse_from([
            "claw",
            "quarantine",
            "export",
            "artifact-123",
            "--output",
            "exports",
        ]);

        let Commands::Quarantine(args) = cli.command else {
            panic!("expected quarantine command");
        };
        let QuarantineCommands::Export(args) = args.command else {
            panic!("expected export command");
        };

        assert_eq!(args.artifact_id, "artifact-123");
        assert_eq!(args.output, Some(PathBuf::from("exports")));
    }

    #[test]
    fn parses_quarantine_rescan_command() {
        let cli = Cli::parse_from(["claw", "quarantine", "rescan", "artifact-123", "--verbose"]);

        let Commands::Quarantine(args) = cli.command else {
            panic!("expected quarantine command");
        };
        let QuarantineCommands::Rescan(args) = args.command else {
            panic!("expected rescan command");
        };

        assert_eq!(args.artifact_id, "artifact-123");
        assert!(args.verbose);
        assert!(!args.quiet);
    }

    #[test]
    fn parses_quarantine_rescan_profile_flag() {
        let cli = Cli::parse_from([
            "claw",
            "quarantine",
            "rescan",
            "artifact-123",
            "--profile",
            "paranoid",
        ]);

        let Commands::Quarantine(args) = cli.command else {
            panic!("expected quarantine command");
        };
        let QuarantineCommands::Rescan(args) = args.command else {
            panic!("expected rescan command");
        };

        assert_eq!(args.profile, Some(CliScanProfile::Paranoid));
    }
}
