// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
mod cli;
mod daemon;
mod logging;
mod reporter;
mod scan;

use clap::Parser;
use claw_app::{
    ClawError,
    api::{self, ScanProfile},
};
use reporter::ReportVerbosity;
use tracing::{debug, info};

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}");
        std::process::exit(1);
    }
}

fn run() -> claw_app::Result<()> {
    let cli = cli::Cli::parse();
    logging::init(cli.debug);
    debug!(
        debug_mode = cli.debug,
        config_override = ?cli.config,
        rules_override = ?cli.rules,
        no_yara = cli.no_yara,
        daemon_bin = ?cli.daemon_bin,
        command = ?cli.command,
        "parsed command line"
    );

    let mut config = api::load_app_config(cli.config.as_deref())?;
    if let Some(profile) = config.scan.profile {
        api::apply_scan_profile(&mut config, profile);
    }
    if let Some(rules_path) = cli.rules.as_ref() {
        config.rules.path = rules_path.clone();
    }
    if cli.no_yara {
        config.yara.enabled = false;
    }
    debug!(
        rules_path = %config.rules.path.display(),
        quarantine_path = %config.quarantine.path.display(),
        max_file_size_mb = ?config.scan.max_file_size_mb,
        yara_enabled = config.yara.enabled,
        "resolved application configuration"
    );
    let daemon_bin = cli.daemon_bin.clone();

    match cli.command {
        cli::Commands::Scan(args) => {
            if let Some(profile) = args.profile.map(ScanProfile::from) {
                api::apply_scan_profile(&mut config, profile);
            }
            if let Some(max_file_size) = args.max_file_size {
                config.scan.max_file_size_mb = Some(max_file_size);
            }

            let verbosity = match (args.quiet, args.verbose) {
                (true, _) => ReportVerbosity::Quiet,
                (false, true) => ReportVerbosity::Verbose,
                _ => ReportVerbosity::Normal,
            };

            info!(
                target = %args.target.display(),
                recursive = args.recursive,
                json = args.json,
                quarantine = args.quarantine,
                profile = ?config.scan.profile,
                max_file_size_mb = ?config.scan.max_file_size_mb,
                verbosity = ?verbosity,
                "starting scan command"
            );

            let report = scan::scan_target(&args, &config, None, daemon_bin.as_deref())?;
            let quarantined_entries = if args.quarantine {
                api::quarantine_scan_target_report(&report, &config)?
            } else {
                Vec::new()
            };

            let output = if args.json {
                reporter::render_json(&report)?
            } else {
                let mut output = reporter::render_terminal(&report, verbosity);
                if args.quarantine {
                    output.push_str("\n\n");
                    output.push_str(&reporter::render_quarantine_summary(&quarantined_entries));
                }

                output
            };

            println!("{output}");
            Ok(())
        }
        cli::Commands::Daemon(args) => {
            info!(command = ?args.command, "running daemon command");
            let output = daemon::execute(&args, &config, daemon_bin.as_deref())?;
            println!("{output}");
            Ok(())
        }
        cli::Commands::Quarantine(args) => match args.command {
            cli::QuarantineCommands::List => {
                info!("listing quarantine entries");
                let entries = api::list_quarantine_entries(&config)?;
                println!("{}", reporter::render_quarantine_list(&entries));
                Ok(())
            }
            cli::QuarantineCommands::Restore(args) => {
                info!(artifact_id = %args.artifact_id, "restoring quarantine entry");
                let restored_path = api::restore_quarantine_entry(
                    &args.artifact_id,
                    args.output.as_deref(),
                    &config,
                )?;
                println!(
                    "{}",
                    reporter::render_restore_result(&args.artifact_id, &restored_path)
                );
                Ok(())
            }
            cli::QuarantineCommands::Export(args) => {
                info!(artifact_id = %args.artifact_id, output = ?args.output, "exporting quarantine entry");
                let result = api::export_quarantine_entry(
                    &args.artifact_id,
                    args.output.as_deref(),
                    &config,
                )?;
                println!("{}", reporter::render_export_result(&result));
                Ok(())
            }
            cli::QuarantineCommands::Delete(args) => {
                info!(artifact_id = %args.artifact_id, "deleting quarantine entry");
                let entry = api::delete_quarantine_entry(&args.artifact_id, &config)?;
                println!("{}", reporter::render_delete_result(&entry));
                Ok(())
            }
            cli::QuarantineCommands::Rescan(args) => {
                if let Some(profile) = args.profile.map(Into::into) {
                    api::apply_scan_profile(&mut config, profile);
                }
                let verbosity = match (args.quiet, args.verbose) {
                    (true, _) => ReportVerbosity::Quiet,
                    (false, true) => ReportVerbosity::Verbose,
                    _ => ReportVerbosity::Normal,
                };

                info!(
                    artifact_id = %args.artifact_id,
                    json = args.json,
                    profile = ?config.scan.profile,
                    verbosity = ?verbosity,
                    "rescanning quarantine entry"
                );

                let report = api::rescan_quarantine_entry(&args.artifact_id, &config)?;
                let output = if args.json {
                    reporter::render_json(&report)?
                } else {
                    reporter::render_rescan_result(&args.artifact_id, &report, verbosity)
                };

                println!("{output}");
                Ok(())
            }
        },
        cli::Commands::Rules(args) => match args.command {
            cli::RulesCommands::Validate => {
                info!(rules_path = %config.rules.path.display(), "validating rules directory");
                let report = api::validate_rules(&config)?;
                println!("{}", reporter::render_rules_validation(&report));
                if report.has_errors() {
                    return Err(ClawError::RuleValidationFailed {
                        errors: report.error_count(),
                    });
                }

                Ok(())
            }
        },
        cli::Commands::Signatures(args) => match args.command {
            cli::SignatureCommands::Import(args) => {
                info!(source = %args.path.display(), "importing signature database");
                let result = api::import_signature_database(&args.path, &config)?;
                println!("{}", reporter::render_signature_import_result(&result));
                Ok(())
            }
        },
    }
}

impl From<cli::CliScanProfile> for ScanProfile {
    fn from(value: cli::CliScanProfile) -> Self {
        match value {
            cli::CliScanProfile::Balanced => Self::Balanced,
            cli::CliScanProfile::Strict => Self::Strict,
            cli::CliScanProfile::Paranoid => Self::Paranoid,
        }
    }
}
