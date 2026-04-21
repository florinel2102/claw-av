// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct UnusualElfInterpreterDetector;

impl Detector for UnusualElfInterpreterDetector {
    fn id(&self) -> &'static str {
        "elf.interpreter_unusual"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::Elf))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.elf_metadata else {
            return Ok(Vec::new());
        };
        let Some(interpreter) = metadata.interpreter.as_deref() else {
            return Ok(Vec::new());
        };

        let Some(rationale) = unusual_interpreter_rationale(interpreter) else {
            return Ok(Vec::new());
        };

        Ok(vec![
            Finding::new(
                "elf_unusual_interpreter",
                "Unusual ELF interpreter path",
                Severity::Low,
                self.id(),
                format!(
                    "ELF runtime interpreter path {} looks unusual because {}.",
                    interpreter, rationale
                ),
                20,
            )
            .with_evidence(vec![
                Evidence::heuristic("The ELF PT_INTERP path is non-standard for a runtime loader")
                    .with_detail("interpreter", interpreter)
                    .with_detail("rationale", rationale),
            ]),
        ])
    }
}

fn unusual_interpreter_rationale(interpreter: &str) -> Option<&'static str> {
    if interpreter.is_empty() {
        return Some("the loader path is empty");
    }
    if !interpreter.starts_with('/') {
        return Some("the loader path is relative instead of absolute");
    }
    if interpreter.contains("/../") || interpreter.contains("/./") {
        return Some("the loader path contains traversal-like segments");
    }
    if interpreter.starts_with("/tmp/")
        || interpreter.starts_with("/var/tmp/")
        || interpreter.starts_with("/dev/shm/")
        || interpreter.starts_with("/run/")
        || interpreter.starts_with("/home/")
        || interpreter.starts_with("/root/")
    {
        return Some("the loader is located in a transient or user-controlled directory");
    }
    if is_known_interpreter_path(interpreter) {
        return None;
    }

    Some("the loader path does not match common glibc, musl, or Android linker locations")
}

fn is_known_interpreter_path(interpreter: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/lib/ld-linux",
        "/lib64/ld-linux",
        "/usr/lib/ld-linux",
        "/usr/lib64/ld-linux",
        "/lib/ld-musl-",
        "/lib64/ld-musl-",
        "/usr/lib/ld-musl-",
        "/usr/lib64/ld-musl-",
    ];
    const EXACT_PATHS: &[&str] = &["/system/bin/linker", "/system/bin/linker64"];

    PREFIXES
        .iter()
        .any(|prefix| interpreter.starts_with(prefix))
        || EXACT_PATHS.contains(&interpreter)
}
