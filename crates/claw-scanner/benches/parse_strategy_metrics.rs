// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_core::domain::{ElfMetadata, MachoMetadata, PeMetadata};
use std::{hint::black_box, time::Instant};

#[allow(dead_code)]
#[path = "../src/tests/support/elf_samples.rs"]
mod elf_samples;
#[allow(dead_code)]
#[path = "../src/tests/support/macho_samples.rs"]
mod macho_samples;
#[allow(dead_code)]
#[path = "../src/tests/support/pe_samples.rs"]
mod pe_samples;

fn main() {
    let scenarios = benchmark_scenarios();
    println!("claw-scanner parse strategy metrics");
    println!("scenario,iters,elapsed_ms,throughput_mib_s,source");

    for scenario in scenarios {
        run_benchmark(&scenario);
    }
}

enum ParseScenarioKind {
    Pe,
    Elf,
    Macho,
}

struct ParseBenchmarkScenario {
    name: &'static str,
    iterations: u32,
    bytes: Vec<u8>,
    kind: ParseScenarioKind,
}

fn run_benchmark(scenario: &ParseBenchmarkScenario) {
    match scenario.kind {
        ParseScenarioKind::Pe => run_format_benchmark::<PeMetadata>(
            scenario,
            claw_formats::pe::parse_pe_metadata_bytes,
            |metadata| metadata.source.label(),
        ),
        ParseScenarioKind::Elf => run_format_benchmark::<ElfMetadata>(
            scenario,
            claw_formats::elf::parse_elf_metadata_bytes,
            |metadata| metadata.source.label(),
        ),
        ParseScenarioKind::Macho => run_format_benchmark::<MachoMetadata>(
            scenario,
            claw_formats::macho::parse_macho_metadata_bytes,
            |metadata| metadata.source.label(),
        ),
    }
}

fn run_format_benchmark<T>(
    scenario: &ParseBenchmarkScenario,
    parse: impl Fn(&[u8]) -> Option<T>,
    source_label: impl Fn(&T) -> &'static str,
) {
    let warm = parse(&scenario.bytes).expect("benchmark sample should parse");
    black_box(&warm);

    let start = Instant::now();
    for _ in 0..scenario.iterations {
        black_box(parse(&scenario.bytes).expect("benchmark sample should parse"));
    }
    let elapsed = start.elapsed();
    let bytes_per_iter = scenario.bytes.len() as f64;
    let throughput_mib_s = if elapsed.as_secs_f64() == 0.0 {
        0.0
    } else {
        (bytes_per_iter * scenario.iterations as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
    };

    println!(
        "{},{},{:.2},{:.2},{}",
        scenario.name,
        scenario.iterations,
        elapsed.as_secs_f64() * 1000.0,
        throughput_mib_s,
        source_label(&warm),
    );
}

fn benchmark_scenarios() -> Vec<ParseBenchmarkScenario> {
    vec![
        ParseBenchmarkScenario {
            name: "pe_mixed_minimal",
            iterations: 20_000,
            bytes: pe_samples::minimal_pe_sample(),
            kind: ParseScenarioKind::Pe,
        },
        ParseBenchmarkScenario {
            name: "pe_mixed_malformed_recovery",
            iterations: 20_000,
            bytes: pe_samples::malformed_pe_sample(),
            kind: ParseScenarioKind::Pe,
        },
        ParseBenchmarkScenario {
            name: "elf_strict_minimal",
            iterations: 20_000,
            bytes: elf_samples::minimal_elf64_sample(),
            kind: ParseScenarioKind::Elf,
        },
        ParseBenchmarkScenario {
            name: "elf_tolerant_truncated",
            iterations: 20_000,
            bytes: elf_samples::truncated_elf64_sample(),
            kind: ParseScenarioKind::Elf,
        },
        ParseBenchmarkScenario {
            name: "macho_strict_minimal",
            iterations: 20_000,
            bytes: macho_samples::minimal_macho_x86_64_sample(),
            kind: ParseScenarioKind::Macho,
        },
        ParseBenchmarkScenario {
            name: "macho_tolerant_truncated",
            iterations: 20_000,
            bytes: macho_samples::truncated_macho_x86_64_sample(),
            kind: ParseScenarioKind::Macho,
        },
    ]
}
