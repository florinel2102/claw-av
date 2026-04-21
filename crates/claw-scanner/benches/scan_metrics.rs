// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_scanner::api::{AppConfig, scan_target};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::{
    alloc::System,
    fs,
    hint::black_box,
    path::{Path, PathBuf},
    time::Instant,
};
use tempfile::TempDir;

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn main() {
    let scenario = BenchmarkScenario::prepare().expect("prepare benchmark fixtures");
    println!("claw-scanner scan metrics");
    println!("scenario,iters,elapsed_ms,throughput_mib_s,allocations,bytes_allocated");

    run_benchmark("single_file", 50, scenario.single_file_path(), false);
    run_benchmark("directory_recursive", 20, scenario.directory_path(), true);
    run_benchmark("archive_top_level", 30, scenario.archive_path(), false);
}

fn run_benchmark(name: &str, iterations: u32, path: &Path, recursive: bool) {
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let benchmark_bytes = input_size_bytes(path);
    black_box(scan_target(path, recursive, None, &config).expect("warm benchmark scan"));

    let mut allocations = 0usize;
    let mut bytes_allocated = 0usize;
    let start = Instant::now();

    for _ in 0..iterations {
        let region = Region::new(&GLOBAL);
        let report =
            scan_target(path, recursive, None, &config).expect("benchmark scan should succeed");
        let change = region.change();
        allocations += change.allocations;
        bytes_allocated += change.bytes_allocated;
        black_box(report);
    }

    let elapsed = start.elapsed();
    let throughput_mib_s = if elapsed.as_secs_f64() == 0.0 {
        0.0
    } else {
        (benchmark_bytes as f64 * iterations as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
    };

    println!(
        "{name},{iterations},{:.2},{:.2},{allocations},{bytes_allocated}",
        elapsed.as_secs_f64() * 1000.0,
        throughput_mib_s,
    );
}

fn input_size_bytes(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).expect("benchmark input metadata").len();
    }

    let mut total = 0u64;
    for entry in fs::read_dir(path).expect("benchmark directory listing") {
        let entry = entry.expect("benchmark directory entry");
        let metadata = entry.metadata().expect("benchmark entry metadata");
        if metadata.is_file() {
            total = total.saturating_add(metadata.len());
        }
    }
    total
}

struct BenchmarkScenario {
    _temp_dir: TempDir,
    single_file: PathBuf,
    directory_root: PathBuf,
    archive_path: PathBuf,
}

impl BenchmarkScenario {
    fn prepare() -> std::io::Result<Self> {
        let temp_dir = tempfile::tempdir()?;
        let single_file = temp_dir.path().join("encoded_command.ps1");
        let directory_root = temp_dir.path().join("directory");
        let archive_path = temp_dir.path().join("stored_payload.zip");

        fs::create_dir_all(&directory_root)?;
        fs::copy(fixture_path("suspicious/encoded_command.ps1"), &single_file)?;
        fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path)?;

        for index in 0..16 {
            let target = directory_root.join(format!("safe-{index:02}.bin"));
            fs::copy(fixture_path("safe/abc.bin"), target)?;
        }
        for index in 0..8 {
            let target = directory_root.join(format!("suspicious-{index:02}.ps1"));
            fs::copy(fixture_path("suspicious/encoded_command.ps1"), target)?;
        }

        Ok(Self {
            _temp_dir: temp_dir,
            single_file,
            directory_root,
            archive_path,
        })
    }

    fn single_file_path(&self) -> &Path {
        &self.single_file
    }

    fn directory_path(&self) -> &Path {
        &self.directory_root
    }

    fn archive_path(&self) -> &Path {
        &self.archive_path
    }
}

fn fixture_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures")
        .join(relative)
}
