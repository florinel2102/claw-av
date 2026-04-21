#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
METRICS_DIR="${ROOT_DIR}/target/benchmark-metrics"
mkdir -p "${METRICS_DIR}"

SCAN_METRICS_FILE="${METRICS_DIR}/scan_metrics.csv"
SCRIPT_METRICS_FILE="${METRICS_DIR}/script_analysis_metrics.csv"

run_scan_metrics() {
  local output
  output="$(cargo bench -p claw-scanner --bench scan_metrics 2>&1)"
  printf '%s\n' "${output}"

  {
    printf 'scenario,iters,elapsed_ms,throughput_mib_s,allocations,bytes_allocated\n'
    printf '%s\n' "${output}" | awk '/^(single_file|directory_recursive|archive_top_level),/'
  } >"${SCAN_METRICS_FILE}"
}

run_script_metrics() {
  local output
  output="$(cargo bench -p claw-scanner --bench script_analysis_metrics 2>&1)"
  printf '%s\n' "${output}"

  {
    printf 'scenario,iters,elapsed_ms,analysis_mode,string_literals,derived_literals,decoded_segments,module_specifiers,deobfuscation_markers,allocations,bytes_allocated\n'
    printf '%s\n' "${output}" | awk '/^javascript_/'
  } >"${SCRIPT_METRICS_FILE}"
}

require_metric() {
  local file="$1"
  local scenario="$2"
  local field="$3"
  local max="$4"
  local value
  value="$(
    awk -F',' -v scenario="${scenario}" -v field="${field}" '
      NR == 1 {
        for (i = 1; i <= NF; i++) {
          if ($i == field) {
            column = i
          }
        }
        next
      }
      $1 == scenario {
        print $column
        exit
      }
    ' "${file}"
  )"

  if [[ -z "${value}" ]]; then
    echo "Missing metric for scenario '${scenario}' field '${field}' in ${file}" >&2
    exit 1
  fi

  awk -v scenario="${scenario}" -v field="${field}" -v value="${value}" -v max="${max}" '
    BEGIN {
      if (value + 0 > max + 0) {
        printf("Budget exceeded: %s.%s=%s (max=%s)\n", scenario, field, value, max) > "/dev/stderr"
        exit 1
      }
    }
  '
}

run_scan_metrics
run_script_metrics

# End-to-end scan latency budgets (ms)
require_metric "${SCAN_METRICS_FILE}" "single_file" "elapsed_ms" "20"
require_metric "${SCAN_METRICS_FILE}" "directory_recursive" "elapsed_ms" "80"
require_metric "${SCAN_METRICS_FILE}" "archive_top_level" "elapsed_ms" "20"

# Archive-heavy allocation targets
require_metric "${SCAN_METRICS_FILE}" "archive_top_level" "allocations" "8000"
require_metric "${SCAN_METRICS_FILE}" "archive_top_level" "bytes_allocated" "10000000"

# Script-heavy allocation targets
require_metric "${SCRIPT_METRICS_FILE}" "javascript_obfuscated_ast" "allocations" "1300000"
require_metric "${SCRIPT_METRICS_FILE}" "javascript_obfuscated_ast" "bytes_allocated" "85000000"
require_metric "${SCRIPT_METRICS_FILE}" "javascript_invalid_fallback" "allocations" "500000"
require_metric "${SCRIPT_METRICS_FILE}" "javascript_invalid_fallback" "bytes_allocated" "40000000"

echo "Benchmark budgets are within configured thresholds."
echo "Captured metrics:"
echo "  ${SCAN_METRICS_FILE}"
echo "  ${SCRIPT_METRICS_FILE}"
