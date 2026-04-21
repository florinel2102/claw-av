// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use claw_app::api::SignatureImportResult;

pub(crate) fn render_signature_import_result(result: &SignatureImportResult) -> String {
    format!(
        "Claw Signatures Import\n======================\nSource: {}\nImported SHA-256: {}\nReplaced existing SHA-256: {}",
        result.source_path, result.imported_sha256_count, result.replaced_sha256_count
    )
}
