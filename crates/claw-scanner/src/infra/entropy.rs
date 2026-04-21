// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
pub(crate) fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut frequencies = [0_usize; 256];
    for byte in bytes {
        frequencies[*byte as usize] += 1;
    }

    let length = bytes.len() as f64;
    let mut entropy = 0.0;

    for frequency in frequencies {
        if frequency == 0 {
            continue;
        }

        let probability = frequency as f64 / length;
        entropy -= probability * probability.log2();
    }

    entropy
}
