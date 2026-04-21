// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

impl PeSection {
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size;
        if span == 0 {
            return false;
        }
        let start = self.virtual_address;
        let Some(end) = start.checked_add(span) else {
            return false;
        };

        (start..end).contains(&rva)
    }

    pub fn is_readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    pub fn permissions_label(&self) -> String {
        let read = if self.is_readable() { 'R' } else { '-' };
        let write = if self.is_writable() { 'W' } else { '-' };
        let execute = if self.is_executable() { 'X' } else { '-' };

        format!("{read}{write}{execute}")
    }
}

#[cfg(test)]
mod tests {
    use super::PeSection;

    #[test]
    fn prefers_virtual_size_for_rva_containment() {
        let section = PeSection {
            name: ".text".into(),
            virtual_size: 0x100,
            virtual_address: 0x1000,
            raw_size: 0x300,
            raw_offset: 0,
            characteristics: 0,
        };

        assert!(section.contains_rva(0x10ff));
        assert!(!section.contains_rva(0x1100));
        assert!(!section.contains_rva(0x1200));
    }

    #[test]
    fn zero_virtual_size_does_not_claim_rvas() {
        let section = PeSection {
            name: ".text".into(),
            virtual_size: 0,
            virtual_address: 0x1000,
            raw_size: 0x200,
            raw_offset: 0,
            characteristics: 0,
        };

        assert!(!section.contains_rva(0x1000));
        assert!(!section.contains_rva(0x1200));
    }
}
