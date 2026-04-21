// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElfSegment {
    pub segment_type: String,
    pub file_offset: u64,
    pub file_size: u64,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub flags: u32,
}

impl ElfSegment {
    #[allow(dead_code)]
    pub fn contains_virtual_address(&self, address: u64) -> bool {
        let span = self.virtual_size;
        if span == 0 {
            return false;
        }
        let start = self.virtual_address;
        let end = start.saturating_add(span);

        address >= start && address < end
    }

    pub fn is_readable(&self) -> bool {
        self.flags & 0x4 != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & 0x2 != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & 0x1 != 0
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
    use super::ElfSegment;

    #[test]
    fn prefers_virtual_size_for_virtual_address_containment() {
        let segment = ElfSegment {
            segment_type: "PT_LOAD".into(),
            file_offset: 0,
            file_size: 0x300,
            virtual_address: 0x1000,
            virtual_size: 0x100,
            flags: 0,
        };

        assert!(segment.contains_virtual_address(0x10ff));
        assert!(!segment.contains_virtual_address(0x1100));
        assert!(!segment.contains_virtual_address(0x1200));
    }

    #[test]
    fn zero_virtual_size_does_not_claim_virtual_addresses() {
        let segment = ElfSegment {
            segment_type: "PT_LOAD".into(),
            file_offset: 0,
            file_size: 0x200,
            virtual_address: 0x1000,
            virtual_size: 0,
            flags: 0,
        };

        assert!(!segment.contains_virtual_address(0x1000));
        assert!(!segment.contains_virtual_address(0x1200));
    }
}
