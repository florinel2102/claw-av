// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::config::AppConfig,
    domain::{
        AnalysisTarget, ArchiveMetadata, ElfMetadata, FileContext, MachoMetadata, PeMetadata,
        ScriptKind,
    },
    infra::{ioc_loader::IocDatabase, yara::YaraEngine},
};

pub(crate) struct DetectionContext<'a> {
    pub config: &'a AppConfig,
    pub file: &'a FileContext,
    pub file_bytes: Option<&'a [u8]>,
    pub sha256: &'a str,
    pub analysis_target: AnalysisTarget,
    pub archive_metadata: Option<&'a ArchiveMetadata>,
    pub ioc_database: Option<&'a IocDatabase>,
    pub elf_metadata: Option<&'a ElfMetadata>,
    pub macho_metadata: Option<&'a MachoMetadata>,
    pub pe_metadata: Option<&'a PeMetadata>,
    pub script_kind: Option<ScriptKind>,
    pub script_text: Option<&'a str>,
    pub yara_engine: Option<&'a YaraEngine>,
}
