// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    detectors::{DetectionContext, Detector},
    domain::{DetectionFamily, Evidence, Finding, FindingAttribution, Severity},
};

pub(crate) struct PeHeadersDetector;

impl Detector for PeHeadersDetector {
    fn id(&self) -> &'static str {
        "pe.headers"
    }

    fn attribution(&self) -> FindingAttribution {
        FindingAttribution::heuristic(Some(DetectionFamily::PortableExecutable))
    }

    fn scan(&self, context: &DetectionContext<'_>) -> Result<Vec<Finding>> {
        let Some(metadata) = context.pe_metadata else {
            return Ok(Vec::new());
        };

        let sections = if metadata.sections.is_empty() {
            String::from("none")
        } else {
            metadata
                .sections
                .iter()
                .map(|section| section.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let imports = if metadata.imports.is_empty() {
            String::from("none")
        } else {
            metadata
                .imports
                .iter()
                .map(|import| format!("{}!{}", import.library, import.name))
                .take(4)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let version_info_summary = match metadata.version_info.as_ref() {
            Some(version_info) => summarize_version_info(version_info),
            None => String::from("none"),
        };
        let resource_types = summarize_resource_types(&metadata.resources);
        let resource_summary = if metadata.resources.is_empty() {
            String::from("none")
        } else {
            resource_types.clone()
        };

        Ok(vec![Finding::new(
            "pe_headers_parsed",
            "PE headers parsed",
            Severity::Info,
            self.id(),
            format!(
                "Detected {} {} binary. Entry point: 0x{:08x}. Timestamp: 0x{:08x}. Sections ({}): {}. Imports ({}): {}. Resources ({}): {}. Version info: {}.",
                metadata.format,
                metadata.architecture,
                metadata.entry_point,
                metadata.timestamp,
                metadata.sections.len(),
                sections,
                metadata.imports.len(),
                imports,
                metadata.resources.len(),
                resource_summary,
                version_info_summary
            ),
            0,
        )
        .with_evidence(vec![
            Evidence::heuristic("Parsed PE metadata and extracted section/import information")
                .with_detail("format", &metadata.format)
                .with_detail("source", metadata.source.label())
                .with_detail("architecture", &metadata.architecture)
                .with_detail("entry_point", format!("0x{:08x}", metadata.entry_point))
                .with_detail("timestamp", format!("0x{:08x}", metadata.timestamp))
                .with_detail("has_resources", metadata.has_resources.to_string())
                .with_detail(
                    "has_version_info",
                    metadata.version_info.is_some().to_string(),
                )
                .with_detail("resource_count", metadata.resources.len().to_string())
                .with_detail("resource_types", resource_types)
                .with_detail("section_count", metadata.sections.len().to_string())
                .with_detail("import_count", metadata.imports.len().to_string()),
        ])])
    }
}

fn summarize_version_info(version_info: &crate::domain::PeVersionInfo) -> String {
    let mut parts = Vec::new();

    if let Some(file_version) = version_info.file_version.as_deref() {
        parts.push(format!("FileVersion {file_version}"));
    }
    if let Some(product_name) = version_info.product_name.as_deref() {
        parts.push(format!("ProductName {product_name}"));
    }
    if let Some(company_name) = version_info.company_name.as_deref() {
        parts.push(format!("CompanyName {company_name}"));
    }

    if parts.is_empty() {
        String::from("present but no summary fields were extracted")
    } else {
        parts.join(", ")
    }
}

fn summarize_resource_types(resources: &[crate::domain::PeResource]) -> String {
    if resources.is_empty() {
        return String::from("none");
    }

    let mut counts: Vec<(String, usize)> = Vec::new();

    for resource in resources {
        if let Some((_, count)) = counts
            .iter_mut()
            .find(|(resource_type, _)| resource_type == &resource.type_name)
        {
            *count += 1;
        } else {
            counts.push((resource.type_name.clone(), 1));
        }
    }

    counts
        .into_iter()
        .map(|(resource_type, count)| {
            if count == 1 {
                resource_type
            } else {
                format!("{resource_type} x{count}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}
