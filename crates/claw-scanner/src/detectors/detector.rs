// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    Result,
    domain::{Finding, FindingAttribution},
};

use super::context::DetectionContext;

pub(crate) trait Detector {
    fn id(&self) -> &'static str;
    fn attribution(&self) -> FindingAttribution;
    fn scan(&self, ctx: &DetectionContext<'_>) -> Result<Vec<Finding>>;
}
