//! Per-validation record, byte and work budgets.
//!
//! Every charge is applied *before* the corresponding expensive operation:
//! record and byte budgets before canonicalization, and work units before each
//! signature verification, DNSKEY candidate trial or NSEC3 digest. A charge
//! that would exceed a limit returns [`BudgetError::Exceeded`], which maps to a
//! deterministic `Indeterminate`/`BudgetExceeded` result. No budget is ever
//! ignored.

use crate::dnssec::config::DnssecConfig;

use super::{ValidationReason, ValidationResult, ValidationState};

/// Charged work units for one NSEC3 digest invocation.
pub(crate) const NSEC3_DIGEST_COST: usize = 1;

/// Tracks the finite per-validation budgets.
pub(super) struct Budget {
    records: usize,
    bytes: usize,
    work: usize,
    max_records: usize,
    max_bytes: usize,
    max_work: usize,
}

/// Why a budget check failed.
pub(super) enum BudgetError {
    /// The record, byte or work budget was exceeded.
    Exceeded,
}

impl From<BudgetError> for ValidationResult {
    fn from(_: BudgetError) -> Self {
        ValidationResult::new(
            ValidationState::Indeterminate,
            ValidationReason::BudgetExceeded,
        )
    }
}

impl Budget {
    /// Creates a budget from the configured per-validation limits.
    pub(super) fn new(config: &DnssecConfig) -> Self {
        Self {
            records: 0,
            bytes: 0,
            work: 0,
            max_records: config.max_records,
            max_bytes: config.max_bytes,
            max_work: config.max_work_units,
        }
    }

    /// Charges `count` DNSSEC records before they are examined.
    pub(super) fn charge_records(&mut self, count: usize) -> Result<(), BudgetError> {
        self.records = self.records.saturating_add(count);
        if self.records > self.max_records {
            return Err(BudgetError::Exceeded);
        }
        Ok(())
    }

    /// Charges canonical DNSSEC bytes before canonicalization work.
    pub(super) fn charge_bytes(&mut self, bytes: usize) -> Result<(), BudgetError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > self.max_bytes {
            return Err(BudgetError::Exceeded);
        }
        Ok(())
    }

    /// Charges `units` work before a verifier or digest call.
    pub(super) fn charge_work(&mut self, units: usize) -> Result<(), BudgetError> {
        self.work = self.work.saturating_add(units);
        if self.work > self.max_work {
            return Err(BudgetError::Exceeded);
        }
        Ok(())
    }
}

/// Wire size (RDLENGTH) of a record's RDATA, or `0` if it cannot be encoded.
pub(super) fn rdata_len(rr: &crate::ResourceRecord) -> usize {
    let mut scratch = Vec::new();
    match rr.rdata.encode(&mut scratch) {
        Ok(()) => scratch.len(),
        Err(_) => 0,
    }
}
