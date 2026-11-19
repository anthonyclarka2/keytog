//! Keep session cadence and jitter.
//!
//! A session plan fixes the number of item writes, the mandatory trailing index
//! write, and the number of blob-upload requests before any I/O. Real writes
//! consume their padded chunk count times the fixed MIME-attempt count. The
//! remaining budget is filled by no-op rewrites of existing objects, and one
//! record slot plus the index upload cost is always reserved for the trailing
//! `keepIndex` CAS write.

use crate::castle::JitterPolicy;
use crate::container::{MAX_CHUNKS, padded_chunk_count};
use crate::keep::KeepError;

/// Fixed Keep session cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepCadence {
    upload_chunks_per_session: u16,
    records_per_session: u8,
    mime_attempts_per_object: u8,
    jitter: JitterPolicy,
}

impl KeepCadence {
    /// Creates a validated cadence.
    ///
    /// `upload_chunks_per_session` counts actual `upload_blob` calls.
    /// `records_per_session` counts item writes plus the one mandatory trailing
    /// index write.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCadence`] unless the upload budget is
    /// `1..=192`, the record count is `1..=64`, the attempt count is `1..=3`,
    /// the budget is divisible by the attempt count, the resulting slot count
    /// is `1..=64`, and the record count fits within it.
    pub fn new(
        upload_chunks_per_session: u16,
        records_per_session: u8,
        mime_attempts_per_object: u8,
        jitter: JitterPolicy,
    ) -> Result<Self, KeepError> {
        if upload_chunks_per_session == 0
            || upload_chunks_per_session > 192
            || records_per_session == 0
            || records_per_session > 64
            || !(1..=3).contains(&mime_attempts_per_object)
            || !upload_chunks_per_session.is_multiple_of(u16::from(mime_attempts_per_object))
        {
            return Err(KeepError::InvalidCadence);
        }
        let slots = upload_chunks_per_session / u16::from(mime_attempts_per_object);
        if slots == 0
            || u32::from(slots) > MAX_CHUNKS
            || u32::from(records_per_session) > u32::from(slots)
        {
            return Err(KeepError::InvalidCadence);
        }
        Ok(Self {
            upload_chunks_per_session,
            records_per_session,
            mime_attempts_per_object,
            jitter,
        })
    }

    /// Returns the fixed upload-request budget.
    #[must_use]
    pub const fn upload_chunks_per_session(&self) -> u16 {
        self.upload_chunks_per_session
    }

    /// Returns the fixed successful record-write count, including the trailing
    /// index.
    #[must_use]
    pub const fn records_per_session(&self) -> u8 {
        self.records_per_session
    }

    /// Returns the fixed MIME-attempt count per object.
    #[must_use]
    pub const fn mime_attempts_per_object(&self) -> u8 {
        self.mime_attempts_per_object
    }

    /// Returns the jitter policy.
    #[must_use]
    pub const fn jitter(&self) -> &JitterPolicy {
        &self.jitter
    }

    /// Plans exactly `records_per_session` writes and the full upload budget.
    ///
    /// `real_items` holds the padded chunk count of each real item write.
    /// `existing_items` holds the padded chunk count of each object supplied for
    /// a no-op rewrite; each supplied object fills one slot and is used once.
    /// Each item cost must be a power of two in `1..=64`. `index_chunks` is the
    /// padded chunk count of the trailing index object.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCadence`] for a bad cost and
    /// [`KeepError::CadenceUnsatisfiable`] when the fixed budget cannot be
    /// reached with the requested real and no-op writes plus the trailing index.
    pub fn plan_session(
        &self,
        real_items: &[u32],
        existing_items: &[u32],
        index_chunks: u32,
    ) -> Result<KeepSessionPlan, KeepError> {
        if real_items.len() + 1 > usize::from(self.records_per_session) {
            return Err(KeepError::CadenceUnsatisfiable);
        }
        validate_costs(real_items)?;
        validate_costs(existing_items)?;
        if padded_chunk_count(index_chunks).ok() != Some(index_chunks) {
            return Err(KeepError::InvalidCadence);
        }
        let slots =
            u32::from(self.upload_chunks_per_session) / u32::from(self.mime_attempts_per_object);
        let real_slots: u32 = real_items.iter().sum();
        if real_slots.saturating_add(index_chunks) > slots {
            return Err(KeepError::CadenceUnsatisfiable);
        }
        let no_op_count = usize::from(self.records_per_session) - 1 - real_items.len();
        let remaining = slots - real_slots - index_chunks;
        if no_op_count == 0 {
            if remaining != 0 || !existing_items.is_empty() {
                return Err(KeepError::CadenceUnsatisfiable);
            }
            return Ok(KeepSessionPlan::new(
                self,
                real_items.to_vec(),
                Vec::new(),
                index_chunks,
            ));
        }
        // The executor consumes exactly one supplied object per no-op slot and
        // each rewrite changes the record CID. Availability is therefore a
        // multiset: one object cannot fill several slots.
        if existing_items.len() != no_op_count {
            return Err(KeepError::CadenceUnsatisfiable);
        }
        let required = u32::try_from(no_op_count).map_err(|_| KeepError::CadenceUnsatisfiable)?;
        if remaining < required {
            return Err(KeepError::CadenceUnsatisfiable);
        }
        let allocated: u32 = existing_items.iter().sum();
        if allocated != remaining {
            return Err(KeepError::CadenceUnsatisfiable);
        }
        Ok(KeepSessionPlan::new(
            self,
            real_items.to_vec(),
            existing_items.to_vec(),
            index_chunks,
        ))
    }
}

fn validate_costs(costs: &[u32]) -> Result<(), KeepError> {
    for cost in costs {
        if padded_chunk_count(*cost).ok() != Some(*cost) {
            return Err(KeepError::InvalidCadence);
        }
    }
    Ok(())
}

/// A fixed plan for one successful Keep session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepSessionPlan {
    upload_chunks_per_session: u16,
    records_per_session: u8,
    mime_attempts_per_object: u8,
    real: Vec<u32>,
    no_ops: Vec<u32>,
    index_chunks: u32,
}

impl KeepSessionPlan {
    fn new(cadence: &KeepCadence, real: Vec<u32>, no_ops: Vec<u32>, index_chunks: u32) -> Self {
        Self {
            upload_chunks_per_session: cadence.upload_chunks_per_session,
            records_per_session: cadence.records_per_session,
            mime_attempts_per_object: cadence.mime_attempts_per_object,
            real,
            no_ops,
            index_chunks,
        }
    }

    /// Returns the padded chunk counts of the real item writes.
    #[must_use]
    pub fn real(&self) -> &[u32] {
        &self.real
    }

    /// Returns the padded chunk counts of the no-op item rewrites.
    #[must_use]
    pub fn no_ops(&self) -> &[u32] {
        &self.no_ops
    }

    /// Returns the padded chunk count of the trailing index object.
    #[must_use]
    pub const fn index_chunks(&self) -> u32 {
        self.index_chunks
    }

    /// Returns the total record-write count, including the trailing index.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.real.len() + self.no_ops.len() + 1
    }

    /// Returns the planned upload-request count.
    #[must_use]
    pub fn upload_count(&self) -> u32 {
        (self.real.iter().sum::<u32>() + self.no_ops.iter().sum::<u32>() + self.index_chunks)
            * u32::from(self.mime_attempts_per_object)
    }

    /// Returns the configured upload budget.
    #[must_use]
    pub const fn upload_budget(&self) -> u16 {
        self.upload_chunks_per_session
    }

    /// Returns the configured record count.
    #[must_use]
    pub const fn record_budget(&self) -> u8 {
        self.records_per_session
    }

    /// Returns the fixed MIME-attempt count.
    #[must_use]
    pub const fn mime_attempts_per_object(&self) -> u8 {
        self.mime_attempts_per_object
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cadence(upload: u16, records: u8, attempts: u8) -> KeepCadence {
        KeepCadence::new(upload, records, attempts, JitterPolicy::default()).expect("cadence")
    }

    #[test]
    fn cadence_rejects_impossible_counts() {
        for (upload, records, attempts) in [
            (0u16, 1u8, 1u8),
            (193, 1, 1),
            (3, 0, 1),
            (64, 1, 4),
            (3, 2, 2),
            // More records than logical slots: 2 uploads at one attempt is 2
            // slots but three records.
            (2, 3, 1),
        ] {
            assert!(
                KeepCadence::new(upload, records, attempts, JitterPolicy::default()).is_err(),
                "accepted {upload}/{records}/{attempts}"
            );
        }
    }

    #[test]
    fn plan_reserves_one_record_and_the_index_upload() {
        // Four logical slots, three attempts: 12 uploads.
        let planned = cadence(12, 3, 3);
        // Two real items (1 + 2 chunks), index 1 chunk, one no-op of 0? No: one
        // no-op must consume the remaining slot.
        let plan = planned.plan_session(&[1, 2], &[], 1).expect("plan");
        assert_eq!(plan.real(), &[1, 2]);
        assert_eq!(plan.no_ops().len(), 0);
        assert_eq!(plan.record_count(), 3);
        assert_eq!(plan.upload_count(), 12);
        assert_eq!(plan.index_chunks(), 1);

        // Two real items, one no-op, index: 1 + 1 + 1 + 1.
        let plan = cadence(12, 4, 3)
            .plan_session(&[1, 1], &[1], 1)
            .expect("plan");
        assert_eq!(plan.record_count(), 4);
        assert_eq!(plan.upload_count(), 12);
        assert_eq!(plan.no_ops(), &[1]);
    }

    #[test]
    fn one_object_cannot_fill_several_no_op_slots() {
        // Three no-op slots need three supplied objects; the executor rewrites
        // each object once, so one object cannot fill all three.
        assert!(matches!(
            cadence(12, 4, 3).plan_session(&[], &[1], 1),
            Err(KeepError::CadenceUnsatisfiable)
        ));
        let plan = cadence(12, 4, 3)
            .plan_session(&[], &[1, 1, 1], 1)
            .expect("plan");
        assert_eq!(plan.no_ops(), &[1, 1, 1]);
    }

    #[test]
    fn index_only_session_is_planned() {
        // One record (the trailing index) and one chunk.
        let planned = cadence(3, 1, 3);
        let plan = planned.plan_session(&[], &[], 1).expect("plan");
        assert!(plan.real().is_empty());
        assert!(plan.no_ops().is_empty());
        assert_eq!(plan.record_count(), 1);
        assert_eq!(plan.upload_count(), 3);
    }

    #[test]
    fn unsatisfiable_budgets_fail() {
        let planned = cadence(9, 2, 3); // 3 slots
        // Two real items already fill the record budget with the index.
        assert!(planned.plan_session(&[1, 1], &[1], 1).is_err());
        // Index alone exceeds the slot budget.
        assert!(planned.plan_session(&[], &[], 4).is_err());
        // A no-op is required to fill the remaining slot but none is provided.
        assert!(planned.plan_session(&[1], &[], 1).is_err());
        // Non-power-of-two costs are rejected.
        assert!(matches!(
            planned.plan_session(&[3], &[1], 1),
            Err(KeepError::InvalidCadence)
        ));
    }
}
