//! Castle session cadence and jitter.
//!
//! A session plan fixes the number of citem writes and blob-upload requests
//! before any network I/O. Real writes consume their padded chunk count times
//! the fixed MIME-attempt count. The remaining budget is filled by no-op
//! rewrites of existing objects, so a PDS cannot change the request count by
//! returning a non-generic MIME type early.

use std::collections::BTreeSet;

use crate::castle::CastleError;
use crate::container::{MAX_CHUNKS, padded_chunk_count};

/// Maximum jitter delay in milliseconds.
pub const MAX_JITTER_MS: u64 = 60_000;

/// Inclusive jitter bounds for the delay between session operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct JitterPolicy {
    min_ms: u64,
    max_ms: u64,
}

impl JitterPolicy {
    /// Creates a jitter policy with inclusive bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidCadence`] when `min_ms > max_ms` or the
    /// maximum exceeds [`MAX_JITTER_MS`].
    pub fn new(min_ms: u64, max_ms: u64) -> Result<Self, CastleError> {
        if min_ms > max_ms || max_ms > MAX_JITTER_MS {
            return Err(CastleError::InvalidCadence);
        }
        Ok(Self { min_ms, max_ms })
    }

    /// Returns the minimum delay in milliseconds.
    #[must_use]
    pub const fn min_ms(&self) -> u64 {
        self.min_ms
    }

    /// Returns the maximum delay in milliseconds.
    #[must_use]
    pub const fn max_ms(&self) -> u64 {
        self.max_ms
    }

    /// Samples an inclusive delay from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Entropy`] when the OS CSPRNG fails.
    pub fn sample(&self) -> Result<u64, CastleError> {
        let span = self.span();
        if span == 1 {
            return Ok(self.min_ms);
        }
        let zone = u64::MAX - (u64::MAX % span);
        loop {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).map_err(|_| CastleError::Entropy)?;
            let value = u64::from_le_bytes(bytes);
            if value < zone {
                return Ok(self.min_ms + value % span);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn sample_with_rng(&self, rng: &mut impl hpke::rand_core::Rng) -> u64 {
        let span = self.span();
        if span == 1 {
            return self.min_ms;
        }
        let zone = u64::MAX - (u64::MAX % span);
        loop {
            let mut bytes = [0u8; 8];
            rng.fill_bytes(&mut bytes);
            let value = u64::from_le_bytes(bytes);
            if value < zone {
                return self.min_ms + value % span;
            }
        }
    }

    fn span(&self) -> u64 {
        self.max_ms - self.min_ms + 1
    }
}

/// Fixed Castle session cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CastleCadence {
    upload_chunks_per_session: u16,
    records_per_session: u8,
    mime_attempts_per_object: u8,
    jitter: JitterPolicy,
}

impl CastleCadence {
    /// Creates a validated cadence.
    ///
    /// `upload_chunks_per_session` counts actual `upload_blob` calls.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidCadence`] unless the upload budget is
    /// `1..=192`, the record count is `1..=64`, the attempt count is `1..=3`,
    /// the budget is divisible by the attempt count, the resulting slot count
    /// is `1..=64`, and the record count does not exceed it.
    pub fn new(
        upload_chunks_per_session: u16,
        records_per_session: u8,
        mime_attempts_per_object: u8,
        jitter: JitterPolicy,
    ) -> Result<Self, CastleError> {
        if upload_chunks_per_session == 0
            || upload_chunks_per_session > 192
            || records_per_session == 0
            || records_per_session > 64
            || !(1..=3).contains(&mime_attempts_per_object)
            || !upload_chunks_per_session.is_multiple_of(u16::from(mime_attempts_per_object))
        {
            return Err(CastleError::InvalidCadence);
        }
        let slots = upload_chunks_per_session / u16::from(mime_attempts_per_object);
        if slots == 0
            || u32::from(slots) > MAX_CHUNKS
            || u32::from(records_per_session) > u32::from(slots)
        {
            return Err(CastleError::InvalidCadence);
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

    /// Returns the fixed successful citem-write count.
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
    /// `real` holds the padded chunk count of each real write. `existing` holds
    /// the padded chunk count of each object eligible for a no-op rewrite. Each
    /// cost must be a power of two in `1..=64`. No-op costs may be reused.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidCadence`] for a bad cost and
    /// [`CastleError::CadenceUnsatisfiable`] when the fixed budget cannot be
    /// reached with the requested real and no-op writes.
    pub fn plan_session(&self, real: &[u32], existing: &[u32]) -> Result<SessionPlan, CastleError> {
        if real.len() > usize::from(self.records_per_session) {
            return Err(CastleError::CadenceUnsatisfiable);
        }
        validate_costs(real)?;
        validate_costs(existing)?;
        let real_slots: u32 = real.iter().sum();
        let slots =
            u32::from(self.upload_chunks_per_session) / u32::from(self.mime_attempts_per_object);
        if real_slots > slots {
            return Err(CastleError::CadenceUnsatisfiable);
        }
        let no_op_count = usize::from(self.records_per_session) - real.len();
        let remaining = slots - real_slots;
        if no_op_count == 0 {
            if remaining != 0 {
                return Err(CastleError::CadenceUnsatisfiable);
            }
            return Ok(SessionPlan::new(self, real.to_vec(), Vec::new()));
        }
        if remaining < u32::try_from(no_op_count).map_err(|_| CastleError::CadenceUnsatisfiable)?
            || existing.is_empty()
        {
            return Err(CastleError::CadenceUnsatisfiable);
        }

        let costs: BTreeSet<u32> = existing.iter().copied().collect();
        let remaining =
            usize::try_from(remaining).map_err(|_| CastleError::CadenceUnsatisfiable)?;
        let mut reachable = vec![vec![false; remaining + 1]; no_op_count + 1];
        reachable[0][0] = true;
        for count in 1..=no_op_count {
            for sum in 0..=remaining {
                reachable[count][sum] = costs.iter().any(|cost| {
                    let cost = usize::try_from(*cost).unwrap_or(usize::MAX);
                    cost <= sum && reachable[count - 1][sum - cost]
                });
            }
        }
        if !reachable[no_op_count][remaining] {
            return Err(CastleError::CadenceUnsatisfiable);
        }

        let mut no_ops = Vec::with_capacity(no_op_count);
        let mut sum = remaining;
        for count in (1..=no_op_count).rev() {
            for cost in &costs {
                let cost_usize = usize::try_from(*cost).unwrap_or(usize::MAX);
                if cost_usize <= sum && reachable[count - 1][sum - cost_usize] {
                    no_ops.push(*cost);
                    sum -= cost_usize;
                    break;
                }
            }
        }
        no_ops.reverse();
        Ok(SessionPlan::new(self, real.to_vec(), no_ops))
    }
}

fn validate_costs(costs: &[u32]) -> Result<(), CastleError> {
    for cost in costs {
        if padded_chunk_count(*cost).ok() != Some(*cost) {
            return Err(CastleError::InvalidCadence);
        }
    }
    Ok(())
}

/// A fixed plan for one successful Castle session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPlan {
    upload_chunks_per_session: u16,
    records_per_session: u8,
    mime_attempts_per_object: u8,
    real: Vec<u32>,
    no_ops: Vec<u32>,
}

impl SessionPlan {
    fn new(cadence: &CastleCadence, real: Vec<u32>, no_ops: Vec<u32>) -> Self {
        Self {
            upload_chunks_per_session: cadence.upload_chunks_per_session,
            records_per_session: cadence.records_per_session,
            mime_attempts_per_object: cadence.mime_attempts_per_object,
            real,
            no_ops,
        }
    }

    /// Returns the padded chunk counts of the real writes.
    #[must_use]
    pub fn real(&self) -> &[u32] {
        &self.real
    }

    /// Returns the padded chunk counts of the no-op rewrites.
    #[must_use]
    pub fn no_ops(&self) -> &[u32] {
        &self.no_ops
    }

    /// Returns the total citem-write count.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.real.len() + self.no_ops.len()
    }

    /// Returns the planned upload-request count.
    #[must_use]
    pub fn upload_count(&self) -> u32 {
        (self.real.iter().sum::<u32>() + self.no_ops.iter().sum::<u32>())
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
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    fn cadence(upload: u16, records: u8, attempts: u8) -> CastleCadence {
        CastleCadence::new(upload, records, attempts, JitterPolicy::default()).expect("cadence")
    }

    #[test]
    fn cadence_rejects_impossible_counts() {
        assert!(CastleCadence::new(0, 1, 1, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(193, 1, 1, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(2, 0, 1, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(64, 65, 1, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(2, 1, 4, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(3, 1, 2, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(2, 2, 2, JitterPolicy::default()).is_err());
        assert!(CastleCadence::new(130, 65, 2, JitterPolicy::default()).is_err());
    }

    #[test]
    fn plan_fills_the_budget_with_real_and_no_op_writes() {
        let cadence = cadence(10, 3, 2);
        let plan = cadence.plan_session(&[1, 2], &[2]).expect("plan");
        assert_eq!(plan.real(), &[1, 2]);
        assert_eq!(plan.no_ops(), &[2]);
        assert_eq!(plan.record_count(), 3);
        assert_eq!(plan.upload_count(), 10);
        assert_eq!(plan.upload_budget(), 10);
        assert_eq!(plan.record_budget(), 3);
    }

    #[test]
    fn plan_accepts_a_real_only_session() {
        let cadence = cadence(2, 2, 1);
        let plan = cadence.plan_session(&[1, 1], &[]).expect("plan");
        assert!(plan.no_ops().is_empty());
        assert_eq!(plan.upload_count(), 2);
    }

    #[test]
    fn plan_rejects_unsatisfiable_budgets() {
        let cadence = cadence(2, 2, 1);
        assert!(matches!(
            cadence.plan_session(&[1], &[64]),
            Err(CastleError::CadenceUnsatisfiable)
        ));
        assert!(matches!(
            cadence.plan_session(&[1, 1, 1], &[]),
            Err(CastleError::CadenceUnsatisfiable)
        ));
        assert!(matches!(
            cadence.plan_session(&[4], &[]),
            Err(CastleError::CadenceUnsatisfiable)
        ));
        assert!(matches!(
            cadence.plan_session(&[1], &[]),
            Err(CastleError::CadenceUnsatisfiable)
        ));
    }

    #[test]
    fn plan_rejects_non_bucket_costs() {
        let cadence = cadence(2, 1, 1);
        assert!(matches!(
            cadence.plan_session(&[3], &[]),
            Err(CastleError::InvalidCadence)
        ));
        assert!(matches!(
            cadence.plan_session(&[1], &[3]),
            Err(CastleError::InvalidCadence)
        ));
    }

    #[test]
    fn jitter_stays_inside_the_inclusive_bounds() {
        let policy = JitterPolicy::new(10, 20).expect("jitter");
        assert_eq!(policy.min_ms(), 10);
        assert_eq!(policy.max_ms(), 20);
        let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
        for _ in 0..256 {
            let sample = policy.sample_with_rng(&mut rng);
            assert!((10..=20).contains(&sample));
        }
        assert!(JitterPolicy::new(21, 20).is_err());
        assert!(JitterPolicy::new(0, MAX_JITTER_MS + 1).is_err());
        let fixed = JitterPolicy::new(7, 7).expect("fixed");
        assert_eq!(fixed.sample().expect("sample"), 7);
    }
}
