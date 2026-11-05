//! Operating-system entropy for the sealing and splitting APIs.
//!
//! The `rand_core` RNG traits cannot return errors, and panicking on RNG
//! failure is wrong for a library. [`Entropy`] records the first failure and
//! fills every later request with zeros. Its owner must call `finish` before
//! using any output the RNG produced.

use std::convert::Infallible;

use hpke::rand_core::{TryCryptoRng, TryRng};

/// A fallible byte source, such as the operating-system CSPRNG.
pub(crate) trait ByteSource: FnMut(&mut [u8]) -> Result<(), getrandom::Error> {}

impl<F> ByteSource for F where F: FnMut(&mut [u8]) -> Result<(), getrandom::Error> {}

/// A source backed by the operating-system CSPRNG.
pub(crate) type OsSource = fn(&mut [u8]) -> Result<(), getrandom::Error>;

/// An RNG over a fallible byte source that records the first failure.
pub(crate) struct Entropy<S> {
    source: S,
    failure: Option<getrandom::Error>,
}

/// Entropy drawn from the operating-system CSPRNG.
pub(crate) type OsEntropy = Entropy<OsSource>;

impl OsEntropy {
    /// Creates an RNG over the operating-system CSPRNG.
    pub(crate) fn os() -> Self {
        Self::new(getrandom::fill)
    }
}

impl<S> Entropy<S>
where
    S: ByteSource,
{
    /// Creates an RNG over `source`.
    pub(crate) fn new(source: S) -> Self {
        Self {
            source,
            failure: None,
        }
    }

    /// Returns the first recorded failure, if any.
    pub(crate) fn finish(self) -> Result<(), getrandom::Error> {
        self.failure.map_or(Ok(()), Err)
    }

    /// Runs `operation` with this RNG and discards its result if the source
    /// failed.
    ///
    /// Callers use this instead of repeating the "run, finish, map to the
    /// module's entropy error" sequence. The operation's own error is returned
    /// only when the entropy source did not fail.
    pub(crate) fn run<T, E>(
        mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, E>,
        on_failure: E,
    ) -> Result<T, E> {
        let result = operation(&mut self);
        self.finish().map_err(|_| on_failure)?;
        result
    }
}

impl<S> TryRng for Entropy<S>
where
    S: ByteSource,
{
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        if self.failure.is_none() {
            self.failure = (self.source)(dst).err();
        }
        if self.failure.is_some() {
            dst.fill(0);
        }
        Ok(())
    }
}

impl<S> TryCryptoRng for Entropy<S> where S: ByteSource {}

/// A source that always fails, for exercising the error paths.
#[cfg(test)]
pub(crate) fn unavailable(_dst: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(test)]
mod tests {
    use hpke::rand_core::{CryptoRng, Rng};

    use super::*;

    #[test]
    fn failure_is_reported_and_later_output_is_zeroed() {
        let mut calls = 0;
        let mut entropy = Entropy::new(|dst: &mut [u8]| {
            calls += 1;
            if calls == 1 {
                dst.fill(0xAA);
                Ok(())
            } else {
                Err(getrandom::Error::UNSUPPORTED)
            }
        });

        let mut first = [0u8; 4];
        entropy.fill_bytes(&mut first);
        assert_eq!(first, [0xAA; 4]);

        let mut second = [0u8; 4];
        entropy.fill_bytes(&mut second);
        assert_eq!(second, [0u8; 4]);

        let mut third = [0u8; 4];
        entropy.fill_bytes(&mut third);
        assert_eq!(third, [0u8; 4]);

        let result = entropy.finish();
        assert!(result.is_err());
        assert_eq!(calls, 2, "a failed source is never called again");
    }

    #[test]
    fn partial_output_from_a_failed_source_is_zeroed() {
        let mut entropy = Entropy::new(|dst: &mut [u8]| {
            dst.fill(0xAA);
            Err(getrandom::Error::UNSUPPORTED)
        });

        let mut bytes = [0u8; 4];
        entropy.fill_bytes(&mut bytes);

        assert_eq!(bytes, [0u8; 4]);
        assert!(entropy.finish().is_err());
    }

    #[test]
    fn success_reports_no_failure() {
        let mut entropy = Entropy::new(|dst: &mut [u8]| {
            dst.fill(0x11);
            Ok(())
        });
        let mut bytes = [0u8; 8];
        entropy.fill_bytes(&mut bytes);

        assert_eq!(bytes, [0x11; 8]);
        assert!(entropy.finish().is_ok());
    }

    fn assert_crypto_rng<T: CryptoRng>(_: &T) {}

    #[test]
    fn is_a_crypto_rng() {
        assert_crypto_rng(&OsEntropy::os());
    }
}
