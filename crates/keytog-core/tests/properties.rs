//! Property tests for the chunk math and the ATProto data model.

use keytog_core::container::{
    CHUNK_PLAINTEXT_LEN, FIRST_CHUNK_PAYLOAD_LEN, MAX_CHUNKS, MAX_PLAINTEXT_LEN,
    chunk_count_for_len, padded_chunk_count,
};
use keytog_core::datamodel::{DataModelError, drisl_bytes};
use proptest::prelude::*;

proptest! {
    #[test]
    fn chunk_count_covers_every_supported_length(len in 0u64..=MAX_PLAINTEXT_LEN) {
        let true_chunks = chunk_count_for_len(len).expect("length is in range");
        let padded = padded_chunk_count(true_chunks).expect("count is valid");

        prop_assert!(true_chunks >= 1);
        prop_assert!(true_chunks <= padded);
        prop_assert!(padded.is_power_of_two());
        prop_assert!(padded <= MAX_CHUNKS);

        let capacity = FIRST_CHUNK_PAYLOAD_LEN as u64
            + (u64::from(true_chunks) - 1) * CHUNK_PLAINTEXT_LEN as u64;
        prop_assert!(capacity >= len);
        if true_chunks > 1 {
            let previous = FIRST_CHUNK_PAYLOAD_LEN as u64
                + (u64::from(true_chunks) - 2) * CHUNK_PLAINTEXT_LEN as u64;
            prop_assert!(previous < len);
        }
    }

    #[test]
    fn safe_integers_encode_deterministically(value in i64::from(i32::MIN)..=i64::from(i32::MAX)) {
        let record = serde_json::json!({ "v": value });
        let first = drisl_bytes(&record).expect("encodes");
        let second = drisl_bytes(&record).expect("encodes");
        prop_assert_eq!(first, second);
    }

    #[test]
    fn integers_above_the_safe_range_are_rejected(value in 9_007_199_254_740_992u64..=u64::MAX) {
        let record = serde_json::json!({ "v": value });
        prop_assert!(matches!(
            drisl_bytes(&record),
            Err(DataModelError::IntegerOutOfRange)
        ));
    }

    #[test]
    fn negative_integers_below_the_safe_range_are_rejected(value in i64::MIN..=-9_007_199_254_740_992i64) {
        let record = serde_json::json!({ "v": value });
        prop_assert!(matches!(
            drisl_bytes(&record),
            Err(DataModelError::IntegerOutOfRange)
        ));
    }
}
