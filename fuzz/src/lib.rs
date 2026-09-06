//! Shared helpers for the fuzz targets: the canary leak oracle.
//!
//! "Does not panic" alone never exercises the crate's one non-negotiable
//! invariant — a matched secret value must not survive into the output. Each
//! structured-processor target therefore also builds a *valid* document that
//! embeds [`CANARY`] in a field its profile matches, mixes in fuzzer-chosen
//! bytes elsewhere in the document, and asserts the canary is gone from any
//! successfully produced output. A processing error is fine (fail-closed: no
//! output was produced); a success that still contains the canary is a crash.

/// The planted secret. Long, alphanumeric, and specific enough that neither a
/// legitimate replacement token nor ordinary fuzz data reproduces it.
pub const CANARY: &str = "CANARYfz9q3v8s1LEAKORACLE77";

/// Whether the fuzzer-controlled bytes already contain the canary.
///
/// libFuzzer's comparison instrumentation can learn the canary constant and
/// synthesize it into `data` — placing it somewhere no field rule applies
/// (a key name, a comment) where surviving is correct behaviour. Targets
/// skip the oracle assertion for such inputs.
#[must_use]
pub fn data_contains_canary(data: &[u8]) -> bool {
    data.windows(CANARY.len()).any(|w| w == CANARY.as_bytes())
}

/// Assert the canary leaked nowhere into `output`. Call only on successful
/// processing of a document whose canary-bearing field is matched by the
/// profile, and only when [`data_contains_canary`] is false for the
/// fuzzer-controlled part.
///
/// # Panics
///
/// Panics (crashing the fuzz run, which is the point) when the canary
/// survives in the output.
pub fn assert_no_canary(output: &[u8], context: &str) {
    assert!(
        !output.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
        "leak oracle: canary survived {context} output"
    );
}
