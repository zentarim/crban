//! Ban Duration math (SPEC §9).

/// Compute Ban Duration in seconds from the **pre-Ban** `violations_count`.
///
/// `violations_count` is the ledger count before this Ban (the exponent). After
/// duration is computed, the Ban pass increments it:
/// `duration = ban_time_secs * ban_time_factor.powf(violations_count as f64)`, then
/// optionally capped by `ban_time_max_secs`. The float result is saturated into
/// `u64` seconds.
///
/// First Ban (no prior Violations) passes `0` → `factor^0` → duration equals
/// `ban_time_secs`. The exponent is cast to `f64` (not `i32`) so large counts
/// do not truncate.
pub(crate) fn ban_duration_secs(
    ban_time_secs: u64,
    ban_time_factor: f64,
    violations_count: u64,
    ban_time_max_secs: Option<u64>,
) -> u64 {
    let raw = (ban_time_secs as f64) * ban_time_factor.powf(violations_count as f64);
    let secs = saturate_nonneg_f64_to_u64(raw);
    match ban_time_max_secs {
        Some(max) => secs.min(max),
        None => secs,
    }
}

fn saturate_nonneg_f64_to_u64(v: f64) -> u64 {
    if v.is_nan() || v <= 0.0 {
        return 0;
    }
    // Positive infinity and magnitudes at/above `u64::MAX as f64` saturate.
    if !v.is_finite() || v >= u64::MAX as f64 {
        return u64::MAX;
    }
    v as u64
}

#[cfg(test)]
mod tests;
