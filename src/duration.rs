//! Ban Duration math (SPEC §9).

/// Compute Ban Duration in seconds after `violations_count` has been bumped for this Ban.
///
/// `duration = ban_time_secs * ban_time_factor.powf(violations_count)`, then optionally
/// capped by `ban_time_max_secs`. The float result is saturated into `u64` seconds.
///
/// The exponent is passed as `f64` (not `i32`) so large `violations_count` values do not
/// truncate.
pub fn ban_duration_secs(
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
mod tests {
    use super::*;

    #[test]
    fn first_violation_is_base_times_factor() {
        // After bump to violations_count=1: 3600 * 2^1 = 7200
        assert_eq!(ban_duration_secs(3600, 2.0, 1, None), 7200);
    }

    #[test]
    fn zero_violations_is_base_only() {
        // powf(0) == 1.0 → duration == ban_time_secs
        assert_eq!(ban_duration_secs(3600, 2.0, 0, None), 3600);
    }

    #[test]
    fn exponential_growth() {
        // 3600 * 2^3 = 28800
        assert_eq!(ban_duration_secs(3600, 2.0, 3, None), 28_800);
    }

    #[test]
    fn factor_one_stays_flat() {
        assert_eq!(ban_duration_secs(100, 1.0, 50, None), 100);
    }

    #[test]
    fn optional_cap_applies() {
        assert_eq!(ban_duration_secs(3600, 2.0, 10, Some(86400)), 86400);
    }

    #[test]
    fn cap_not_applied_when_below() {
        assert_eq!(ban_duration_secs(3600, 2.0, 2, Some(86400)), 14_400);
    }

    #[test]
    fn overflow_saturates_to_u64_max() {
        let secs = ban_duration_secs(u64::MAX, 2.0, 100, None);
        assert_eq!(secs, u64::MAX);
    }

    #[test]
    fn huge_exponent_saturates() {
        // Avoid casting exponent through i32; large u64 must still saturate.
        let secs = ban_duration_secs(3600, 2.0, 10_000, None);
        assert_eq!(secs, u64::MAX);
    }

    #[test]
    fn cap_wins_over_overflow() {
        assert_eq!(ban_duration_secs(u64::MAX, 2.0, 100, Some(60)), 60);
    }

    #[test]
    fn non_finite_raw_yields_zero() {
        // Negative factor can yield NaN / negative; treat as 0 before optional cap.
        assert_eq!(ban_duration_secs(100, f64::NAN, 1, None), 0);
        assert_eq!(ban_duration_secs(100, -2.0, 1, Some(50)), 0);
    }
}
