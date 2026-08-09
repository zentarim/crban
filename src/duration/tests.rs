use super::*;

#[test]
fn first_ban_prior_zero_is_base() {
    // Pre-Ban count 0 → 3600 * 2^0 = 3600
    assert_eq!(ban_duration_secs(3600, 2.0, 0, None), 3600);
}

#[test]
fn prior_one_applies_factor_once() {
    // Pre-Ban count 1 → 3600 * 2^1 = 7200
    assert_eq!(ban_duration_secs(3600, 2.0, 1, None), 7200);
}

#[test]
fn exponential_growth() {
    // Pre-Ban count 2 → 3600 * 2^2 = 14400 (post-Ban N=3)
    assert_eq!(ban_duration_secs(3600, 2.0, 2, None), 14_400);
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
    // Pre-Ban count 1 → 3600 * 2 = 7200
    assert_eq!(ban_duration_secs(3600, 2.0, 1, Some(86400)), 7_200);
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
    // Negative factor / NaN with odd exponent yields non-finite or negative.
    assert_eq!(ban_duration_secs(100, f64::NAN, 1, None), 0);
    assert_eq!(ban_duration_secs(100, -2.0, 1, Some(50)), 0);
}
