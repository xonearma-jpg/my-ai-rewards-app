// Deterministic security and financial-domain rules compiled to WebAssembly.
// HTTP, identity, D1 queries and state changes remain in the Cloudflare Worker.

#[no_mangle]
pub extern "C" fn validate_withdrawal(
    amount_ugx: i64,
    available_ugx: i64,
    minimum_ugx: i64,
) -> i32 {
    if amount_ugx > 0
        && minimum_ugx > 0
        && amount_ugx >= minimum_ugx
        && available_ugx >= 0
        && amount_ugx <= available_ugx
    {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn valid_survey_choice(choice: u32) -> i32 {
    if choice <= 2 {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn valid_bounded_length(length: u32, minimum: u32, maximum: u32) -> i32 {
    if minimum <= maximum && length >= minimum && length <= maximum {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn valid_session_ttl(seconds: u64, maximum_seconds: u64) -> i32 {
    if seconds > 0 && seconds <= maximum_seconds {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn valid_reward_ugx(amount_ugx: i64, maximum_ugx: i64) -> i32 {
    if amount_ugx > 0 && maximum_ugx > 0 && amount_ugx <= maximum_ugx {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn valid_attempt_duration(
    elapsed_seconds: u64,
    minimum_seconds: u64,
    maximum_seconds: u64,
) -> i32 {
    if minimum_seconds <= maximum_seconds
        && elapsed_seconds >= minimum_seconds
        && elapsed_seconds <= maximum_seconds
    {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withdrawal_requires_minimum_and_sufficient_balance() {
        assert_eq!(validate_withdrawal(25_000, 25_000, 25_000), 1);
        assert_eq!(validate_withdrawal(24_999, 100_000, 25_000), 0);
        assert_eq!(validate_withdrawal(25_001, 25_000, 25_000), 0);
        assert_eq!(validate_withdrawal(-1, 100_000, 25_000), 0);
        assert_eq!(validate_withdrawal(25_000, -1, 25_000), 0);
    }

    #[test]
    fn only_known_survey_choices_are_accepted() {
        assert_eq!(valid_survey_choice(0), 1);
        assert_eq!(valid_survey_choice(1), 1);
        assert_eq!(valid_survey_choice(2), 1);
        assert_eq!(valid_survey_choice(3), 0);
        assert_eq!(valid_survey_choice(u32::MAX), 0);
    }

    #[test]
    fn bounded_lengths_are_inclusive() {
        assert_eq!(valid_bounded_length(10, 10, 128), 1);
        assert_eq!(valid_bounded_length(128, 10, 128), 1);
        assert_eq!(valid_bounded_length(9, 10, 128), 0);
        assert_eq!(valid_bounded_length(129, 10, 128), 0);
        assert_eq!(valid_bounded_length(10, 128, 10), 0);
    }

    #[test]
    fn session_ttl_must_be_positive_and_bounded() {
        assert_eq!(valid_session_ttl(1, 604_800), 1);
        assert_eq!(valid_session_ttl(604_800, 604_800), 1);
        assert_eq!(valid_session_ttl(0, 604_800), 0);
        assert_eq!(valid_session_ttl(604_801, 604_800), 0);
    }

    #[test]
    fn rewards_must_be_positive_and_bounded() {
        assert_eq!(valid_reward_ugx(1000, 1_000_000), 1);
        assert_eq!(valid_reward_ugx(0, 1_000_000), 0);
        assert_eq!(valid_reward_ugx(-1, 1_000_000), 0);
        assert_eq!(valid_reward_ugx(1_000_001, 1_000_000), 0);
    }

    #[test]
    fn task_attempt_duration_must_be_bounded() {
        assert_eq!(valid_attempt_duration(10, 10, 1800), 1);
        assert_eq!(valid_attempt_duration(1800, 10, 1800), 1);
        assert_eq!(valid_attempt_duration(9, 10, 1800), 0);
        assert_eq!(valid_attempt_duration(1801, 10, 1800), 0);
    }
}
