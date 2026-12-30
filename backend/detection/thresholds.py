"""Configurable thresholds and weights for the rule engine."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DetectionConfig:
    """Deterministic detection configuration for one engine run."""

    repeated_failure_threshold: int = 5
    repeated_failure_window_minutes: int = 5
    brute_force_threshold: int = 10
    brute_force_window_minutes: int = 5
    suspicious_success_failure_threshold: int = 5
    suspicious_success_window_minutes: int = 15
    expected_login_start_hour_utc: int = 8
    expected_login_end_hour_utc: int = 20
    rule_weights: dict[str, int] = field(
        default_factory=lambda: {
            "repeated_failed_login": 25,
            "brute_force_suspected": 35,
            "successful_login_after_failures": 45,
            "unusual_login_time": 15,
            "privileged_activity": 15,
        }
    )
