import random

import pytest

from RetryPolicy import BackoffPolicy, GiveUpPolicy
from ThrottleGate import ThrottleGate


def test_backoff_stays_within_the_exponential_ceiling():
    policy = BackoffPolicy(base=1.0, cap=30.0, rng=random.Random(7))
    for attempt, ceiling in [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16), (6, 30), (20, 30)]:
        assert all(0 <= policy.delay(attempt) <= ceiling for _ in range(200))


def test_backoff_never_overflows_for_huge_attempt_counts():
    policy = BackoffPolicy(rng=random.Random(7))
    assert 0 <= policy.delay(10 ** 6) <= 30.0


def test_backoff_is_jittered():
    policy = BackoffPolicy(rng=random.Random(7))
    assert len({round(policy.delay(5), 6) for _ in range(50)}) > 10


@pytest.mark.parametrize("elapsed,paused,last_success,expected", [
    (299, 0, 1500, False),
    (300, 0, 1500, True),
    (301, 0, None, False),
    (301, 0, 999, False),
    (301, 0, 1000, False),
    (301, 0, 1000.5, True),
    (400, 150, 1500, False),
    (450, 150, 1500, True),
])
def test_give_up_needs_the_window_and_a_later_success(elapsed, paused, last_success, expected):
    policy = GiveUpPolicy(300)
    first_started = 1000
    assert policy.should_give_up(first_started, 50, first_started + elapsed, 50 + paused, last_success) is expected


class FixedBackoff:
    def __init__(self, value):
        self.value = value

    def delay(self, _attempt):
        return self.value


def test_gate_is_open_until_rate_limited():
    gate = ThrottleGate(FixedBackoff(3))
    assert gate.is_open(0)
    gate.record_rate_limited(0, 10)
    assert not gate.is_open(5)
    assert gate.is_open(10)


def test_gate_uses_backoff_when_there_is_no_retry_after():
    gate = ThrottleGate(FixedBackoff(3))
    gate.record_rate_limited(100, None)
    assert gate.seconds_until_open(100) == 3


def test_gate_caps_the_pause():
    gate = ThrottleGate(FixedBackoff(3), max_pause=60)
    gate.record_rate_limited(0, 3600)
    assert gate.seconds_until_open(0) == 60


def test_a_shorter_later_limit_never_shortens_the_pause():
    gate = ThrottleGate(FixedBackoff(3))
    gate.record_rate_limited(0, 30)
    gate.record_rate_limited(5, 2)
    assert gate.seconds_until_open(5) == 25


def test_paused_total_counts_only_time_actually_paused():
    gate = ThrottleGate(FixedBackoff(3))
    gate.record_rate_limited(100, 10)
    assert gate.paused_total(104) == 4
    assert gate.paused_total(110) == 10
    assert gate.paused_total(500) == 10
    gate.record_rate_limited(600, 5)
    assert gate.paused_total(603) == 13
    assert gate.paused_total(700) == 15


def test_overlapping_limits_are_not_double_counted():
    gate = ThrottleGate(FixedBackoff(3))
    gate.record_rate_limited(0, 10)
    gate.record_rate_limited(5, 10)
    assert gate.paused_total(100) == 15


def test_consecutive_limits_back_off_further_and_success_resets():
    seen = []

    class Recording:
        @staticmethod
        def delay(attempt):
            seen.append(attempt)
            return 1

    gate = ThrottleGate(Recording())
    gate.record_rate_limited(0, None)
    gate.record_rate_limited(10, None)
    gate.record_success()
    gate.record_rate_limited(20, None)
    assert seen == [1, 2, 1]


class Escalating:
    @staticmethod
    def delay(attempt):
        return attempt * 10.0


def test_a_burst_of_simultaneous_limits_escalates_the_pause_once():
    gate = ThrottleGate(Escalating())
    for _ in range(16):
        gate.record_rate_limited(100.0, None)
    assert gate.seconds_until_open(100.0) == 10.0


def test_a_limit_after_the_pause_ended_escalates_again():
    gate = ThrottleGate(Escalating())
    gate.record_rate_limited(100.0, None)
    gate.record_rate_limited(200.0, None)
    assert gate.seconds_until_open(200.0) == 20.0


@pytest.mark.parametrize("retry_after,expected", [(0, 1.0), (1, 1.0), (30, 30.0), (3600, 60.0)])
def test_explicit_retry_after_is_floored_and_capped(retry_after, expected):
    gate = ThrottleGate(FixedBackoff(3))
    gate.record_rate_limited(0, retry_after)
    assert gate.seconds_until_open(0) == expected


def test_stall_rule_lives_with_the_give_up_rule():
    policy = GiveUpPolicy(300)
    assert policy.stall_seconds == 600
    assert not policy.is_stalled(0, None, 599)
    assert policy.is_stalled(0, None, 600)
    assert not policy.is_stalled(0, 500, 1099)
    assert policy.is_stalled(0, 500, 1100)


def test_backoff_ceiling_doubles_up_to_the_cap():
    policy = BackoffPolicy(base=1.0, cap=30.0, rng=random.Random(11))
    highest = {attempt: max(policy.delay(attempt) for _ in range(2000)) for attempt in (1, 3, 4, 5, 6, 9)}
    assert highest[1] <= 1.0
    assert 2.0 < highest[3] <= 4.0
    assert 4.0 < highest[4] <= 8.0
    assert 8.0 < highest[5] <= 16.0
    assert 16.0 < highest[6] <= 30.0
    assert 20.0 < highest[9] <= 30.0
