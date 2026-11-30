import random

BACKOFF_BASE_SECONDS = 1.0
BACKOFF_CAP_SECONDS = 30.0
MAX_DOUBLINGS = 16


class BackoffPolicy:
    def __init__(self, base=BACKOFF_BASE_SECONDS, cap=BACKOFF_CAP_SECONDS, rng=None):
        self._base = base
        self._cap = cap
        self._rng = rng or random.Random()

    def delay(self, attempt):
        ceiling = min(self._cap, self._base * (2 ** min(MAX_DOUBLINGS, max(0, attempt - 1))))
        return self._rng.uniform(0, ceiling)


STALL_WINDOW_MULTIPLIER = 2


class GiveUpPolicy:
    def __init__(self, window_seconds):
        self._window_seconds = window_seconds
        self._stall_seconds = window_seconds * STALL_WINDOW_MULTIPLIER

    @property
    def stall_seconds(self):
        return self._stall_seconds

    def is_stalled(self, pass_started, last_success, now):
        reference = pass_started if last_success is None else last_success
        return now - reference >= self._stall_seconds

    def should_give_up(self, first_started, paused_at_start, now, paused_now, last_success):
        effective_elapsed = (now - first_started) - (paused_now - paused_at_start)
        if effective_elapsed < self._window_seconds:
            return False
        return last_success is not None and last_success > first_started
