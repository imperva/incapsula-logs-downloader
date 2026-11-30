MAX_PAUSE_SECONDS = 60.0
MIN_PAUSE_SECONDS = 1.0


class ThrottleGate:
    def __init__(self, backoff, max_pause=MAX_PAUSE_SECONDS):
        self._backoff = backoff
        self._max_pause = max_pause
        self._open_at = 0.0
        self._pause_started = None
        self._closed_total = 0.0
        self._consecutive = 0

    def is_open(self, now):
        self._settle(now)
        return now >= self._open_at

    def seconds_until_open(self, now):
        return max(0.0, self._open_at - now)

    def record_rate_limited(self, now, retry_after):
        self._settle(now)
        already_paused = now < self._open_at
        if not already_paused:
            self._consecutive += 1
        delay = self._backoff.delay(self._consecutive) if retry_after is None else retry_after
        delay = min(self._max_pause, max(MIN_PAUSE_SECONDS, delay))
        if self._pause_started is None:
            self._pause_started = now
        self._open_at = max(self._open_at, now + delay)

    def record_success(self):
        self._consecutive = 0

    def paused_total(self, now):
        self._settle(now)
        if self._pause_started is None:
            return self._closed_total
        return self._closed_total + (now - self._pause_started)

    def _settle(self, now):
        if self._pause_started is not None and now >= self._open_at:
            self._closed_total += self._open_at - self._pause_started
            self._pause_started = None
