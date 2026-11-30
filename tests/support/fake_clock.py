import threading


class FakeClock:
    def __init__(self, start=1000.0):
        self._now = start
        self._lock = threading.Lock()

    def now(self):
        with self._lock:
            return self._now

    def sleep(self, seconds):
        self.advance(seconds)

    def advance(self, seconds):
        with self._lock:
            self._now += seconds
