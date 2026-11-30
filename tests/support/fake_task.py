import threading

from DownloadOutcome import DownloadOutcome, FailureCause


def ok(name):
    return DownloadOutcome.success(name)


def fail(name, cause=FailureCause.SERVER_ERROR, retry_after=None):
    return DownloadOutcome.failure(name, cause, retry_after)


class ScriptedTask:
    def __init__(self, clock=None, cost=0.0, default=None):
        self._script = {}
        self._clock = clock
        self._cost = cost
        self._default = default or ok
        self._lock = threading.Lock()
        self.calls = []
        self.active = 0
        self.max_active = 0

    def script(self, name, *steps):
        self._script[name] = list(steps)
        return self

    def __call__(self, name):
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            self.calls.append((name, self._clock.now() if self._clock else None, threading.get_ident()))
            steps = self._script.get(name)
            step = (steps.pop(0) if len(steps) > 1 else steps[0]) if steps else None
        try:
            if self._clock and self._cost:
                self._clock.advance(self._cost)
            if step is None:
                return self._default(name)
            if isinstance(step, Exception):
                raise step
            return step(name) if callable(step) else step
        finally:
            with self._lock:
                self.active -= 1

    def names_called(self):
        return [name for name, _, _ in self.calls]

    def times_called(self, name):
        return [at for called, at, _ in self.calls if called == name]
