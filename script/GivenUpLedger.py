class GivenUpLedger:
    def __init__(self, hold_seconds, clock):
        self._hold_seconds = hold_seconds
        self._clock = clock
        self._until = {}

    def hold(self, names):
        release_at = self._clock.now() + self._hold_seconds
        for name in names:
            self._until[name] = release_at

    def is_held(self, name):
        release_at = self._until.get(name)
        if release_at is None:
            return False
        if self._clock.now() >= release_at:
            del self._until[name]
            return False
        return True

    def __len__(self):
        return len(self._until)
