from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class PassResult:
    completed: tuple
    given_up: tuple
    abandoned: tuple
    aborted: bool
    stopped: bool
    stalled: bool
    duration: float
    retried: tuple = ()
    unrecorded: tuple = ()

    def failures_by_cause(self):
        return Counter(cause.value for _, cause in self.given_up)

    def retries_by_cause(self):
        return Counter(cause.value for cause in self.retried)

    @staticmethod
    def _format(counts):
        return ", ".join("{}={}".format(cause, count) for cause, count in sorted(counts.items()))

    def summary(self):
        causes = self._format(self.failures_by_cause())
        retries = self._format(self.retries_by_cause())
        rate = len(self.completed) * 3600 / self.duration if self.duration > 0 else 0
        fields = ("completed={} given_up={} abandoned={} aborted={} stopped={} stalled={} unrecorded={} "
                  "seconds={:.1f} files_per_hour={:.0f} causes=[{}] retries=[{}]")
        return fields.format(
            len(self.completed), len(self.given_up), len(self.abandoned), self.aborted, self.stopped,
            self.stalled, len(self.unrecorded), self.duration, rate, causes, retries)
