import heapq
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass

from DownloadOutcome import DownloadOutcome, FailureCause
from PassResult import PassResult
from RetryPolicy import BackoffPolicy, GiveUpPolicy
from ThrottleGate import ThrottleGate

IMMEDIATE_GIVE_UP = (FailureCause.NOT_FOUND, FailureCause.DECRYPT)
DEFAULT_TICK_SECONDS = 0.2
DEFAULT_DRAIN_SECONDS = 8.0
MAX_IDLE_TICKS = 5
MIN_IDLE_SECONDS = 0.001


@dataclass
class _Attempt:
    first_started: float
    paused_at_start: float
    failures: int = 0


class _RetryQueue:
    def __init__(self):
        self._heap = []
        self._sequence = 0

    def push(self, due, name):
        self._sequence += 1
        heapq.heappush(self._heap, (due, self._sequence, name))

    def pop_due(self, now):
        if self._heap and self._heap[0][0] <= now:
            return heapq.heappop(self._heap)[2]
        return None

    def seconds_until_due(self, now):
        return max(0.0, self._heap[0][0] - now) if self._heap else None

    def __bool__(self):
        return bool(self._heap)


class _Run:
    def __init__(self, names, started):
        self.pending = deque(names)
        self.retries = _RetryQueue()
        self.in_flight = {}
        self.attempts = {}
        self.completed = []
        self.given_up = []
        self.retried = []
        self.unrecorded = []
        self.last_success = None
        self.aborted = False
        self.stalled = False
        self.started = started

    def has_work(self):
        return bool(self.pending or self.retries or self.in_flight)


class DownloadCoordinator:
    def __init__(self, settings, task, clock, logger, on_success=lambda _name: None, should_stop=lambda: False,
                 backoff=None, tick=DEFAULT_TICK_SECONDS, drain_seconds=DEFAULT_DRAIN_SECONDS):
        self._settings = settings
        self._task = task
        self._clock = clock
        self._logger = logger
        self._on_success = on_success
        self._should_stop = should_stop
        self._backoff = backoff or BackoffPolicy()
        self._give_up_policy = GiveUpPolicy(settings.give_up_seconds)
        self._gate = ThrottleGate(self._backoff)
        self._tick = tick
        self._drain_seconds = drain_seconds

    def run(self, names):
        executor = ThreadPoolExecutor(max_workers=self._settings.workers, thread_name_prefix="download")
        run = _Run(names, self._clock.now())
        try:
            self._drive(executor, run)
            stopped = self._should_stop()
            abandoned = self._drain(run)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        return PassResult(completed=tuple(run.completed), given_up=tuple(run.given_up), abandoned=abandoned,
                          aborted=run.aborted, stopped=stopped, stalled=run.stalled,
                          duration=self._clock.now() - run.started, retried=tuple(run.retried),
                          unrecorded=tuple(run.unrecorded))

    def _drive(self, executor, run):
        while run.has_work() and not run.aborted and not self._should_stop():
            if self._give_up_policy.is_stalled(run.started, run.last_success, self._clock.now()):
                run.stalled = True
                self._logger.error("No download succeeded for %d seconds. Ending this pass to refresh the index.",
                                   self._give_up_policy.stall_seconds)
                return
            self._submit_available(executor, run)
            if run.in_flight:
                self._collect(run, wait(list(run.in_flight), timeout=self._tick, return_when=FIRST_COMPLETED).done)
            else:
                self._idle(run)

    def _submit_available(self, executor, run):
        while len(run.in_flight) < self._settings.workers and self._gate.is_open(self._clock.now()):
            name = self._next_name(run)
            if name is None:
                return
            now = self._clock.now()
            if name not in run.attempts:
                run.attempts[name] = _Attempt(now, self._gate.paused_total(now))
            run.in_flight[executor.submit(self._task, name)] = name

    def _next_name(self, run):
        due = run.retries.pop_due(self._clock.now())
        if due is not None:
            return due
        return run.pending.popleft() if run.pending else None

    def _idle(self, run):
        now = self._clock.now()
        next_work = 0.0 if run.pending else run.retries.seconds_until_due(now)
        wait_seconds = max(self._gate.seconds_until_open(now), next_work or 0.0)
        self._clock.sleep(min(max(wait_seconds, MIN_IDLE_SECONDS), self._tick * MAX_IDLE_TICKS))

    def _collect(self, run, done):
        for future in done:
            name = run.in_flight.pop(future)
            self._handle(run, name, self._outcome_of(future, name))

    def _outcome_of(self, future, name):
        try:
            return future.result()
        except Exception:
            self._logger.exception("Download task for %s raised", name)
            return DownloadOutcome.failure(name, FailureCause.UNEXPECTED)

    def _handle(self, run, name, outcome):
        now = self._clock.now()
        if outcome.succeeded:
            self._record_success(run, name, now)
        elif outcome.cause is FailureCause.UNAUTHORIZED:
            self._logger.error("Authorization failed for %s. Stopping this pass.", name)
            run.aborted = True
            run.given_up.append((name, outcome.cause))
        elif outcome.cause in IMMEDIATE_GIVE_UP:
            self._logger.warning("Giving up %s for this pass: %s", name, outcome.cause.value)
            run.given_up.append((name, outcome.cause))
        elif outcome.cause is FailureCause.RATE_LIMITED:
            self._gate.record_rate_limited(now, outcome.retry_after)
            self._logger.warning("Rate limited on %s. Pausing all downloads for %.0f seconds.", name,
                                 self._gate.seconds_until_open(now))
            run.retried.append(outcome.cause)
            run.retries.push(now, name)
        else:
            self._retry_or_give_up(run, name, outcome, now)

    def _record_success(self, run, name, now):
        self._gate.record_success()
        run.last_success = now
        run.completed.append(name)
        try:
            self._on_success(name)
        except OSError as error:
            self._logger.error("Could not record %s as complete: %s. Stopping this pass.", name, error)
            run.unrecorded.append(name)
            run.aborted = True

    def _retry_or_give_up(self, run, name, outcome, now):
        attempt = run.attempts[name]
        attempt.failures += 1
        if self._give_up_policy.should_give_up(attempt.first_started, attempt.paused_at_start, now,
                                               self._gate.paused_total(now), run.last_success):
            self._logger.warning("Giving up %s for this pass after %s: %s", name,
                                 "{:.0f}s".format(now - attempt.first_started), outcome.cause.value)
            run.given_up.append((name, outcome.cause))
            return
        self._logger.warning("Retrying %s after %s (failure %d)", name, outcome.cause.value, attempt.failures)
        run.retried.append(outcome.cause)
        run.retries.push(now + self._backoff.delay(attempt.failures), name)

    def _drain(self, run):
        if not run.in_flight:
            return ()
        done, not_done = wait(list(run.in_flight), timeout=self._drain_seconds)
        self._collect(run, done)
        abandoned = tuple(run.in_flight[future] for future in not_done)
        for name in abandoned:
            self._logger.warning("Abandoned %s at shutdown; it will be fetched again", name)
        return abandoned
