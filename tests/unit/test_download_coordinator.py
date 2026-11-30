import logging
import random
import threading
import time

import pytest

from DownloadCoordinator import DownloadCoordinator
from DownloadOutcome import FailureCause
from DownloadSettings import DownloadSettings
from RetryPolicy import BackoffPolicy
from fake_clock import FakeClock
from fake_task import ScriptedTask, fail, ok


def build(task, clock, silent_logger, workers=1, give_up=300, **options):
    options.setdefault("backoff", BackoffPolicy(rng=random.Random(3)))
    options.setdefault("tick", 0.01)
    return DownloadCoordinator(DownloadSettings(workers, give_up, 1000), task, clock, silent_logger, **options)


NAMES = ["n{}".format(number) for number in range(1, 9)]


def test_single_worker_starts_files_in_input_order(clock, silent_logger):
    task = ScriptedTask(clock)
    result = build(task, clock, silent_logger).run(NAMES)
    assert task.names_called() == NAMES
    assert result.completed == tuple(NAMES)
    assert result.given_up == () and not result.aborted and not result.stopped


def test_empty_input_returns_an_empty_result(clock, silent_logger):
    result = build(ScriptedTask(clock), clock, silent_logger).run([])
    assert result.completed == () and result.abandoned == ()


def test_window_never_exceeds_the_worker_count_and_reaches_it(clock, silent_logger):
    barrier = threading.Barrier(4, timeout=10)

    def meet(name):
        barrier.wait()
        return ok(name)

    task = ScriptedTask(clock)
    for name in NAMES[:4]:
        task.script(name, meet)
    for name in NAMES[4:]:
        task.script(name, lambda n: (time.sleep(0.02), ok(n))[1])
    result = build(task, clock, silent_logger, workers=4).run(NAMES)
    assert task.max_active == 4
    assert sorted(result.completed) == sorted(NAMES)


def test_a_slow_file_does_not_hold_back_the_following_files(clock, silent_logger):
    release = threading.Event()
    seen = []
    done_three = threading.Event()

    def on_success(name):
        seen.append(name)
        if len(seen) == 3:
            done_three.set()

    task = ScriptedTask(clock)
    task.script("n1", lambda name: (release.wait(10), ok(name))[1])
    coordinator = build(task, clock, silent_logger, workers=2, on_success=on_success)
    runner = threading.Thread(target=lambda: coordinator.run(NAMES[:5]))
    runner.start()
    assert done_three.wait(10)
    assert "n1" not in seen
    release.set()
    runner.join(10)
    assert sorted(seen) == sorted(NAMES[:5])


def test_success_callbacks_run_on_the_calling_thread_only(clock, silent_logger):
    threads = set()
    build(ScriptedTask(clock), clock, silent_logger, workers=4,
          on_success=lambda name: threads.add(threading.get_ident())).run(NAMES)
    assert threads == {threading.get_ident()}


def test_a_failed_file_is_retried_and_then_completes(clock, silent_logger):
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.CONNECTION), ok("n1"))
    result = build(task, clock, silent_logger).run(["n1"])
    assert result.completed == ("n1",)
    assert task.names_called() == ["n1", "n1"]


@pytest.mark.parametrize("cause", [FailureCause.NOT_FOUND, FailureCause.DECRYPT])
def test_permanent_failures_are_given_up_at_once(cause, clock, silent_logger):
    task = ScriptedTask(clock).script("n2", fail("n2", cause))
    result = build(task, clock, silent_logger).run(["n1", "n2", "n3"])
    assert task.names_called() == ["n1", "n2", "n3"]
    assert result.given_up == (("n2", cause),)
    assert result.completed == ("n1", "n3")


def test_unauthorized_aborts_the_pass_without_starting_more_files(clock, silent_logger):
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.UNAUTHORIZED))
    result = build(task, clock, silent_logger).run(NAMES)
    assert result.aborted
    assert task.names_called() == ["n1"]
    assert result.given_up == (("n1", FailureCause.UNAUTHORIZED),)


def test_a_failing_file_is_given_up_after_the_window_when_others_succeed(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0).script("bad", fail("bad", FailureCause.SERVER_ERROR))
    result = build(task, clock, silent_logger).run(["bad", "good"])
    assert result.completed == ("good",)
    assert result.given_up == (("bad", FailureCause.SERVER_ERROR),)
    first, last = task.times_called("bad")[0], task.times_called("bad")[-1]
    assert last - first >= 300
    assert len(task.times_called("bad")) > 5


def test_nothing_is_given_up_while_every_file_is_failing(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0, default=lambda name: fail(name, FailureCause.CONNECTION))
    result = build(task, clock, silent_logger, workers=2).run(["a", "b", "c"])
    assert result.given_up == ()
    assert result.completed == ()
    assert result.stalled
    assert len(task.times_called("a")) > 10


def test_a_success_from_before_the_first_attempt_does_not_license_giving_up(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0).script("bad", fail("bad", FailureCause.SERVER_ERROR))
    result = build(task, clock, silent_logger).run(["good", "bad"])
    assert result.completed == ("good",)
    assert result.given_up == ()
    assert result.stalled


def test_rate_limit_pauses_all_submission_for_the_retry_after(clock, silent_logger):
    task = ScriptedTask(clock, cost=0.0).script("n1", fail("n1", FailureCause.RATE_LIMITED, 10), ok("n1"))
    result = build(task, clock, silent_logger).run(["n1", "n2"])
    assert sorted(result.completed) == ["n1", "n2"]
    first, second = task.times_called("n1")
    assert second - first >= 10
    assert task.times_called("n2")[0] - first >= 10


def test_rate_limit_time_does_not_count_toward_giving_up(clock, silent_logger):
    steps = [fail("bad", FailureCause.RATE_LIMITED, 60)] * 5 + [fail("bad", FailureCause.SERVER_ERROR)]
    task = ScriptedTask(clock, cost=1.0).script("bad", *steps)
    start = clock.now()
    result = build(task, clock, silent_logger, should_stop=lambda: clock.now() - start > 340).run(["bad", "good"])
    assert result.completed == ("good",)
    assert result.given_up == ()
    assert result.stopped
    assert task.times_called("bad")[-1] - task.times_called("bad")[0] > 300


def test_a_pass_with_no_success_for_twice_the_window_ends_without_giving_anything_up(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0, default=lambda name: fail(name, FailureCause.EMPTY_BODY))
    result = build(task, clock, silent_logger).run(["a", "b"])
    assert result.stalled and not result.stopped
    assert result.given_up == () and result.completed == ()
    assert result.duration >= 600


def test_a_success_resets_the_stall_timer(clock, silent_logger):
    steps = [fail("slow", FailureCause.CONNECTION)] * 25 + [ok("slow")]
    task = ScriptedTask(clock, cost=1.0).script("slow", *steps)
    result = build(task, clock, silent_logger).run(["good", "slow"])
    assert not result.stalled


def test_a_task_that_raises_is_treated_as_a_failure_and_retried(clock, silent_logger):
    task = ScriptedTask(clock).script("n1", RuntimeError("boom"), ok("n1"))
    result = build(task, clock, silent_logger).run(["n1"])
    assert result.completed == ("n1",)


def test_stop_request_lets_in_flight_files_finish_and_starts_nothing_new(clock, silent_logger):
    stop = threading.Event()
    task = ScriptedTask(clock)
    task.script("n1", lambda name: (stop.set(), time.sleep(0.05), ok(name))[2])
    result = build(task, clock, silent_logger, should_stop=stop.is_set).run(NAMES)
    assert "n1" in result.completed
    assert result.stopped
    assert len(task.names_called()) < len(NAMES)


def test_in_flight_files_that_outlive_the_drain_are_reported_abandoned(clock, silent_logger):
    block = threading.Event()
    stop = threading.Event()
    task = ScriptedTask(clock)
    task.script("n1", lambda name: (stop.set(), block.wait(10), ok(name))[2])
    result = build(task, clock, silent_logger, should_stop=stop.is_set, drain_seconds=0.2).run(["n1"])
    block.set()
    assert result.abandoned == ("n1",)
    assert result.completed == ()


def test_a_failing_record_ends_the_pass_but_still_collects_running_files(clock, silent_logger):
    def record(name):
        if name == "n1":
            raise OSError("disk")

    task = ScriptedTask(clock)
    task.script("n2", lambda name: (time.sleep(0.1), ok(name))[1])
    result = build(task, clock, silent_logger, workers=2, on_success=record).run(["n1", "n2", "n3", "n4"])
    assert result.aborted
    assert result.unrecorded == ("n1",)
    assert "n2" in result.completed
    assert "n3" not in task.names_called() and "n4" not in task.names_called()


def test_summary_reports_counts_rate_and_causes(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0).script("n2", fail("n2", FailureCause.NOT_FOUND))
    result = build(task, clock, silent_logger).run(["n1", "n2"])
    text = result.summary()
    assert "completed=1" in text and "given_up=1" in text and "not_found=1" in text
    assert "files_per_hour=" in text


class CountingClock(FakeClock):
    def __init__(self):
        super().__init__()
        self.sleeps = 0

    def sleep(self, seconds):
        self.sleeps += 1
        super().sleep(seconds)


class FixedBackoff:
    def __init__(self, seconds):
        self.seconds = seconds

    def delay(self, _attempt):
        return self.seconds


def test_waiting_for_a_retry_wakes_about_once_a_second_not_continuously(silent_logger):
    clock = CountingClock()
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.CONNECTION), ok("n1"))
    result = build(task, clock, silent_logger, backoff=FixedBackoff(20.0), tick=0.2).run(["n1"])
    assert result.completed == ("n1",)
    assert clock.sleeps <= 25


def test_summary_counts_retries_by_cause(clock, silent_logger):
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.RATE_LIMITED, 5),
                                      fail("n1", FailureCause.CONNECTION), ok("n1"))
    result = build(task, clock, silent_logger).run(["n1"])
    assert result.retries_by_cause() == {"rate_limited": 1, "connection": 1}
    assert "retries=[connection=1, rate_limited=1]" in result.summary()


@pytest.mark.parametrize("give_up", [10, 50])
def test_a_pass_stalls_after_twice_the_give_up_window_counted_from_the_last_success(give_up, clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0).script("bad", fail("bad", FailureCause.SERVER_ERROR))
    result = build(task, clock, silent_logger, give_up=give_up).run(["good", "bad"])
    assert result.stalled and result.given_up == ()
    assert 2 * give_up + 1 <= result.duration < 3 * give_up


def test_a_success_that_cannot_be_recorded_is_reported_as_unrecorded(clock, silent_logger):
    def refuse(_name):
        raise OSError("disk")

    result = build(ScriptedTask(clock), clock, silent_logger, on_success=refuse).run(["n1"])
    assert result.completed == ("n1",) and result.unrecorded == ("n1",)


class LinearBackoff:
    @staticmethod
    def delay(attempt):
        return attempt * 10.0


def test_a_success_resets_the_rate_limit_escalation(clock, silent_logger):
    task = ScriptedTask(clock)
    task.script("n1", fail("n1", FailureCause.RATE_LIMITED), ok("n1"))
    task.script("n2", fail("n2", FailureCause.RATE_LIMITED), ok("n2"))
    result = build(task, clock, silent_logger, backoff=LinearBackoff()).run(["n1", "n2"])
    assert sorted(result.completed) == ["n1", "n2"]
    first, second = task.times_called("n2")
    assert 10.0 <= second - first < 20.0


def test_a_rate_limit_pause_is_logged_with_its_length(clock, caplog):
    logger = logging.getLogger("tests.coordinator")
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.RATE_LIMITED, 7), ok("n1"))
    with caplog.at_level(logging.WARNING, logger="tests.coordinator"):
        build(task, clock, logger).run(["n1"])
    assert any("Pausing all downloads for 7 seconds" in record.getMessage() for record in caplog.records)


def test_idle_waits_sleep_in_bounded_steps_until_the_retry_is_due(silent_logger):
    class RecordingClock(FakeClock):
        def __init__(self):
            super().__init__()
            self.slept = []

        def sleep(self, seconds):
            self.slept.append(seconds)
            super().sleep(seconds)

    clock = RecordingClock()
    task = ScriptedTask(clock).script("n1", fail("n1", FailureCause.CONNECTION), ok("n1"))
    build(task, clock, silent_logger, backoff=FixedBackoff(20.0), tick=0.2).run(["n1"])
    assert max(clock.slept) <= 1.0 + 1e-9
    assert min(clock.slept) >= 0.001
    assert sum(clock.slept) >= 20.0 - 1e-6


def test_pauses_before_the_first_attempt_do_not_shorten_the_give_up_window(clock, silent_logger):
    steps_a = [fail("a", FailureCause.RATE_LIMITED, 60)] * 3 + [ok("a")]
    task = ScriptedTask(clock, cost=1.0).script("a", *steps_a).script("bad", fail("bad", FailureCause.SERVER_ERROR))
    result = build(task, clock, silent_logger).run(["a", "bad", "good"])
    assert result.given_up == (("bad", FailureCause.SERVER_ERROR),)
    attempts = task.times_called("bad")
    assert 300 <= attempts[-1] - attempts[0] < 330


def test_pass_summary_lists_every_field(clock, silent_logger):
    task = ScriptedTask(clock, cost=1.0).script("n2", fail("n2", FailureCause.NOT_FOUND))
    summary = build(task, clock, silent_logger).run(["n1", "n2", "n3", "n4"]).summary()
    assert summary.startswith(
        "completed=3 given_up=1 abandoned=0 aborted=False stopped=False stalled=False unrecorded=0 ")
    assert "causes=[not_found=1] retries=[]" in summary
    assert "files_per_hour=" in summary
