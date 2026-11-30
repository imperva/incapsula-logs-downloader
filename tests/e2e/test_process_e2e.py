import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from conftest import SCRIPT_DIR
from fake_server import Reply
from helpers import completed_ids, file_body
from process_helpers import saved_names, start_process, wait_until
from settings_file import write_settings

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")

FILE_COUNT = 120
NAMES = ["123_{}.log".format(number) for number in range(1, FILE_COUNT + 1)]


def serve_slow_files(server):
    server.serve_index(NAMES)
    for name in NAMES:
        server.serve("/123_456/" + name, Reply(body=file_body(name), delay=0.05))


def assert_recorded_files_are_complete_and_exact(workspace):
    for counter in completed_ids(workspace):
        name = "123_{}.log".format(counter)
        assert (workspace.process / name).read_bytes() == file_body(name)


@pytest.fixture
def running(server, workspace):
    serve_slow_files(server)
    write_settings(workspace, server.base_url())
    processes = []

    def start(workers=4):
        process = start_process(workspace, workers)
        processes.append(process)
        return process

    yield start
    for process in processes:
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.mark.parametrize("stop_signal", [signal.SIGTERM, signal.SIGINT])
def test_graceful_stop_then_resume_loses_and_repeats_nothing(stop_signal, running, server, workspace):
    first = running()
    assert wait_until(lambda: len(saved_names(workspace)) >= 20)
    first.send_signal(stop_signal)
    assert first.wait(timeout=45) == 0
    recorded_before = completed_ids(workspace)
    assert recorded_before
    assert len(set(recorded_before)) == len(recorded_before)
    assert_recorded_files_are_complete_and_exact(workspace)

    second = running()
    assert wait_until(lambda: len(completed_ids(workspace)) == FILE_COUNT)
    second.send_signal(signal.SIGINT)
    assert second.wait(timeout=45) == 0

    assert saved_names(workspace) == sorted(NAMES)
    assert_recorded_files_are_complete_and_exact(workspace)
    requested = server.paths_requested()
    for counter in recorded_before:
        assert requested.count("/123_456/123_{}.log".format(counter)) == 1
    assert list(workspace.incoming.iterdir()) == []


def test_a_hard_kill_loses_nothing_and_the_restart_finishes_the_job(running, workspace):
    first = running()
    assert wait_until(lambda: len(saved_names(workspace)) >= 20)
    first.kill()
    first.wait()
    assert_recorded_files_are_complete_and_exact(workspace)

    second = running()
    assert wait_until(lambda: len(completed_ids(workspace)) == FILE_COUNT)
    second.send_signal(signal.SIGTERM)
    assert second.wait(timeout=45) == 0

    ids = completed_ids(workspace)
    assert len(ids) == len(set(ids)) == FILE_COUNT
    assert saved_names(workspace) == sorted(NAMES)
    assert_recorded_files_are_complete_and_exact(workspace)
    assert list(workspace.incoming.iterdir()) == []


def test_one_worker_process_downloads_everything_in_order(running, server, workspace):
    process = running(workers=1)
    assert wait_until(lambda: len(completed_ids(workspace)) == FILE_COUNT, timeout=60)
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=45) == 0
    logs = [path for path in server.paths_requested() if path.endswith(".log")]
    assert logs == ["/123_456/" + name for name in NAMES]
    assert server.max_in_flight == 1


def run_to_exit(workspace, extra_environment, timeout=30):
    environment = dict(os.environ, PYTHONUNBUFFERED="1", **extra_environment)
    return subprocess.run([sys.executable, str(SCRIPT_DIR / "LogsDownloader.py"), "-c", str(workspace.config),
                           "-l", str(workspace.logs), "-v", "INFO"],
                          env=environment, capture_output=True, text=True, timeout=timeout, check=False)


@pytest.mark.parametrize("bad", ["0", "17", "many"])
def test_an_invalid_worker_setting_stops_the_process_with_a_clear_message(bad, server, workspace):
    write_settings(workspace, server.base_url())
    finished = run_to_exit(workspace, {"IMPERVA_DOWNLOAD_WORKERS": bad})
    assert finished.returncode != 0
    assert "IMPERVA_DOWNLOAD_WORKERS" in finished.stderr


def test_a_missing_settings_file_stops_the_process_with_a_clear_message(workspace):
    finished = run_to_exit(workspace, {})
    assert finished.returncode != 0
    assert "configuration" in finished.stderr.lower()


def test_rejected_credentials_do_not_hammer_the_server(server, workspace):
    server.serve("/123_456/logs.index", Reply(status=401))
    write_settings(workspace, server.base_url())
    process = start_process(workspace)
    try:
        time.sleep(7)
        index_requests = [path for path in server.paths_requested() if path.endswith("logs.index")]
        assert 1 <= len(index_requests) <= 3
    finally:
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=45) == 0


def test_a_rate_limited_file_is_fetched_again_after_the_pause_and_nothing_is_lost(server, workspace):
    names = ["123_{}.log".format(number) for number in range(1, 9)]
    server.serve_index(names)
    for name in names:
        server.serve_file(name, file_body(name))
    server.serve("/123_456/123_4.log", Reply(status=429, headers=(("Retry-After", "2"),)),
                 Reply(body=file_body("123_4.log")))
    write_settings(workspace, server.base_url())
    process = start_process(workspace)
    try:
        assert wait_until(lambda: len(completed_ids(workspace)) == 8)
    finally:
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=45) == 0
    assert server.paths_requested().count("/123_456/123_4.log") == 2
    assert saved_names(workspace) == sorted(names)


def test_hung_downloads_do_not_delay_shutdown_beyond_a_few_seconds(server, workspace):
    release = threading.Event()
    names = ["123_{}.log".format(number) for number in range(1, 9)]
    server.serve_index(names)
    for name in names:
        server.serve("/123_456/" + name, Reply(body=file_body(name), gate=release))
    write_settings(workspace, server.base_url())
    process = start_process(workspace, workers=4)
    try:
        assert wait_until(lambda: server.max_in_flight == 4)
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=45) == 0
        assert time.monotonic() - started < 15
    finally:
        release.set()
        if process.poll() is None:
            process.kill()
            process.wait()
