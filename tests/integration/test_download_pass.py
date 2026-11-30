import time

import pytest

from LogsDownloader import LogsDownloader
from conftest import SCRIPT_DIR

from fake_server import Reply
from helpers import completed_ids, file_body, run_pass, serve_files

NAMES = ["123_1.log", "123_2.log", "123_3.log", "123_4.log", "123_5.log"]


def requested_logs(server):
    return [path for path in server.paths_requested() if path.endswith(".log")]


def test_every_listed_file_lands_in_the_process_directory(downloader, server, workspace):
    serve_files(server, NAMES)
    run_pass(downloader)
    assert sorted(path.name for path in workspace.process.iterdir()) == NAMES
    for name in NAMES:
        assert (workspace.process / name).read_bytes() == file_body(name)


def test_downloaded_ids_are_recorded_as_complete(downloader, server, workspace):
    serve_files(server, NAMES)
    run_pass(downloader)
    assert sorted(completed_ids(workspace), key=int) == ["1", "2", "3", "4", "5"]


def test_one_worker_requests_in_index_order_one_at_a_time(downloader, server):
    serve_files(server, NAMES)
    for name in NAMES:
        server.serve("/123_456/" + name, Reply(body=file_body(name), delay=0.03))
    run_pass(downloader)
    assert requested_logs(server) == ["/123_456/" + name for name in NAMES]
    assert server.max_in_flight == 1


def test_several_workers_download_concurrently_and_every_file_is_exact(make_downloader, server, workspace):
    names = ["123_{}.log".format(number) for number in range(1, 41)]
    serve_files(server, names)
    for name in names:
        server.serve("/123_456/" + name, Reply(body=file_body(name), delay=0.1))
    downloader = make_downloader(workers=8)
    started = time.monotonic()
    run_pass(downloader)
    elapsed = time.monotonic() - started
    assert 2 <= server.max_in_flight <= 8
    assert elapsed < 3.0
    assert sorted(path.name for path in workspace.process.iterdir()) == sorted(names)
    for name in names:
        assert (workspace.process / name).read_bytes() == file_body(name)
    assert sorted(completed_ids(workspace), key=int) == [str(number) for number in range(1, 41)]
    assert len(requested_logs(server)) == 40


def test_names_already_complete_are_not_requested_again(downloader, server, workspace):
    serve_files(server, NAMES)
    (workspace.config / "complete.log").write_text("1\n2\n")
    downloader.complete_log.load()
    run_pass(downloader)
    assert requested_logs(server) == ["/123_456/123_3.log", "/123_456/123_4.log", "/123_456/123_5.log"]


def test_second_pass_requests_only_the_index(downloader, server):
    serve_files(server, NAMES)
    run_pass(downloader)
    before = len(server.hits())
    run_pass(downloader)
    assert len(server.hits()) - before == 1


def test_missing_file_is_not_recorded_and_the_others_are(downloader, server, workspace):
    serve_files(server, NAMES)
    server.serve("/123_456/123_3.log", Reply(status=404))
    run_pass(downloader)
    assert sorted(completed_ids(workspace), key=int) == ["1", "2", "4", "5"]
    assert not (workspace.process / "123_3.log").exists()


def test_a_given_up_file_is_left_alone_until_the_hold_expires(downloader, server, clock):
    serve_files(server, NAMES)
    server.serve("/123_456/123_3.log", Reply(status=404))
    run_pass(downloader)
    run_pass(downloader)
    assert requested_logs(server).count("/123_456/123_3.log") == 1
    clock.advance(301)
    run_pass(downloader)
    assert requested_logs(server).count("/123_456/123_3.log") == 2


def test_server_error_file_is_retried_until_it_succeeds(downloader, server, workspace):
    serve_files(server, NAMES)
    server.serve("/123_456/123_2.log", Reply(status=500), Reply(body=file_body("123_2.log")))
    run_pass(downloader)
    assert "2" in completed_ids(workspace)
    assert requested_logs(server).count("/123_456/123_2.log") == 2


def test_rate_limited_file_waits_for_retry_after_then_succeeds(downloader, server, workspace, clock):
    serve_files(server, NAMES)
    server.serve("/123_456/123_2.log", Reply(status=429, headers=(("Retry-After", "20"),)),
                 Reply(body=file_body("123_2.log")))
    started = clock.now()
    run_pass(downloader)
    assert "2" in completed_ids(workspace)
    assert clock.now() - started >= 20


def test_unauthorized_stops_the_pass_and_records_nothing_more(downloader, server, workspace):
    serve_files(server, NAMES)
    server.serve("/123_456/123_2.log", Reply(status=401))
    run_pass(downloader)
    assert completed_ids(workspace) == ["1"]
    assert requested_logs(server) == ["/123_456/123_1.log", "/123_456/123_2.log"]


def test_pass_size_is_limited_by_the_refresh_setting(make_downloader, server, workspace):
    serve_files(server, NAMES)
    downloader = make_downloader(refresh_every=2)
    run_pass(downloader)
    assert sorted(completed_ids(workspace), key=int) == ["1", "2"]
    run_pass(downloader)
    assert sorted(completed_ids(workspace), key=int) == ["1", "2", "3", "4"]


def test_gap_in_the_index_is_reported_as_missed(downloader, server, workspace):
    serve_files(server, ["123_1.log", "123_2.log", "123_4.log"])
    run_pass(downloader)
    assert "123_3.log" in (workspace.config / "missed_indexes.log").read_text()


def test_incoming_directory_is_empty_after_a_pass(downloader, server, workspace):
    serve_files(server, NAMES)
    run_pass(downloader)
    assert list(workspace.incoming.iterdir()) == []


def test_aged_out_names_are_dropped_from_complete_log(make_downloader, server, workspace):
    (workspace.config / "complete.log").write_text("1\n2\n3\n4\n")
    serve_files(server, ["123_3.log", "123_4.log"])
    downloader = make_downloader()
    run_pass(downloader)
    assert sorted(completed_ids(workspace), key=int) == ["3", "4"]
    assert requested_logs(server) == []


def test_stale_temporary_files_are_removed_at_startup(make_downloader, workspace):
    workspace.incoming.mkdir()
    (workspace.incoming / "123_1.log.abc.tmp").write_text("partial")
    make_downloader()
    assert list(workspace.incoming.iterdir()) == []


@pytest.mark.parametrize("bad", ["0", "17", "abc"])
def test_invalid_worker_setting_stops_startup(bad, make_downloader):
    with pytest.raises(SystemExit, match="IMPERVA_DOWNLOAD_WORKERS"):
        make_downloader(workers=bad)


def test_signal_handler_requests_a_stop(downloader):
    downloader.set_signal_handling(15, None)
    assert downloader.RUNNING is False


def test_malformed_index_names_are_ignored_and_never_requested(downloader, server, workspace):
    server.serve_index(["123_1.log", "123_2.log_abc", "../x_1.log", "123_3.log"])
    for name in ["123_1.log", "123_3.log"]:
        server.serve_file(name, file_body(name))
    run_pass(downloader)
    assert sorted(completed_ids(workspace)) == ["1", "3"]
    assert requested_logs(server) == ["/123_456/123_1.log", "/123_456/123_3.log"]


def test_a_file_that_could_not_be_recorded_is_held_and_not_downloaded_again_at_once(downloader, server, monkeypatch):
    serve_files(server, NAMES)

    def failing_record(_counter):
        raise OSError("disk")

    monkeypatch.setattr(downloader.complete_log, "record", failing_record)
    run_pass(downloader)
    run_pass(downloader)
    assert requested_logs(server).count("/123_456/123_1.log") == 1


def test_the_pass_summary_is_logged_with_causes_and_rate(downloader, server, caplog):
    serve_files(server, NAMES)
    server.serve("/123_456/123_3.log", Reply(status=404))
    with caplog.at_level("INFO", logger="logsDownloader"):
        run_pass(downloader)
    summary = [record.getMessage() for record in caplog.records if "Pass finished" in record.getMessage()]
    assert len(summary) == 1
    assert "completed=4" in summary[0] and "given_up=1" in summary[0] and "not_found=1" in summary[0]
    assert "files_per_hour=" in summary[0]


def test_dockerfile_starts_the_script_in_exec_form_so_signals_reach_it():
    text = (SCRIPT_DIR.parent / "dockerfile").read_text()
    assert 'CMD ["/usr/local/bin/LogsDownloader.py"]' in text


def test_the_http_pool_is_sized_to_the_worker_count(make_downloader):
    assert make_downloader(workers=6).file_downloader.https.connection_pool_kw["maxsize"] == 6


def test_duplicate_names_in_the_index_are_downloaded_once(downloader, server):
    server.serve_index(["123_1.log", "123_1.log", "123_2.log"])
    for name in ["123_1.log", "123_2.log"]:
        server.serve_file(name, file_body(name))
    run_pass(downloader)
    assert requested_logs(server) == ["/123_456/123_1.log", "/123_456/123_2.log"]


def test_malformed_names_are_reported_in_the_log(downloader, server, caplog):
    server.serve_index(["123_1.log", "garbage"])
    server.serve_file("123_1.log", file_body("123_1.log"))
    with caplog.at_level("WARNING", logger="logsDownloader"):
        run_pass(downloader)
    assert any("Ignoring 1 malformed names" in record.getMessage() for record in caplog.records)


def test_nothing_to_do_waits_before_asking_again(downloader, server, clock):
    serve_files(server, NAMES)
    run_pass(downloader)
    before = clock.now()
    run_pass(downloader)
    assert clock.now() - before == 3


def test_an_aborted_pass_waits_before_the_next_one(downloader, server, clock):
    serve_files(server, NAMES)
    server.serve("/123_456/123_1.log", Reply(status=401))
    before = clock.now()
    run_pass(downloader)
    assert clock.now() - before >= 5


def test_a_failing_index_download_is_logged_and_retried_after_a_pause(downloader, clock, caplog):
    class StopAfterSleep:
        def __init__(self, inner, target):
            self.inner, self.target, self.sleeps = inner, target, []

        def now(self):
            return self.inner.now()

        def sleep(self, seconds):
            self.sleeps.append(seconds)
            self.target.RUNNING = False

    wrapper = StopAfterSleep(clock, downloader)
    downloader.clock = wrapper
    with caplog.at_level("ERROR", logger="logsDownloader"):
        downloader.get_index_file()
    assert wrapper.sleeps == [5]
    assert any("Index file does not yet exist" in record.getMessage() for record in caplog.records)


def test_a_stalled_pass_is_logged_as_an_error(downloader, server, caplog):
    server.serve_index(["123_1.log"])
    server.serve("/123_456/123_1.log", Reply(status=500))
    with caplog.at_level("ERROR", logger="logsDownloader"):
        run_pass(downloader)
    assert any("stalled" in record.getMessage() for record in caplog.records)


def test_a_missing_option_in_the_settings_file_names_the_option(workspace, clock):
    (workspace.config / "Settings.Config").write_text("[SETTINGS]\nIMPERVA_API_ID=x\n")
    with pytest.raises(SystemExit, match="(?i)imperva_api_key"):
        LogsDownloader(str(workspace.config), str(workspace.logs), "INFO", clock)


def test_four_workers_are_used_when_nothing_is_configured(make_downloader, server):
    downloader = make_downloader()
    assert downloader.settings.workers == 4
    assert downloader.file_downloader.https.connection_pool_kw["maxsize"] == 4
    names = ["123_{}.log".format(number) for number in range(1, 17)]
    serve_files(server, names)
    for name in names:
        server.serve("/123_456/" + name, Reply(body=file_body(name), delay=0.05))
    run_pass(downloader)
    assert 2 <= server.max_in_flight <= 4


def test_the_effective_download_settings_are_logged_at_startup(make_downloader, caplog):
    with caplog.at_level("INFO", logger="logsDownloader"):
        make_downloader(workers=6, give_up_seconds=120, refresh_every=50)
    assert any("Download settings: workers=6 give_up_seconds=120 refresh_every=50" in record.getMessage()
               for record in caplog.records)
