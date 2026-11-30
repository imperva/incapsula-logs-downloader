from fake_server import Reply
from helpers import completed_ids, file_body, run_pass, serve_files


def test_one_undecodable_file_does_not_block_the_following_files(downloader, server, workspace):
    server.serve_index(["123_1.log", "123_2.log", "123_3.log"])
    server.serve_file("123_1.log", b"\xff\xfe\xfd")
    server.serve_file("123_2.log", file_body("123_2.log"))
    server.serve_file("123_3.log", file_body("123_3.log"))
    run_pass(downloader)
    assert sorted(completed_ids(workspace)) == ["2", "3"]
    assert not (workspace.process / "123_1.log").exists()


def test_names_never_downloaded_are_not_recorded_when_others_age_out(make_downloader, server, workspace):
    (workspace.config / "complete.log").write_text("1\n")
    server.serve_index(["123_2.log", "123_3.log"])
    run_pass(make_downloader())
    assert completed_ids(workspace) == []


def test_empty_response_body_is_a_failed_download(downloader, server, workspace):
    server.serve_index(["123_1.log"])
    server.serve("/123_456/123_1.log", Reply(body=b""))
    run_pass(downloader)
    assert completed_ids(workspace) == []
    assert not (workspace.process / "123_1.log").exists()


def test_leftover_temporary_file_does_not_mark_a_name_complete_without_content(downloader, server, workspace):
    serve_files(server, ["123_1.log"])
    (workspace.incoming / "123_1.log.tmp").write_text("stale")
    run_pass(downloader)
    assert completed_ids(workspace) == ["1"]
    assert (workspace.process / "123_1.log").read_bytes() == file_body("123_1.log")


def test_empty_complete_log_yields_no_missed_indexes(make_downloader, workspace):
    (workspace.config / "complete.log").write_text("")
    assert make_downloader().complete_log.missing_between_first_and_last() == []


def test_unterminated_last_line_of_complete_log_is_not_trusted(make_downloader, server, workspace):
    (workspace.config / "complete.log").write_text("1\n2")
    serve_files(server, ["123_1.log", "123_2.log"])
    run_pass(make_downloader())
    assert server.paths_requested().count("/123_456/123_2.log") == 1
