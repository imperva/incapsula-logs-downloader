import pytest

from DownloadErrors import ServerError

from LogsFileIndex import LogsFileIndex
from fake_server import Reply


def build_index(downloader):
    return downloader.logs_file_index


def test_download_stores_names_in_order(downloader, server):
    server.serve_index(["123_1.log", "123_2.log", "123_3.log"])
    index = build_index(downloader)
    index.download()
    assert index.indexed_logs() == ["123_1.log", "123_2.log", "123_3.log"]


def test_download_writes_local_copy(downloader, server, workspace):
    server.serve_index(["123_1.log"])
    build_index(downloader).download()
    assert (workspace.config / "logs.index").read_text() == "123_1.log\n"


def test_missing_index_raises_not_yet_exists(downloader):
    with pytest.raises(Exception, match="does not yet exist"):
        build_index(downloader).download()


def test_server_error_on_the_index_is_propagated(downloader, server):
    server.serve("/123_456/logs.index", Reply(status=503))
    with pytest.raises(ServerError):
        build_index(downloader).download()


def test_malformed_index_raises(downloader, server):
    server.serve("/123_456/logs.index", Reply(body=b"not an index\n"))
    with pytest.raises(Exception, match="pattern validation failed"):
        build_index(downloader).download()


@pytest.mark.parametrize("name,expected", [
    ("123_456.log", True),
    ("123_456.log\n", True),
    ("abc.log", False),
    ("123.log", False),
    ("", False),
    ("x123_456.log", False),
])
def test_log_file_name_format(name, expected):
    assert LogsFileIndex.validate_log_file_format(name) is expected
