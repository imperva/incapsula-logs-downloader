import threading

import pytest

from fake_server import Reply
from helpers import completed_ids, file_body, run_pass
from process_helpers import wait_until

pytestmark = pytest.mark.soak

FILES = 3000


def download_threads():
    return [thread.name for thread in threading.enumerate() if thread.name.startswith("download")]


def test_a_large_backlog_is_downloaded_exactly_once_over_many_index_refreshes(make_downloader, server, workspace):
    names = ["123_{}.log".format(number) for number in range(1, FILES + 1)]
    server.serve_index(names)
    for name in names:
        server.serve("/123_456/" + name, Reply(body=file_body(name)))
    downloader = make_downloader(workers=16, refresh_every=250)
    passes = 0
    while len(completed_ids(workspace)) < FILES and passes < 40:
        run_pass(downloader)
        passes += 1
    assert passes >= 12
    ids = completed_ids(workspace)
    assert len(ids) == len(set(ids)) == FILES
    assert len(list(workspace.process.iterdir())) == FILES
    requested = [path for path in server.paths_requested() if path.endswith(".log")]
    assert len(requested) == FILES
    assert server.connections <= 40
    assert wait_until(lambda: not download_threads(), timeout=10)
    assert list(workspace.incoming.iterdir()) == []
