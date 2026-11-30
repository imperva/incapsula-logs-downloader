import signal
import sys
import time

import pytest

from fake_server import Reply
from process_helpers import start_process
from settings_file import write_settings

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX resource limits and signals")

LIMIT_BYTES = 64 * 1024
LIMIT_BLOCKS = 128


def test_files_that_cannot_be_written_leave_nothing_behind_and_do_not_hammer_the_server(server, workspace):
    names = ["123_{}.log".format(number) for number in range(1, 7)]
    server.serve_index(names)
    for name in names:
        server.serve("/123_456/" + name, Reply(body=b"x" * (3 * LIMIT_BYTES)))
    write_settings(workspace, server.base_url())
    process = start_process(workspace, workers=4, file_size_limit_blocks=LIMIT_BLOCKS)
    try:
        time.sleep(8)
        assert process.poll() is None
        assert list(workspace.process.iterdir()) == []
        assert list(workspace.incoming.iterdir()) == []
        assert not (workspace.config / "complete.log").exists() or (workspace.config / "complete.log").read_text() == ""
        requested = [path for path in server.paths_requested() if path.endswith(".log")]
        assert 6 <= len(requested) <= 150
    finally:
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=60) == 0
