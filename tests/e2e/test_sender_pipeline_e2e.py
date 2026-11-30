import signal
import sys

import pytest

from fake_server import Reply
from helpers import completed_ids
from process_helpers import start_process, wait_until
from receivers import TcpReceiver
from settings_file import write_settings
from tls_material import generate_certificate, server_context

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")

FILES = 24
EVENTS_PER_FILE = 5


def events_of(file_number):
    return ["CEF:0|Incapsula|SIEMintegration|1|1|Alert|0| fileId={}-{} start=1700000000000 "
            "sourceServiceName=site.example.com\n".format(file_number, event) for event in range(EVENTS_PER_FILE)]


def serve_event_files(server):
    names = ["123_{}.log".format(number) for number in range(1, FILES + 1)]
    server.serve_index(names)
    for number, name in enumerate(names, start=1):
        server.serve("/123_456/" + name, Reply(body="".join(events_of(number)).encode("utf-8")))
    return names


def received_ids(receiver):
    tokens = [token for line in receiver.lines() for token in line.split()]
    return sorted(token.split("=")[1] for token in tokens if token.startswith("fileId="))


def expected_ids():
    return sorted("{}-{}".format(number, event) for number in range(1, FILES + 1) for event in range(EVENTS_PER_FILE))


@pytest.mark.parametrize("secure", ["NO", "YES"])
def test_every_event_reaches_the_syslog_collector_exactly_once(secure, server, workspace, tmp_path):
    receiver = TcpReceiver(server_context(*generate_certificate(tmp_path))) if secure == "YES" else TcpReceiver()
    receiver.start()
    serve_event_files(server)
    write_settings(workspace, server.base_url())
    environment = {"IMPERVA_SYSLOG_ENABLE": "YES", "IMPERVA_SYSLOG_ADDRESS": "127.0.0.1",
                   "IMPERVA_SYSLOG_PORT": str(receiver.port), "IMPERVA_SYSLOG_PROTO": "TCP",
                   "IMPERVA_SYSLOG_SECURE": secure}
    process = start_process(workspace, workers=4, extra_environment=environment)
    try:
        assert wait_until(lambda: len(received_ids(receiver)) >= FILES * EVENTS_PER_FILE, timeout=60)
        assert wait_until(lambda: len(list(workspace.archive.glob("*.gz"))) == FILES, timeout=30)
    finally:
        process.send_signal(signal.SIGTERM)
        exit_code = process.wait(timeout=60)
        receiver.stop()
    assert exit_code == 0
    assert received_ids(receiver) == expected_ids()
    assert list(workspace.process.iterdir()) == []
    assert len(completed_ids(workspace)) == FILES
