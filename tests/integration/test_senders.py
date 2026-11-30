import json
import logging
import socket
from types import SimpleNamespace

import pytest

from HttpClient import HttpClient
from SyslogClient import SyslogClient
from SyslogClientCustom import SyslogClientCustom
from fake_server import Reply
from receivers import TcpReceiver, UdpReceiver
from tls_material import generate_certificate, server_context

LOGGER = logging.getLogger("tests.senders")


def cef(number, kind="Alert"):
    return ("CEF:0|Incapsula|SIEMintegration|1|1|{}|0| fileId={} start=1700000000000 end=1700000001000 "
            "sourceServiceName=site{}.example.com cs1=value\n").format(kind, number, number)


@pytest.fixture
def tcp():
    receiver = TcpReceiver().start()
    yield receiver
    receiver.stop()


@pytest.fixture
def tls(tmp_path):
    certificate, key = generate_certificate(tmp_path)
    receiver = TcpReceiver(server_context(certificate, key)).start()
    yield receiver
    receiver.stop()


@pytest.fixture
def udp():
    receiver = UdpReceiver().start()
    yield receiver
    receiver.stop()


def test_plain_tcp_syslog_delivers_every_message_with_a_syslog_prefix(tcp):
    messages = [cef(number) for number in range(20)]
    assert SyslogClient("127.0.0.1", tcp.port, "TCP", LOGGER).send(messages) is True
    assert tcp.wait_for_lines(20)
    lines = tcp.lines()
    assert len(lines) == 20
    assert all(line.startswith("<30>") and " cwaf CEF:0|" in line for line in lines)
    assert "site3.example.com" in lines[3]


def test_plain_tcp_syslog_delivers_a_large_payload_completely(tcp):
    messages = [cef(number) for number in range(6000)]
    assert SyslogClient("127.0.0.1", tcp.port, "TCP", LOGGER).send(messages) is True
    assert tcp.wait_for_lines(6000)
    assert len(tcp.lines()) == 6000


def test_tls_tcp_syslog_works_without_the_removed_ssl_wrap_socket(tls):
    messages = [cef(number) for number in range(20)]
    assert SyslogClient("127.0.0.1", tls.port, "TCP", LOGGER, True).send(messages) is True
    assert tls.wait_for_lines(20)
    assert len(tls.lines()) == 20


def test_tls_tcp_syslog_delivers_a_large_payload_completely_even_though_the_server_sends_session_tickets(tls):
    messages = [cef(number) for number in range(6000)]
    assert SyslogClient("127.0.0.1", tls.port, "TCP", LOGGER, True).send(messages) is True
    assert tls.wait_for_lines(6000)
    assert len(tls.lines()) == 6000


def test_udp_syslog_sends_one_datagram_per_message(udp):
    messages = [cef(number) for number in range(15)]
    assert SyslogClient("127.0.0.1", udp.port, "UDP", LOGGER).send(messages) is True
    assert udp.wait_for_lines(15)
    assert len(udp.lines()) == 15


def test_tcp_syslog_to_a_closed_port_reports_failure_instead_of_raising():
    port = socket.socket()
    port.bind(("127.0.0.1", 0))
    closed = port.getsockname()[1]
    port.close()
    assert SyslogClient("127.0.0.1", closed, "TCP", LOGGER).send([cef(1)]) is None


def test_tls_syslog_to_a_server_that_is_not_tls_gives_up_after_the_timeout(tcp):
    client = SyslogClient("127.0.0.1", tcp.port, "TCP", LOGGER, True)
    client.timeout = 1
    assert client.send([cef(1)]) is None


def test_custom_syslog_skips_normal_events_and_keeps_alerts(tcp):
    messages = [cef(1), cef(2, kind="Normal"), cef(3)]
    assert SyslogClientCustom("127.0.0.1", tcp.port, "TCP", LOGGER, "fixed.host").send(messages) is True
    assert tcp.wait_for_lines(2)
    events = [line for line in tcp.lines() if "fileId=" in line]
    assert ["fileId=1" in events[0], "fileId=3" in events[1]] == [True, True]
    assert len(events) == 2
    assert all(" fixed.host cwaf " in line for line in events)


def test_custom_tls_syslog_works_without_the_removed_ssl_wrap_socket(tls):
    messages = [cef(number) for number in range(10)]
    assert SyslogClientCustom("127.0.0.1", tls.port, "TCP", LOGGER, "fixed.host", True).send(messages) is True
    assert tls.wait_for_lines(10)
    assert len([line for line in tls.lines() if "fileId=" in line]) == 10


def test_custom_udp_syslog_delivers_alerts(udp):
    assert SyslogClientCustom("127.0.0.1", udp.port, "UDP", LOGGER, "fixed.host").send([cef(1), cef(2)]) is True
    assert udp.wait_for_lines(2)


def hec_config(server):
    return SimpleNamespace(SPLUNK_HEC_IP="http://127.0.0.1", SPLUNK_HEC_PORT=str(server.port),
                           SPLUNK_HEC_TOKEN="token-123", SPLUNK_HEC_SRC_HOSTNAME="host.example",
                           SPLUNK_HEC_INDEX="imperva", SPLUNK_HEC_SOURCE="log_downloader",
                           SPLUNK_HEC_SOURCETYPE="imperva:cef")


def test_splunk_hec_posts_all_events_in_one_authorised_request(server):
    server.serve("/services/collector/event", Reply(body=b'{"text":"Success","code":0}'))
    messages = [cef(number) for number in range(5)]
    assert HttpClient(hec_config(server), LOGGER).send(messages) is True
    posts = server.posts()
    assert len(posts) == 1
    assert posts[0].headers["Authorization"] == "Splunk token-123"
    events = json.loads(posts[0].body)
    assert len(events) == 5
    assert events[0]["sourcetype"] == "imperva:cef" and events[0]["time"] == 1700000000000


def test_splunk_hec_reports_failure_on_a_server_error(server):
    server.serve("/services/collector/event", Reply(status=500))
    assert HttpClient(hec_config(server), LOGGER).send([cef(1)]) is False


def test_splunk_hec_reports_failure_when_the_server_is_down(server):
    config = hec_config(server)
    server.stop()
    assert HttpClient(config, LOGGER).send([cef(1)]) is False
