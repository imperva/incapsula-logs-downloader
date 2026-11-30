from types import SimpleNamespace

import pytest

from DownloadErrors import ConnectionFailure
from FileDownloader import FileDownloader
from fake_server import ScriptedServer
from forward_proxy import ForwardProxy
from tls_material import generate_certificate, server_context


@pytest.fixture
def certificate(tmp_path):
    return generate_certificate(tmp_path)


@pytest.fixture
def https_server(certificate):
    scripted = ScriptedServer(server_context(*certificate)).start()
    scripted.serve_file("a.log", b"secure-payload")
    yield scripted
    scripted.stop()


@pytest.fixture
def proxy():
    forward = ForwardProxy().start()
    yield forward
    forward.stop()


def config(use_proxy="NO", proxy_server="", use_ca="NO", ca_file=""):
    return SimpleNamespace(API_ID="test-id", API_KEY="test-key", USE_PROXY=use_proxy, PROXY_SERVER=proxy_server,
                           USE_CUSTOM_CA_FILE=use_ca, CUSTOM_CA_FILE=ca_file)


def fetch(settings, silent_logger, url):
    return FileDownloader(settings, silent_logger).request_file_content(url)


def test_a_self_signed_server_is_rejected_by_default(https_server, silent_logger):
    with pytest.raises(ConnectionFailure):
        fetch(config(), silent_logger, https_server.base_url() + "a.log")


def test_a_custom_ca_file_makes_the_self_signed_server_acceptable(https_server, certificate, silent_logger):
    settings = config(use_ca="YES", ca_file=str(certificate[0]))
    assert fetch(settings, silent_logger, https_server.base_url() + "a.log") == b"secure-payload"


def test_a_custom_ca_that_did_not_issue_the_server_certificate_is_rejected(
        https_server, tmp_path_factory, silent_logger):
    other_certificate, _ = generate_certificate(tmp_path_factory.mktemp("other"))
    settings = config(use_ca="YES", ca_file=str(other_certificate))
    with pytest.raises(ConnectionFailure):
        fetch(settings, silent_logger, https_server.base_url() + "a.log")


def test_plain_http_goes_through_a_forward_proxy(server, proxy, silent_logger):
    server.serve_file("a.log", b"proxied")
    settings = config(use_proxy="YES", proxy_server=proxy.url)
    assert fetch(settings, silent_logger, server.base_url() + "a.log") == b"proxied"
    assert proxy.requests() == ["GET " + server.base_url() + "a.log"]


def test_https_goes_through_a_connect_proxy_and_still_verifies_the_certificate(https_server, certificate, proxy,
                                                                                silent_logger):
    settings = config(use_proxy="YES", proxy_server=proxy.url, use_ca="YES", ca_file=str(certificate[0]))
    assert fetch(settings, silent_logger, https_server.base_url() + "a.log") == b"secure-payload"
    assert proxy.requests() == ["CONNECT 127.0.0.1:{}".format(https_server.port)]


def test_https_through_a_proxy_without_the_ca_is_rejected(https_server, proxy, silent_logger):
    settings = config(use_proxy="YES", proxy_server=proxy.url)
    with pytest.raises(ConnectionFailure):
        fetch(settings, silent_logger, https_server.base_url() + "a.log")


def test_a_dead_proxy_is_a_connection_failure(server, silent_logger):
    settings = config(use_proxy="YES", proxy_server="http://127.0.0.1:1")
    with pytest.raises(ConnectionFailure):
        fetch(settings, silent_logger, server.base_url() + "a.log")
