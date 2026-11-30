import base64
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
import urllib3

from DownloadErrors import (ConnectionFailure, NotFoundError, RateLimitedError, ServerError,
                            UnauthorizedError)
from FileDownloader import TRANSPORT_RETRIES, FileDownloader
from fake_server import Reply


def build(config, logger, **options):
    return FileDownloader(config, logger, **options)


def fetch(config, logger, url):
    return build(config, logger).request_file_content(url)


def test_returns_body_on_200(server, downloader_config, silent_logger):
    server.serve_file("a.log", b"payload")
    assert fetch(downloader_config, silent_logger, server.base_url() + "a.log") == b"payload"


def test_sends_basic_auth_header(server, downloader_config, silent_logger):
    server.serve_file("a.log", b"payload")
    fetch(downloader_config, silent_logger, server.base_url() + "a.log")
    expected = "Basic " + base64.b64encode(b"test-id:test-key").decode("ascii")
    assert server.hits()[0].authorization == expected


def test_404_raises_not_found(server, downloader_config, silent_logger):
    with pytest.raises(NotFoundError):
        fetch(downloader_config, silent_logger, server.base_url() + "missing.log")


@pytest.mark.parametrize("status", [500, 502, 503])
def test_other_statuses_raise_server_error_carrying_the_status(status, server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(status=status))
    with pytest.raises(ServerError) as raised:
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")
    assert raised.value.status == status


def test_401_raises_unauthorized(server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(status=401))
    with pytest.raises(UnauthorizedError):
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")


@pytest.mark.parametrize("headers,expected", [
    ((("Retry-After", "7"),), 7),
    ((("Retry-After", " 12 "),), 12),
    ((), None),
    ((("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT"),), None),
    ((("Retry-After", "-5"),), None),
    ((("Retry-After", "999999"),), 3600),
])
def test_429_raises_rate_limited_with_parsed_retry_after(headers, expected, server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(status=429, headers=headers))
    with pytest.raises(RateLimitedError) as raised:
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")
    assert raised.value.retry_after == expected


def test_retry_after_is_reported_not_slept_on_inside_the_request(server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(status=429, headers=(("Retry-After", "30"),)))
    started = time.monotonic()
    with pytest.raises(RateLimitedError):
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")
    assert time.monotonic() - started < 3
    assert len(server.hits()) == 1


def test_connection_refused_raises_connection_failure(server, downloader_config, silent_logger):
    url = server.base_url() + "a.log"
    server.stop()
    with pytest.raises(ConnectionFailure, match="Connection error"):
        fetch(downloader_config, silent_logger, url)


def test_dropped_connection_raises_connection_failure(server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(drop_connection=True))
    with pytest.raises(ConnectionFailure):
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")


def test_truncated_body_raises_connection_failure(server, downloader_config, silent_logger):
    server.serve("/123_456/a.log", Reply(body=b"short", truncate=True))
    with pytest.raises(ConnectionFailure):
        fetch(downloader_config, silent_logger, server.base_url() + "a.log")


def test_sequential_requests_reuse_one_connection(server, downloader_config, silent_logger):
    server.serve_file("a.log", b"a")
    server.serve_file("b.log", b"b")
    downloader = build(downloader_config, silent_logger)
    downloader.request_file_content(server.base_url() + "a.log")
    downloader.request_file_content(server.base_url() + "b.log")
    assert server.connections == 1


def test_parallel_requests_get_their_own_bodies_over_bounded_connections(server, downloader_config, silent_logger):
    names = ["{}.log".format(number) for number in range(40)]
    for name in names:
        server.serve("/123_456/" + name, Reply(body=name.encode("utf-8") * 500, delay=0.01))
    downloader = build(downloader_config, silent_logger, pool_size=8)
    with ThreadPoolExecutor(max_workers=8) as executor:
        bodies = list(executor.map(lambda name: downloader.request_file_content(server.base_url() + name), names))
    assert bodies == [name.encode("utf-8") * 500 for name in names]
    assert server.connections <= 8


class _GatedResponse:
    def __init__(self, body, on_first_status):
        self.data = body
        self._on_first_status = on_first_status
        self._status_read = False

    @property
    def status(self):
        if not self._status_read:
            self._status_read = True
            self._on_first_status()
        return 200

    @staticmethod
    def close():
        return None


class _FakeHttps:
    def __init__(self):
        self.responses = {}

    def request(self, _method, url, **_options):
        return self.responses[url]


def test_concurrent_requests_never_exchange_bodies(downloader_config, silent_logger):
    downloader = build(downloader_config, silent_logger)
    fake = _FakeHttps()
    downloader.https = fake
    second_result = {}

    def run_second():
        second_result["body"] = downloader.request_file_content("second")

    def interleave():
        thread = threading.Thread(target=run_second)
        thread.start()
        thread.join()

    fake.responses["first"] = _GatedResponse(b"first-body", interleave)
    fake.responses["second"] = _GatedResponse(b"second-body", lambda: None)
    assert downloader.request_file_content("first") == b"first-body"
    assert second_result["body"] == b"second-body"


def config_for(use_proxy, use_ca):
    return SimpleNamespace(API_ID="i", API_KEY="k", USE_PROXY=use_proxy, USE_CUSTOM_CA_FILE=use_ca,
                           PROXY_SERVER="http://proxy.example:3128", CUSTOM_CA_FILE="/etc/ca.pem")


@pytest.mark.parametrize("use_proxy,use_ca,proxied,ca", [
    ("NO", "NO", False, False),
    ("NO", "YES", False, True),
    ("YES", "NO", True, False),
    ("YES", "YES", True, True),
    ("", "", False, False),
    ("YES", "", False, False),
    ("", "YES", False, False),
])
def test_manager_choice_follows_the_proxy_and_ca_settings(use_proxy, use_ca, proxied, ca, silent_logger):
    downloader = build(config_for(use_proxy, use_ca), silent_logger, pool_size=5)
    kwargs = downloader.https.connection_pool_kw
    assert isinstance(downloader.https, urllib3.ProxyManager) is proxied
    assert kwargs.get("ca_certs") == ("/etc/ca.pem" if ca else None)
    assert kwargs["cert_reqs"] == "CERT_REQUIRED"
    assert kwargs["maxsize"] == 5
    assert kwargs["timeout"] == 20


def test_transport_retries_do_not_sleep_on_retry_after_and_keep_three_attempts():
    assert TRANSPORT_RETRIES.total == 3
    assert TRANSPORT_RETRIES.respect_retry_after_header is False
    assert not TRANSPORT_RETRIES.status_forcelist
