import pytest

from DownloadErrors import (ConnectionFailure, NotFoundError, RateLimitedError, ServerError,
                            UnauthorizedError)
from DownloadOutcome import FailureCause
from DownloadTask import DownloadTask


class FakeDownloader:
    def __init__(self, result):
        self.result = result
        self.urls = []

    def request_file_content(self, url):
        self.urls.append(url)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeDecryptor:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def decrypt(self, content, _name):
        if self.error:
            raise self.error
        return content if self.result is None else self.result


class FakeSaver:
    def __init__(self, error=None):
        self.error = error
        self.saved = []

    def save(self, name, text):
        if self.error:
            raise self.error
        self.saved.append((name, text))


def build(downloader, decryptor=None, saver=None, logger=None):
    return DownloadTask("http://host/1_2/", downloader, decryptor or FakeDecryptor(), saver or FakeSaver(), logger)


def test_success_saves_the_decoded_text(silent_logger):
    saver = FakeSaver()
    downloader = FakeDownloader(b"hello\n")
    outcome = build(downloader, saver=saver, logger=silent_logger)("1_5.log")
    assert outcome.succeeded and outcome.name == "1_5.log"
    assert saver.saved == [("1_5.log", "hello\n")]
    assert downloader.urls == ["http://host/1_2/1_5.log"]


@pytest.mark.parametrize("error,cause", [
    (NotFoundError("x"), FailureCause.NOT_FOUND),
    (UnauthorizedError("x"), FailureCause.UNAUTHORIZED),
    (ServerError(503), FailureCause.SERVER_ERROR),
    (ConnectionFailure("x"), FailureCause.CONNECTION),
])
def test_download_errors_map_to_causes(error, cause, silent_logger):
    saver = FakeSaver()
    outcome = build(FakeDownloader(error), saver=saver, logger=silent_logger)("1_5.log")
    assert outcome.cause is cause and not outcome.succeeded
    assert saver.saved == []


def test_rate_limit_carries_retry_after(silent_logger):
    outcome = build(FakeDownloader(RateLimitedError(12)), logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.RATE_LIMITED and outcome.retry_after == 12


def test_empty_body_is_a_failure_and_nothing_is_saved(silent_logger):
    saver = FakeSaver()
    outcome = build(FakeDownloader(b""), saver=saver, logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.EMPTY_BODY
    assert saver.saved == []


def test_decrypt_failure_is_reported(silent_logger):
    outcome = build(FakeDownloader(b"x"), decryptor=FakeDecryptor(error=Exception("bad key")),
                    logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.DECRYPT


def test_undecodable_text_is_a_decrypt_failure(silent_logger):
    outcome = build(FakeDownloader(b"x"), decryptor=FakeDecryptor(result=b"\xff\xfe"), logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.DECRYPT


def test_save_failure_is_reported(silent_logger):
    outcome = build(FakeDownloader(b"x"), saver=FakeSaver(error=OSError("disk full")),
                    logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.SAVE


def test_an_unexpected_error_never_escapes(silent_logger):
    outcome = build(FakeDownloader(b"x"), saver=FakeSaver(error=RuntimeError("boom")),
                    logger=silent_logger)("1_5.log")
    assert outcome.cause is FailureCause.UNEXPECTED
