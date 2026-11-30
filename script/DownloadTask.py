from DownloadErrors import (ConnectionFailure, NotFoundError, RateLimitedError, ServerError,
                            UnauthorizedError)
from DownloadOutcome import DownloadOutcome, FailureCause


class DownloadTask:
    def __init__(self, base_url, file_downloader, decryptor, saver, logger):
        self._base_url = base_url
        self._file_downloader = file_downloader
        self._decryptor = decryptor
        self._saver = saver
        self._logger = logger

    def __call__(self, name):
        try:
            return self._run(name)
        except Exception:
            self._logger.exception("Unexpected error handling %s", name)
            return DownloadOutcome.failure(name, FailureCause.UNEXPECTED)

    def _run(self, name):
        try:
            content = self._file_downloader.request_file_content(self._base_url + name)
        except NotFoundError:
            return DownloadOutcome.failure(name, FailureCause.NOT_FOUND)
        except UnauthorizedError:
            return DownloadOutcome.failure(name, FailureCause.UNAUTHORIZED)
        except RateLimitedError as error:
            return DownloadOutcome.failure(name, FailureCause.RATE_LIMITED, error.retry_after)
        except ServerError:
            return DownloadOutcome.failure(name, FailureCause.SERVER_ERROR)
        except ConnectionFailure:
            return DownloadOutcome.failure(name, FailureCause.CONNECTION)
        if not content:
            self._logger.error("Empty response body for %s", name)
            return DownloadOutcome.failure(name, FailureCause.EMPTY_BODY)
        try:
            text = self._decryptor.decrypt(content, name).decode("utf-8")
        except Exception as error:
            self._logger.error("Decrypting %s: %s", name, error)
            return DownloadOutcome.failure(name, FailureCause.DECRYPT)
        try:
            self._saver.save(name, text)
        except OSError as error:
            self._logger.error("Saving %s: %s", name, error)
            return DownloadOutcome.failure(name, FailureCause.SAVE)
        return DownloadOutcome.success(name)
