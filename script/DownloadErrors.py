class DownloadError(Exception):
    pass


class NotFoundError(DownloadError):
    pass


class UnauthorizedError(DownloadError):
    pass


class ServerError(DownloadError):
    def __init__(self, status):
        super().__init__("Server error {}".format(status))
        self.status = status


class ConnectionFailure(DownloadError):
    pass


class RateLimitedError(DownloadError):
    def __init__(self, retry_after=None):
        super().__init__("Rate limit error")
        self.retry_after = retry_after


class DecryptionError(Exception):
    pass


class LogsIndexError(Exception):
    pass
