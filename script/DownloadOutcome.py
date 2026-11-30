from dataclasses import dataclass
from enum import Enum
from typing import Optional


class FailureCause(Enum):
    NOT_FOUND = "not_found"
    UNAUTHORIZED = "unauthorized"
    RATE_LIMITED = "rate_limited"
    SERVER_ERROR = "server_error"
    CONNECTION = "connection"
    EMPTY_BODY = "empty_body"
    DECRYPT = "decrypt"
    SAVE = "save"
    UNEXPECTED = "unexpected"


@dataclass(frozen=True)
class DownloadOutcome:
    name: str
    cause: Optional[FailureCause] = None
    retry_after: Optional[float] = None

    @property
    def succeeded(self):
        return self.cause is None

    @staticmethod
    def success(name):
        return DownloadOutcome(name)

    @staticmethod
    def failure(name, cause, retry_after=None):
        return DownloadOutcome(name, cause, retry_after)
