from dataclasses import dataclass

MAX_WORKERS = 16
DEFAULT_WORKERS = 4
DEFAULT_GIVE_UP_SECONDS = 300
DEFAULT_REFRESH_EVERY = 1000


class InvalidConfiguration(ValueError):
    pass


def _parse_positive_int(name, raw, default, maximum=None):
    text = "" if raw is None else str(raw).strip()
    if text == "":
        return default
    try:
        value = int(text)
    except ValueError as error:
        raise InvalidConfiguration("{} must be a whole number, got '{}'".format(name, text)) from error
    if value < 1:
        raise InvalidConfiguration("{} must be at least 1, got {}".format(name, value))
    if maximum is not None and value > maximum:
        raise InvalidConfiguration("{} must be at most {}, got {}".format(name, maximum, value))
    return value


@dataclass(frozen=True)
class DownloadSettings:
    workers: int = DEFAULT_WORKERS
    give_up_seconds: int = DEFAULT_GIVE_UP_SECONDS
    refresh_every: int = DEFAULT_REFRESH_EVERY

    @staticmethod
    def from_config(config):
        return DownloadSettings(
            workers=_parse_positive_int("IMPERVA_DOWNLOAD_WORKERS", config.DOWNLOAD_WORKERS,
                                        DEFAULT_WORKERS, MAX_WORKERS),
            give_up_seconds=_parse_positive_int("IMPERVA_DOWNLOAD_GIVE_UP_SECONDS",
                                                config.DOWNLOAD_GIVE_UP_SECONDS, DEFAULT_GIVE_UP_SECONDS),
            refresh_every=_parse_positive_int("IMPERVA_DOWNLOAD_REFRESH_EVERY",
                                              config.DOWNLOAD_REFRESH_EVERY, DEFAULT_REFRESH_EVERY),
        )
