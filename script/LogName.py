import re

PATTERN = re.compile(r"\d+_\d+\.log")


class LogName:
    @staticmethod
    def starts_valid(text):
        return PATTERN.match(text) is not None

    @staticmethod
    def is_valid(name):
        return PATTERN.fullmatch(name) is not None

    @staticmethod
    def counter(name):
        return int(name.rstrip("\r\n").rsplit("_", 1)[1].split(".")[0])
