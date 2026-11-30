import os

from AtomicFile import AtomicFile


MAX_REPORTED_GAPS = 100000


class CompleteLog:
    def __init__(self, path, logger):
        self._path = path
        self._logger = logger
        self._counters = set()

    def load(self):
        self._counters = set()
        AtomicFile.remove_stale(os.path.dirname(self._path) or ".", os.path.basename(self._path))
        if not os.path.exists(self._path):
            return
        with open(self._path, "rb") as source:
            content = source.read().decode("utf-8", errors="replace")
        lines = content.split("\n")
        torn_tail = lines.pop() != ""
        parsed = (self._parse_counter(line) for line in lines)
        self._counters = {counter for counter in parsed if counter is not None}
        if torn_tail:
            self._logger.warning("Dropping an unterminated last line in %s", self._path)
            self._rewrite(self._counters)

    @staticmethod
    def _parse_counter(line):
        text = line.strip()
        if not (text.isascii() and text.isdigit()):
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def __contains__(self, counter):
        return counter in self._counters

    def __len__(self):
        return len(self._counters)

    def record(self, counter):
        if counter in self._counters:
            return
        with open(self._path, "ab") as target:
            target.write("{}\n".format(counter).encode("utf-8"))
            target.flush()
            os.fsync(target.fileno())
        self._counters.add(counter)

    def prune(self, counters_still_listed):
        kept = self._counters & set(counters_still_listed)
        if kept == self._counters:
            return 0
        removed = len(self._counters) - len(kept)
        self._rewrite(kept)
        self._counters = kept
        return removed

    def missing_between_first_and_last(self, limit=MAX_REPORTED_GAPS):
        ordered = sorted(self._counters)
        gaps = []
        for previous, current in zip(ordered, ordered[1:], strict=False):
            for counter in range(previous + 1, current):
                if len(gaps) >= limit:
                    return gaps
                gaps.append(counter)
        return gaps

    def _rewrite(self, counters):
        content = "".join("{}\n".format(counter) for counter in sorted(counters)).encode("utf-8")
        AtomicFile.write_bytes(os.path.dirname(self._path) or ".", self._path, content)
