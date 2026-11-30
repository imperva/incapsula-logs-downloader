import os
import stat

import pytest

from CompleteLog import CompleteLog


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "complete.log")


@pytest.fixture
def log(path, silent_logger):
    return CompleteLog(path, silent_logger)


def read(path):
    with open(path) as source:
        return source.read()


def test_missing_file_loads_as_empty(log):
    log.load()
    assert len(log) == 0


def test_load_ignores_blank_non_numeric_and_negative_lines(path, log):
    with open(path, "w") as target:
        target.write("1\n\nabc\n-3\n 2 \n7\n")
    log.load()
    assert [counter for counter in range(10) if counter in log] == [1, 2, 7]


def test_load_drops_and_removes_an_unterminated_last_line(path, log):
    with open(path, "w") as target:
        target.write("1\n2\n34")
    log.load()
    assert 34 not in log and 2 in log
    assert read(path) == "1\n2\n"


def test_load_of_a_terminated_file_does_not_rewrite_it(path, log, monkeypatch):
    with open(path, "w") as target:
        target.write("1\n2\n")
    monkeypatch.setattr(CompleteLog, "_rewrite", lambda self, counters: pytest.fail("rewritten"))
    log.load()


def test_load_of_an_empty_file_is_empty(path, log):
    open(path, "w").close()
    log.load()
    assert len(log) == 0


def test_record_appends_and_survives_a_reload(path, log, silent_logger):
    log.record(5)
    log.record(6)
    reloaded = CompleteLog(path, silent_logger)
    reloaded.load()
    assert 5 in reloaded and 6 in reloaded
    assert read(path) == "5\n6\n"


def test_record_is_idempotent(path, log):
    log.record(5)
    log.record(5)
    assert read(path) == "5\n"


def test_record_failure_propagates_and_is_not_remembered(log, monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda descriptor: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        log.record(5)
    assert 5 not in log


def test_prune_keeps_only_listed_counters_and_rewrites_sorted(path, log):
    for counter in (3, 1, 2, 9):
        log.record(counter)
    removed = log.prune([2, 3, 4])
    assert removed == 2
    assert read(path) == "2\n3\n"
    assert os.listdir(os.path.dirname(path)) == ["complete.log"]


def test_prune_without_changes_does_not_rewrite(log, monkeypatch):
    log.record(1)
    monkeypatch.setattr(CompleteLog, "_rewrite", lambda self, counters: pytest.fail("rewritten"))
    assert log.prune([1, 2]) == 0


def test_failed_prune_keeps_file_and_memory_intact(path, log, monkeypatch):
    for counter in (1, 2, 3):
        log.record(counter)
    monkeypatch.setattr(os, "replace", lambda source, target: (_ for _ in ()).throw(OSError("rename")))
    with pytest.raises(OSError):
        log.prune([3])
    assert read(path) == "1\n2\n3\n"
    assert 1 in log and 2 in log
    assert os.listdir(os.path.dirname(path)) == ["complete.log"]


def test_missing_between_first_and_last(log):
    assert log.missing_between_first_and_last() == []
    for counter in (3, 4, 7):
        log.record(counter)
    assert log.missing_between_first_and_last() == [5, 6]


def test_rewritten_file_has_the_permissions_of_an_ordinarily_created_file(path, log, tmp_path):
    log.record(1)
    log.record(2)
    log.prune([2])
    ordinary = tmp_path / "ordinary.txt"
    with open(ordinary, "w") as handle:
        handle.write("x")
    assert stat.S_IMODE(os.stat(path).st_mode) == stat.S_IMODE(ordinary.stat().st_mode)


@pytest.mark.parametrize("line", ["²", "①", "１２", "9" * 5000, "1 2", "0x10", "1e3"])
def test_lines_that_are_not_plain_ascii_counters_are_ignored(line, path, log):
    with open(path, "w", encoding="utf-8") as target:
        target.write("7\n{}\n8\n".format(line))
    log.load()
    assert [counter for counter in range(20) if counter in log] == [7, 8]


def test_bytes_that_are_not_utf8_are_ignored(path, log):
    with open(path, "wb") as target:
        target.write(b"7\n\xff\xfe\n8\n")
    log.load()
    assert 7 in log and 8 in log


def test_stale_rewrite_temporaries_are_removed_on_load(log, tmp_path):
    stale = tmp_path / "complete.log.deadbeef.tmp"
    unrelated = tmp_path / "other.log.deadbeef.tmp"
    stale.write_text("x")
    unrelated.write_text("x")
    log.load()
    assert not stale.exists() and unrelated.exists()


def test_gap_report_is_capped_so_a_huge_gap_cannot_exhaust_memory(log):
    log.record(1)
    log.record(10 ** 12)
    assert len(log.missing_between_first_and_last(limit=5)) == 5
    assert log.missing_between_first_and_last(limit=5) == [2, 3, 4, 5, 6]
