import os
import stat

import pytest

from LogFileSaver import LogFileSaver


@pytest.fixture
def saver(workspace):
    workspace.incoming.mkdir()
    workspace.process.mkdir()
    return LogFileSaver(str(workspace.incoming), str(workspace.process))


def test_saves_text_into_the_process_directory(saver, workspace):
    saver.save("123_1.log", "line one\nline two\n")
    assert (workspace.process / "123_1.log").read_text() == "line one\nline two\n"


def test_leaves_nothing_behind_in_the_incoming_directory(saver, workspace):
    saver.save("123_1.log", "x\n")
    assert list(workspace.incoming.iterdir()) == []


def test_replaces_an_existing_file(saver, workspace):
    (workspace.process / "123_1.log").write_text("old")
    saver.save("123_1.log", "new")
    assert (workspace.process / "123_1.log").read_text() == "new"


def test_a_stale_temporary_file_does_not_block_saving(saver, workspace):
    (workspace.incoming / "123_1.log.tmp").write_text("stale")
    saver.save("123_1.log", "fresh")
    assert (workspace.process / "123_1.log").read_text() == "fresh"


def test_failure_removes_the_temporary_file_and_raises(saver, workspace, monkeypatch):
    monkeypatch.setattr(os, "replace", lambda source, target: (_ for _ in ()).throw(OSError("rename")))
    with pytest.raises(OSError):
        saver.save("123_1.log", "x")
    assert list(workspace.incoming.iterdir()) == []
    assert list(workspace.process.iterdir()) == []


def test_missing_process_directory_raises_and_cleans_up(workspace):
    workspace.incoming.mkdir()
    saver = LogFileSaver(str(workspace.incoming), str(workspace.process))
    with pytest.raises(OSError):
        saver.save("123_1.log", "x")
    assert list(workspace.incoming.iterdir()) == []


def test_non_ascii_text_round_trips(saver, workspace):
    saver.save("123_1.log", "café ş\n")
    assert (workspace.process / "123_1.log").read_text(encoding="utf-8") == "café ş\n"


def test_saved_file_has_the_permissions_of_an_ordinarily_created_file(saver, workspace):
    saver.save("123_1.log", "x\n")
    ordinary = workspace.process / "ordinary.txt"
    with open(ordinary, "w") as handle:
        handle.write("x")
    assert stat.S_IMODE((workspace.process / "123_1.log").stat().st_mode) == stat.S_IMODE(ordinary.stat().st_mode)


def test_temporary_file_is_written_in_incoming_and_renamed_into_process(saver, workspace, monkeypatch):
    moves = []
    real_replace = os.replace

    def spy(source, target):
        moves.append((os.path.dirname(source), os.path.dirname(target)))
        return real_replace(source, target)

    monkeypatch.setattr(os, "replace", spy)
    saver.save("123_1.log", "x\n")
    assert moves == [(str(workspace.incoming), str(workspace.process))]


def test_file_and_directory_are_flushed_to_disk(saver, monkeypatch):
    synced_directories = []
    real_fsync = os.fsync

    def spy(descriptor):
        synced_directories.append(stat.S_ISDIR(os.fstat(descriptor).st_mode))
        return real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", spy)
    saver.save("123_1.log", "x\n")
    assert synced_directories == [False, True]
