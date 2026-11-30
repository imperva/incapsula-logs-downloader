import os
import stat

import pytest

from AtomicFile import AtomicFile


def test_write_text_and_bytes_replace_the_destination(tmp_path):
    destination = tmp_path / "out.txt"
    AtomicFile.write_text(str(tmp_path), str(destination), "café\n")
    assert destination.read_text(encoding="utf-8") == "café\n"
    AtomicFile.write_bytes(str(tmp_path), str(destination), b"raw")
    assert destination.read_bytes() == b"raw"


def test_temporary_names_are_unique_per_write(tmp_path, monkeypatch):
    names = []
    real_open = os.open

    def spy(path, flags, mode=0o777):
        names.append(os.path.basename(path))
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", spy)
    for _ in range(3):
        AtomicFile.write_bytes(str(tmp_path), str(tmp_path / "out.txt"), b"x")
    temporaries = [name for name in names if name.endswith(".tmp")]
    assert len(set(temporaries)) == 3
    assert all(name.startswith("out.txt.") for name in temporaries)


def test_directory_sync_failure_does_not_fail_the_write(tmp_path, monkeypatch):
    real_fsync = os.fsync

    def fsync_files_only(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError("not supported")
        return real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fsync_files_only)
    AtomicFile.write_bytes(str(tmp_path), str(tmp_path / "out.txt"), b"x")
    assert (tmp_path / "out.txt").read_bytes() == b"x"


def test_a_failed_write_leaves_neither_destination_nor_temporary(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda descriptor: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        AtomicFile.write_bytes(str(tmp_path), str(tmp_path / "out.txt"), b"x")
    assert os.listdir(tmp_path) == []


def test_remove_stale_only_touches_matching_temporaries(tmp_path):
    (tmp_path / "out.txt.1.tmp").write_text("x")
    (tmp_path / "out.txt").write_text("keep")
    (tmp_path / "out.txt.1.log").write_text("keep")
    AtomicFile.remove_stale(str(tmp_path), "out.txt")
    assert sorted(os.listdir(tmp_path)) == ["out.txt", "out.txt.1.log"]
