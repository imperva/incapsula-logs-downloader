import logging

import pytest

from Config import Config
from settings_file import SETTINGS

FILE_VALUES = "IMPERVA_DOWNLOAD_WORKERS=6\nIMPERVA_DOWNLOAD_GIVE_UP_SECONDS=120\nIMPERVA_DOWNLOAD_REFRESH_EVERY=50\n"


def write(workspace, extra=""):
    text = SETTINGS.format(base_url="http://x/1_2/", incoming=workspace.incoming, process=workspace.process,
                           archive=workspace.archive) + extra
    (workspace.config / "Settings.Config").write_text(text)


def read(workspace):
    return Config(str(workspace.config), logging.getLogger("tests.config")).read()


def download_values(config):
    return config.DOWNLOAD_WORKERS, config.DOWNLOAD_GIVE_UP_SECONDS, config.DOWNLOAD_REFRESH_EVERY


def test_download_settings_default_to_blank_when_absent(workspace):
    write(workspace)
    assert download_values(read(workspace)) == ("", "", "")


def test_download_settings_are_read_from_the_settings_file(workspace):
    write(workspace, FILE_VALUES)
    assert download_values(read(workspace)) == ("6", "120", "50")


def test_environment_overrides_the_settings_file(workspace, monkeypatch):
    write(workspace, FILE_VALUES)
    monkeypatch.setenv("IMPERVA_DOWNLOAD_WORKERS", "3")
    monkeypatch.setenv("IMPERVA_DOWNLOAD_GIVE_UP_SECONDS", "90")
    monkeypatch.setenv("IMPERVA_DOWNLOAD_REFRESH_EVERY", "10")
    assert download_values(read(workspace)) == ("3", "90", "10")


def test_missing_settings_file_is_reported(workspace):
    with pytest.raises(Exception, match="configuration file"):
        read(workspace)
