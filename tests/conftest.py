import logging
import os
import pathlib
import sys
from types import SimpleNamespace

import pytest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent.parent / "script"
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "support"))

import LogsDownloader as logs_downloader_module  # noqa: E402
from fake_clock import FakeClock  # noqa: E402
from fake_server import ScriptedServer  # noqa: E402
from settings_file import DOWNLOAD_ENVIRONMENT, write_settings  # noqa: E402

@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in [key for key in os.environ if key.startswith("IMPERVA_")]:
        monkeypatch.delenv(name)


@pytest.fixture
def server():
    scripted = ScriptedServer().start()
    yield scripted
    scripted.stop()


@pytest.fixture
def workspace(tmp_path):
    layout = SimpleNamespace(
        config=tmp_path / "config",
        incoming=tmp_path / "incoming",
        process=tmp_path / "process",
        archive=tmp_path / "archive",
        logs=tmp_path / "logs",
    )
    layout.config.mkdir()
    return layout


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def make_downloader(server, workspace, clock, monkeypatch):
    def build(**download_settings):
        for key, value in download_settings.items():
            monkeypatch.setenv(DOWNLOAD_ENVIRONMENT[key], str(value))
        write_settings(workspace, server.base_url())
        return logs_downloader_module.LogsDownloader(str(workspace.config), str(workspace.logs), "INFO", clock)
    return build


@pytest.fixture
def downloader(make_downloader):
    return make_downloader(workers=1)


@pytest.fixture
def downloader_config():
    return SimpleNamespace(API_ID="test-id", API_KEY="test-key", USE_PROXY="NO", USE_CUSTOM_CA_FILE="NO")


@pytest.fixture
def silent_logger():
    logger = logging.getLogger("tests.silent")
    logger.addHandler(logging.NullHandler())
    return logger
