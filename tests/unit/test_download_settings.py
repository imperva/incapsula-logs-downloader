import dataclasses
from types import SimpleNamespace

import pytest

from DownloadSettings import DownloadSettings, InvalidConfiguration


def config(workers="", give_up="", refresh=""):
    return SimpleNamespace(DOWNLOAD_WORKERS=workers, DOWNLOAD_GIVE_UP_SECONDS=give_up, DOWNLOAD_REFRESH_EVERY=refresh)


def test_blank_values_use_the_defaults():
    assert DownloadSettings.from_config(config()) == DownloadSettings(4, 300, 1000)


def test_values_are_parsed():
    assert DownloadSettings.from_config(config("8", "120", "50")) == DownloadSettings(8, 120, 50)


def test_whitespace_is_ignored():
    assert DownloadSettings.from_config(config(" 4 ")).workers == 4


@pytest.mark.parametrize("workers", ["16", "1"])
def test_worker_limits_are_inclusive(workers):
    assert DownloadSettings.from_config(config(workers)).workers == int(workers)


@pytest.mark.parametrize("workers", ["0", "-1", "17", "abc", "1.5", "99999"])
def test_invalid_workers_are_rejected_with_the_setting_name(workers):
    with pytest.raises(InvalidConfiguration, match="IMPERVA_DOWNLOAD_WORKERS"):
        DownloadSettings.from_config(config(workers))


@pytest.mark.parametrize("field,keyword", [("give_up", "IMPERVA_DOWNLOAD_GIVE_UP_SECONDS"),
                                           ("refresh", "IMPERVA_DOWNLOAD_REFRESH_EVERY")])
def test_other_settings_must_be_positive_whole_numbers(field, keyword):
    for bad in ("0", "-5", "x"):
        with pytest.raises(InvalidConfiguration, match=keyword):
            DownloadSettings.from_config(config(**{field: bad}))


def test_settings_are_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        DownloadSettings().workers = 2


@pytest.mark.parametrize("blank", ["", "   ", None])
def test_blank_or_missing_values_use_the_defaults(blank):
    assert DownloadSettings.from_config(config(blank, blank, blank)) == DownloadSettings(4, 300, 1000)
