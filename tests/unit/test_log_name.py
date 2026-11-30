import pytest

from LogName import LogName


@pytest.mark.parametrize("name", ["1_2.log", "123456789012_1806640.log", "123_0.log"])
def test_valid_names(name):
    assert LogName.is_valid(name)


@pytest.mark.parametrize("name", ["", "1_2.log_abc", "1_2.logx", "x1_2.log", "../1_2.log", "1_2.log/../../x",
                                  "1_2.log\n", "/etc/1_2.log", "1_a.log", "_2.log", "1_2.LOG", "1__2.log"])
def test_malformed_names_are_rejected(name):
    assert not LogName.is_valid(name)


def test_counter_is_the_number_after_the_last_underscore():
    assert LogName.counter("123456789012_1806640.log") == 1806640
    assert LogName.counter("1_2.log\r\n") == 2
