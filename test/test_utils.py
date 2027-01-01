import pytest

from nautapy.exceptions import NautaFormatException
from nautapy.utils import seconds2strtime, strtime2seconds, val_or_error


@pytest.mark.parametrize("strtime, seconds", [
    ("01:00:00", 3600),
    (" 01:00 :30 ", 3630),
    (" 01: 05 :00 ", 3900),
    ("50:00:00", 50 * 3600),
])
def test_strtime2seconds(strtime, seconds):
    assert strtime2seconds(strtime) == seconds


@pytest.mark.parametrize("bad_formatted", [
    "10:00",
    "10",
    "a:00:00",
    "10:00::00",
    "10:60:00",
    "10:00:60",
    "",
    None,
])
def test_strtime2seconds_raises_format_exception(bad_formatted):
    with pytest.raises(NautaFormatException):
        strtime2seconds(bad_formatted)


@pytest.mark.parametrize("strtime, seconds", [
    ("01:00:00", 3600),
    ("01:00:30", 3630),
    ("01:05:00", 3900),
    ("50:00:00", 50 * 3600),
])
def test_seconds2strtime(strtime, seconds):
    assert seconds2strtime(seconds) == strtime


def test_val_or_error_returns_value():
    assert val_or_error(lambda: "01:00:00") == "01:00:00"


def test_val_or_error_handles_exceptions_without_args():
    def boom():
        raise RuntimeError()

    assert val_or_error(boom) == "RuntimeError"


def test_val_or_error_handles_exceptions_with_message():
    def boom():
        raise RuntimeError("fallo controlado")

    assert val_or_error(boom) == "fallo controlado"
