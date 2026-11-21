import pytest

from honeynest_sensor.__main__ import main


def test_rejects_unknown_type() -> None:
    with pytest.raises(SystemExit):
        main(["telnet"])
