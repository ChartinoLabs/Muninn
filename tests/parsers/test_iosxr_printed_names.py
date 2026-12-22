"""Exercise IOS-XR column and block names that differ from positional keys."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.parsers.cisco_iosxr.admin_show_environment_fan import (
    AdminShowEnvironmentFanParser,
)
from muninn.parsers.cisco_iosxr.show_controllers_np_tm_counters_all_location import (
    ShowControllersNpTmCountersAllLocationParser,
)

_XR = Path(__file__).parent / "cisco_iosxr"
_FANS = _XR / "admin_show_environment_fan/001_basic/input.txt"


def test_wrapped_fan_names() -> None:
    """Use both heading lines for trays and the first pair for power modules."""
    raw = _FANS.read_text().replace("FAN_0", "FAN_20").replace("FAN_6", "FAN_0")
    trays = AdminShowEnvironmentFanParser.parse(raw)
    assert trays["0/FT0"]["fans"]["FAN_20"]["speed_rpm"] == 6192
    assert trays["0/FT0"]["fans"]["FAN_0"]["speed_rpm"] == 6420
    assert trays["0/FT1"]["fans"]["FAN_0"]["speed_rpm"] == 6279
    assert trays["0/PM0"]["fans"] == {
        "FAN_20": {"speed_rpm": 8021},
        "FAN_1": {"speed_rpm": 8537},
    }


def test_missing_fan_heading() -> None:
    """Reject readings when the capture starts at the first tray."""
    raw = _FANS.read_text()
    with pytest.raises(ParseError, match="Missing fan heading for reading 1") as exc:
        AdminShowEnvironmentFanParser.parse(raw[raw.index("0/FT0") :])
    assert isinstance(exc.value.__cause__, ValueError)


def test_incomplete_fan_heading() -> None:
    """Reject a wrapped reading beyond the last printed column."""
    raw = _FANS.read_text().replace("FAN_11", "")
    with pytest.raises(ParseError, match="Missing fan heading for reading 12"):
        AdminShowEnvironmentFanParser.parse(raw)


def test_duplicate_fan_name() -> None:
    """Reject duplicate columns before a reading can be overwritten."""
    raw = _FANS.read_text().replace("FAN_6", "FAN_0")
    with pytest.raises(ParseError, match="Duplicate fan name"):
        AdminShowEnvironmentFanParser.parse(raw)


def test_traffic_manager_spacing() -> None:
    """Preserve spacing and leading zeros inside the parentheses."""
    raw = (
        _XR / "show_controllers_np_tm_counters_all_location/001_four_tms/input.txt"
    ).read_text()
    name = "NP  02 TM  10"
    result = ShowControllersNpTmCountersAllLocationParser.parse(
        raw.replace("NP 0 TM 1", name)
    )
    assert result["tms"][name]["drop_packets"] == 12
