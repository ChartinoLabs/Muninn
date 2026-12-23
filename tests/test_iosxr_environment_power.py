"""Power supply rows in IOS-XR 'admin show environment power'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

COMMAND = "admin show environment power"
OUTPUT = (
    Path(__file__).parent
    / "parsers/cisco_iosxr/admin_show_environment_power/001_basic/input.txt"
).read_text()

# Written from a description of ASR 9000 output, not captured. All values are made up.
SHELVES = """\
CHASSIS LEVEL POWER INFO: 0
Power Shelf 0:
================================================================================
   Power       Supply     ------Input----   ------Output---      Status
   Module      Type        Volts     Amps    Volts     Amps
================================================================================
   0/PT0-PM0   EXAMPLE-PSU  54.1      6.3     54.4      5.2    OK
   0/PT0-PM1   EXAMPLE-PSU   0.0      0.0      0.0      0.0    NO PWR
   0/PT0-PM2      -          0.0      0.0      0.0      0.0    NOT PRESENT

Total of Power Shelf 0:        341W/  6.3A       283W/ 5.2A

================================================================================
   Location     Card Type            Power       Power       Status
                                     Allocated   Used
                                     Watts       Watts
================================================================================
   0/0          EXAMPLE-CARD           902         504/-     ON
"""


@pytest.mark.parametrize(
    ("old", "message"),
    [
        ("54.0/54.0", "Unreadable power supply: 0/PM0"),
        ("902", "Unreadable card power: 0/0"),
    ],
)
def test_unreadable_row_is_an_error(old: str, message: str) -> None:
    """A supply or card row in another form isn't skipped."""
    assert old in OUTPUT
    with pytest.raises(ParseError, match=message):
        Muninn().parse("iosxr", COMMAND, OUTPUT.replace(old, "unknown", 1))


def test_power_shelves() -> None:
    """Power shelves have one input per supply and keep missing supplies."""
    result = Muninn().parse("iosxr", COMMAND, SHELVES)
    supplies = result["power_supplies"]
    assert supplies["0/PT0-PM0"] == {
        "supply_type": "EXAMPLE-PSU",
        "input_voltage": 54.1,
        "input_current": 6.3,
        "output_voltage": 54.4,
        "output_current": 5.2,
        "status": "OK",
        "power_shelf": 0,
    }
    assert supplies["0/PT0-PM1"]["status"] == "NO PWR"
    assert supplies["0/PT0-PM2"]["status"] == "NOT PRESENT"
    assert "supply_type" not in supplies["0/PT0-PM2"]
    assert result["power_shelf_totals"] == {
        "0": {
            "input_watts": 341,
            "input_current": 6.3,
            "output_watts": 283,
            "output_current": 5.2,
        }
    }
    assert result["power_consumers"]["0/0"]["power_used_watts"] == 504
