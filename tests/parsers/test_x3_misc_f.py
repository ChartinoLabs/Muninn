"""IOS-XE hardware, logging, and routing edge cases."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001*") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "token"),
    [
        ("show hardware led", "Gi1/0/1:ACT_GREEN"),
        ("show logging count", "LOGGINGHOST_STARTSTOP              6"),
        ("show logging onboard rp active temperature detail", "35         0"),
        ("show logging onboard rp active uptime detail", "04/01/2022"),
        ("show logging onboard rp active status", "Path:"),
        ("show logging onboard rp active clilog", "1    show"),
        ("show ip access-lists R11 dump-reflexive", "Threshold Count"),
        ("show ipv6 cef internal", "refcnt"),
    ],
)
def test_unreadable_row(command: str, token: str) -> None:
    """A malformed row must be identified even if other rows parse."""
    output = _capture(command).replace(token, "broken-row", 1)
    with pytest.raises(ParseError, match="broken-row"):
        Muninn.parse("iosxe", command, output)


def test_duplicate_interface() -> None:
    """Detect collisions after expanding interface names."""
    output = _capture("show hardware led").replace("Gi1/0/2:", "GigabitEthernet1/0/1:")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", "show hardware led", output)


def test_supervisor_beacon_message() -> None:
    """Preserve the complete status message for an unavailable beacon."""
    output = _capture("show hardware led", "006_offline").replace(
        "The standby Route-Processor is currently offline", "Standby unavailable"
    )
    data = Muninn.parse("iosxe", "show hardware led", output)
    standby = data["switch"]["modules"]["3"]["STANDBY"]
    assert standby["leds"]["BEACON"] == "Standby unavailable"


def test_partial_isdn_status() -> None:
    """Keep a down interface without layer 2 endpoints."""
    output = _capture("show isdn status serial 1_1_0_15").replace("ACTIVE", "DOWN")
    output = "\n".join(line for line in output.splitlines() if "TEI =" not in line)
    data = Muninn.parse("iosxe", "show isdn status serial 1/1/0:15", output)
    port = data["interfaces"]["Serial1/1/0:15"]
    assert port["layer_1_status"] == "DOWN"
    assert "layer_2" not in port


@pytest.mark.parametrize(
    "target", ["rp standby", "switch 2 rp standby", "switch 1 rp active"]
)
def test_uptime_variants(target: str) -> None:
    """Standby and switch selections use the same table layout."""
    command = "show logging onboard rp active uptime detail"
    output = _capture(command).replace("Reload Command", "Maintenance", 1)
    result = Muninn.parse("iosxe", command.replace("rp active", target), output)
    assert result["summary"]["current_reset_reason"] == "Maintenance"


def test_unreported_led_states() -> None:
    """Blank and wrapped states must stay with their own ports."""
    command = "show hardware hardware-led-state"
    output = (
        _capture(command)
        .replace("Gi1/2 BLACK", "Gi1/2")
        .replace("Gi1/3 BLACK", "GigabitEthernet1/3\n    IDLE")
    )
    ports = Muninn.parse("iosxe", command, output)["interfaces"]
    assert ports["GigabitEthernet1/2"] == {}
    assert ports["GigabitEthernet1/3"] == {"state": "IDLE"}


def test_wrapped_port_list() -> None:
    """Preserve an entire wrapped list even when the count is unavailable."""
    command = "show hardware led"
    output = _capture(command, "006*").replace("(68)", "(--)", 1)
    output = output.replace(" Fif1/0/2:", "\n Fif1/0/2:").replace(
        "MGMT): GREEN", "MGMT):"
    )
    panel = Muninn.parse("iosxe", command, output)["switch"]
    mode = panel["line_cards"]["1"]["modes"]["PORT STATUS"]
    assert "count" not in mode and len(mode["interfaces"]) == 44
    assert panel["management_interfaces"]["GigabitEthernet0/0"] == {"label": "MGMT"}


def test_reflexive_blanks() -> None:
    """A missing source port does not affect the destination or the next rule."""
    command = "show ip access-lists R11 dump-reflexive"
    output = _capture(command).replace("181 (", "-- (", 1)
    output = output.replace("3083/4083", "-/4083").replace("Active : Y", "Active :", 1)
    first, second = Muninn.parse("iosxe", command, output)["access_lists"]["R11"]
    assert not {"sport", "active", "interface_num"}.intersection(first)
    assert first["dport"] == 4083 and second["sport"] == 3019


def test_recursive_cef() -> None:
    """IPv6 paths use the common recursion key and retain the child list."""
    output = _capture("show_ipv6_cef____0_internal").replace("locks: 8", "locks: -")
    output = output.replace("1 IPL", "N/A IPL").replace(
        "1 terminal fib", "-- terminal fib"
    )
    result = Muninn.parse("iosxe", "show ipv6 cef ::/0 internal", output)
    prefix = result["prefixes"]["::/0"]
    assert "locks" not in prefix["subblocks"]["lisp"]["generalised SMR"]
    assert "ipl_sources" not in prefix["subblocks"]
    paths = prefix["path_lists"]["7F7AF54316B8"]["address_families"]["IPv6"]
    lookup = paths["7F7AF54EDF08"]["recursive"]
    assert lookup["path_list_id"] == "7F7AF5431548"
    assert "terminal_fibs" not in lookup


def test_isdn_unassigned_channels() -> None:
    """Missing endpoint fields and an unassigned B-channel leave other IDs intact."""
    directory = Path(__file__).parent / "ios/show_isdn_status/001_active"
    output = (directory / "input.txt").read_text().replace("B-chan=23", "B-chan=N/A")
    output = output.replace("Ces = 1", "Ces = --").replace(
        "MULTIPLE_FRAME_ESTABLISHED", ""
    )
    port = Muninn.parse("ios", "show isdn status", output)["interfaces"][
        "Serial0/2/0:23"
    ]
    assert port["layer_2"]["0"] == {"sapi": 0}
    assert port["calls"]["97E3"] == {"sapi": 0, "ces": 0, "call_type": "VOICE"}


def test_isdn_missing_layers() -> None:
    """A blank layer 1 block must not consume the next counter."""
    output = _capture("show isdn status serial 1_1_0_15")
    output = output[: output.index("ACTIVE")] + output[output.index("Active dsl") :]
    data = Muninn.parse("iosxe", "show isdn status serial 1/1/0:15", output)
    port = data["interfaces"]["Serial1/1/0:15"]
    assert "layer_1_status" not in port and port["active_ccbs"] == 0


@pytest.mark.parametrize("last", ["", " -"])
def test_logging_count_columns(last: str) -> None:
    """Preserve the remaining counter when adjacent columns are blank."""
    command = "show logging count"
    output = _capture(command).replace("5    1 *May  1 06:13:57.803", "     1" + last)
    name = "LOGGINGHOST_STARTSTOP" * 2
    output = output.replace(
        "LOGGINGHOST_STARTSTOP              ", name + "\n" + " " * 50
    )
    messages = Muninn.parse("iosxe", command, output)["facilities"]["SYS"]["messages"]
    assert messages["CONFIG_I"] == {"occurrences": 1}
    assert messages[name]["severity"] == 6


def test_logging_full_width() -> None:
    """A full-width name must not absorb the severity or split a large count."""
    command = "show logging count"
    name = "M" * 35
    output = _capture(command).replace("CONFIG_I" + " " * 27, name)
    output = output.replace("6    2", "6    234567")
    messages = Muninn.parse("iosxe", command, output)["facilities"]["SYS"]["messages"]
    assert messages[name]["severity"] == 5
    assert messages["LOGGINGHOST_STARTSTOP"]["occurrences"] == 234567


@pytest.mark.parametrize("sep", ["", "\n" + " " * 26])
def test_sensor_columns(sep: str) -> None:
    """A wide label, signed limits, and a missing maximum keep their positions."""
    command = "show logging onboard rp active temperature detail"
    name = "SystemTemperatureLongProbe"
    output = _capture(command).replace(
        "SYSTEM OUTLET-A           35", name + sep + "35"
    )
    output = output.replace("0 - 70                121", "-10 - 70")
    output = output.replace("36         0 - 60", "--         0 -   ")
    sensors = Muninn.parse("iosxe", command, output)["sensors"]
    assert sensors[name] == {"id": "35", "normal_minimum": -10, "normal_maximum": 70}
    assert sensors["SYSTEM OUTLET-B"] == {
        "normal_minimum": 0,
        "maximum_sensor_value": 121,
    }


def test_voltage_samples() -> None:
    """A blank continuous reading must not shift the next voltage to its left."""
    command = "show logging onboard rp active voltage detail"
    output = _capture(command, "002*").replace("06:27:19   3   1", "06:27:19   3    ")
    data = Muninn.parse("iosxe", command, output)
    assert data["sensors"]["CPU_P3P3V_S5"]["maximum_sensor_value_volts"] == 3
    sample = data["continuous"]["02/05/2026 06:27:19"]
    assert "CPU_P1P8V_S5" not in sample and sample["CPU_A2P5V"] == 2


def test_reset_columns() -> None:
    """Keep hours aligned when days are absent and retain zeroes."""
    command = "show logging onboard rp active uptime detail"
    output = _capture(command).replace("51 weeks", "-- weeks")
    output = output.replace("2     4     21", "      4     21", 1)
    output = output.replace("Reload Command                0", " " * 30 + "0", 1)
    data = Muninn.parse("iosxe", command, output)
    assert "weeks" not in data["summary"]["total_uptime"]
    reset = data["continuous"]["04/01/2022 23:13:08"]
    assert "reset_reason" not in reset
    assert reset["uptime"] == {"years": 0, "weeks": 0, "hours": 4, "minutes": 21}


@pytest.mark.parametrize(
    ("command", "unsupported"),
    [
        ("show hardware led port Hu1_0_1", "show hardware led port Hu1/0/1|count"),
        (
            "show logging onboard rp active uptime detail",
            "show logging onboard switch 1 rp 5 uptime detail",
        ),
        ("show isdn status serial 1_1_0_15", "show isdn status"),
    ],
)
def test_unproven_forms(command: str, unsupported: str) -> None:
    """Reject selectors outside the captured command forms."""
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", unsupported, _capture(command))
