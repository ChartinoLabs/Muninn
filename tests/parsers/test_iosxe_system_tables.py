"""Check malformed and repeated rows in IOS-XE system tables."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


@pytest.mark.parametrize(
    ("case", "row"),
    [
        ("show_environment_fan/001_table", 3),
        ("show_environment_power/003_voltage", 4),
        ("show_environment_power_all/004_wattages", 3),
        ("show_environment_power_all/006_adapter", 3),
        ("show_telemetry_connection_all/001_connections", 7),
        ("show_telemetry_ietf_subscription_summary/002_mixed", 8),
        ("show_netconf-yang_status/002_algorithms", 5),
    ],
)
def test_reject_invalid_or_duplicate_row(runtime: Muninn, case: str, row: int) -> None:
    """An extra row must never silently disappear."""
    output = (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()
    command = case.split("/")[0].replace("_", " ")
    original = output.splitlines()[row - 1].strip()
    for extra in (original, "unreadable row"):
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output + "\n" + extra)
        assert extra in str(exc.value)


def test_repeated_fan_numbers(runtime: Muninn) -> None:
    """Power supply fans follow the most recent switch."""
    folder = Path(__file__).parent / "iosxe/show_environment_fan"
    first = (folder / "002_echo/input.txt").read_text()
    second = (folder / "001_table/input.txt").read_text()
    second = second.replace("\n  1 ", "\n  2 ")
    switches = runtime.parse("iosxe", "show environment fan", first + "\n" + second)[
        "switches"
    ]
    assert switches["1"]["fan_power_supplies"]["1"]["state"] == "OK"
    assert switches["2"]["fan_power_supplies"]["1"]["state"] == "NOT PRESENT"


def test_netconf_partial_and_wrapped(runtime: Muninn) -> None:
    """Keep an isolated state and preserve list order across line breaks."""
    folder = Path(__file__).parent / "iosxe/show_netconf-yang_status/002_algorithms"
    raw = (folder / "input.txt").read_text()
    command = "show netconf-yang status"
    status = raw.splitlines()[1].replace("disabled", "starting up")
    assert runtime.parse("iosxe", command, status) == {"status": "starting up"}
    wrapped = raw.replace(",", ",\n    ")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, raw
    )


def test_power_columns(runtime: Muninn) -> None:
    """Accept unfamiliar types and states but require a readable voltage."""
    folder = Path(__file__).parent / "iosxe/show_environment_power/003_voltage"
    raw = (folder / "input.txt").read_text()
    raw = raw.replace("DC", "AC").replace("Alarm Disabled", "Waiting for power")
    command = "show environment power"
    assert runtime.parse("iosxe", command, raw)["power_supplies"]["B"] == {
        "type": "AC",
        "status": "Waiting for power",
    }
    with pytest.raises(ParseError, match="invalidV"):
        runtime.parse("iosxe", command, raw.replace("24V", "invalidV"))


def test_connection_without_description(runtime: Muninn) -> None:
    """A state can stand alone when a connection is down."""
    folder = (
        Path(__file__).parent / "iosxe/show_telemetry_connection_all/001_connections"
    )
    raw = (folder / "input.txt").read_text().partition("Connecting")[0] + "Down"
    entry = runtime.parse("iosxe", "show telemetry connection all", raw)["connections"][
        "7087"
    ]
    assert entry["state"] == "Down"
    assert "state_description" not in entry
