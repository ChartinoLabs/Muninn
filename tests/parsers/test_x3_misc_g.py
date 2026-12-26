"""Check IOS-XE onboard logging and mDNS service discovery edge cases."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError
from muninn.parsers.iosxe.show_logging_onboard_sensors import (
    ShowLoggingOnboardSensorsParser,
)

_LOG = "show logging onboard "
_VOLTAGE = _LOG + "rp active voltage continuous"
_UPTIME = _LOG + "switch active uptime detail"
_STATUS = _LOG + "switch active status"


def _capture(command: str, case: str = "001") -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        _LOG + "slot R0 uptime latest",
        _LOG + "switch 1 clilog",
        _LOG + "switch 1 environment continuous",
        _LOG + "switch 1 temperature detail",
        _LOG + "switch 1 slot 1 voltage",
        _LOG + "rp active message continuous",
        _VOLTAGE,
        _STATUS,
        _UPTIME,
        "show mdns-sd cache",
        "show mdns-sd cache invalid",
        "show mdns-sd cache remote",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Reject malformed rows even after complete records."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, _capture(command) + "\nunreadable row")


@pytest.mark.parametrize(
    ("original", "variant"),
    [
        ("switch 1 poe detail", "switch 2 poe detail"),
        ("switch 1 slot 1 temperature", "slot 2 temperature"),
        ("switch 1 rp active voltage detail", "rp standby voltage detail"),
        ("rp active message continuous", "switch 2 rp active message continuous"),
        ("rp active environment continuous", "rp standby environment continuous"),
        ("rp active uptime", "switch 2 rp active uptime"),
        ("rp active uptime", "switch standby uptime"),
    ],
)
def test_command_forms(runtime: Muninn, original: str, variant: str) -> None:
    """Resolve commands with and without switch and route processor selectors."""
    output = _capture(_LOG + original)
    expected = runtime.parse("iosxe", _LOG + original, output)
    assert runtime.parse("iosxe", _LOG + variant, output) == expected


def test_wrapped_uptime(runtime: Muninn) -> None:
    """A wrapped duration must occupy the entire continuation line."""
    output = _capture(_UPTIME, "002").splitlines()
    with pytest.raises(ParseError, match="11/04/2024 04:38:20"):
        runtime.parse("iosxe", _UPTIME, "\n".join(output[:-2]))
    output[-2] = "unexpected column " + output[-2]
    with pytest.raises(ParseError, match="unexpected column"):
        runtime.parse("iosxe", _UPTIME, "\n".join(output))


def test_application_status(runtime: Muninn) -> None:
    """Preserve new states and omit an unreported path."""
    output = _capture(_STATUS).replace("/obfl0/", "-", 1).replace("enabled", "down", 1)
    result = runtime.parse("iosxe", _LOG + "switch 3 status", output)
    assert result["applications"]["Uptime"] == {"cli_enable_status": "down"}
    result = runtime.parse("iosxe", _STATUS, output.replace("down", "--"))
    assert result["applications"]["Uptime"] == {}


def test_missing_sensor(runtime: Muninn) -> None:
    """A missing value leaves later readings under their original sensor IDs."""
    output = _capture(_VOLTAGE).replace("2   3   5", "2   N/A   5")
    result = runtime.parse("iosxe", _LOG + "rp standby voltage continuous", output)
    values = result["continuous"]["voltage_volts"]["05/24/2023 09:58:13"]
    assert "13" not in values
    assert values["14"] == 5
    with pytest.raises(ParseError, match="05/24/2023 09:58:13"):
        runtime.parse("iosxe", _VOLTAGE, output.replace("N/A", ""))


def test_no_continuous_data(runtime: Muninn) -> None:
    """Recognize the captured whole reply for an empty log."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", _VOLTAGE, "No continuous data")
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", _VOLTAGE, f"SW#{_VOLTAGE}\r\nNo continuous data\r\nSW#")


def test_multiple_records(runtime: Muninn) -> None:
    """Keep distinct records for the same name and reject repeated keys."""
    command = "show mdns-sd cache"
    output = _capture(command)
    row = next(line for line in output.splitlines() if line.startswith("_ssh."))
    result = runtime.parse(
        "iosxe", command, output + "\n" + row.replace("host-1", "host-2")
    )
    assert len(result["cache"]["_ssh._tcp.local"]["0242.2d01.2e01"]) == 2
    with pytest.raises(ParseError, match="_ssh"):
        runtime.parse("iosxe", command, output + "\n" + row)


@pytest.mark.parametrize("feature", ["environment", "message"])
def test_detail_compatibility(runtime: Muninn, feature: str) -> None:
    """Released detail commands still skip unrelated lines and prompts."""
    command = _LOG + f"rp active {feature} detail"
    output = _capture(command)
    expected = runtime.parse("iosxe", command, output)
    assert runtime.parse("iosxe", command, output + "\nextra line\nSW#") == expected


def test_detail_timestamp_collision(runtime: Muninn) -> None:
    """The published detail schema preserves repeated timestamps with suffixes."""
    command = _LOG + "rp active environment detail"
    output = _capture(command).replace("02:36:41", "02:32:41")
    events = runtime.parse("iosxe", command, output)["continuous"]
    assert events["03/30/2023 02:32:41_2"] == events["03/30/2023 02:32:41"]


def test_continuous_messages(runtime: Muninn) -> None:
    """An echo and prompt surround a log of events without sequence numbers."""
    command = _LOG + "rp active message continuous"
    output = f"SW#{command}\n{_capture(command)}\nSW#".replace("\n", "\r\n")
    messages = runtime.parse("iosxe", command, output)["continuous_messages"]
    assert len(messages) == 26
    assert messages[-1]["timestamp"] == messages[2]["timestamp"]


def test_environment_columns(runtime: Muninn) -> None:
    """Keep BIOS and event columns aligned when firmware and RAM are missing."""
    command = _LOG + "rp active environment continuous"
    output = _capture(command).replace("386204", " " * 6, 1)
    output = output.replace("0       Ins", "-       Idle", 1).replace("C1 ", "-- ", 1)
    result = runtime.parse("iosxe", command, output + "\nSW#")
    event = result["continuous"]["05/17/2023 07:02:22"]
    assert "fw_version" not in event and "ram_kb" not in event
    assert event["bios_version"] == "17.10.1r" and event["event"] == "Idle"
    assert "tan" not in event["hardware"]
    with pytest.raises(ParseError, match="bad hardware"):
        runtime.parse(
            "iosxe", command, output.replace(" " * 20 + "V01", "bad hardware", 1)
        )


def test_slot_and_command_placeholders(runtime: Muninn) -> None:
    """Omit a blank reason, missing power-on time, or missing command count."""
    command = _LOG + "slot R0 uptime latest"
    output = _capture(command).replace("reset local software", " " * 20)
    output += "\n R1    reset local software       --"
    slots = runtime.parse("iosxe", command, output)["slots"]
    assert slots["R0"] == {"power_on": "05/12/25 13:01:40"}
    assert slots["R1"] == {"reset_reason": "reset local software"}
    command = _LOG + "switch 1 clilog"
    output = _capture(command).replace("1    clear", "-    clear", 1)
    assert "count" not in runtime.parse("iosxe", command, output)["summary"][0]


@pytest.mark.parametrize("rp", ["active", "standby", "5"])
@pytest.mark.parametrize("feature", ["temperature", "voltage"])
@pytest.mark.parametrize("suffix", ["", " detail", " continuous"])
def test_rp_sensors(runtime: Muninn, rp: str, feature: str, suffix: str) -> None:
    """All RP sensor forms must resolve unambiguously to the same parser."""
    command = _LOG + f"rp {rp} {feature}{suffix}"
    (candidate,) = runtime.registry.get_parser_candidates("iosxe", command)
    assert candidate.parser_cls is ShowLoggingOnboardSensorsParser


@pytest.mark.parametrize("sep", ["", "\n" + " " * 26])
def test_sensor_columns(runtime: Muninn, sep: str) -> None:
    """A wide label, signed limits, and a missing maximum keep their positions."""
    command = _LOG + "rp active temperature detail"
    name = "SystemTemperatureLongProbe"
    output = _capture(command).replace(
        "SYSTEM OUTLET-A           35", name + sep + "35"
    )
    output = output.replace("0 - 70                121", "-10 - 70")
    output = output.replace("36         0 - 60", "--         0 -   ")
    output = output.replace("37         0 - 50", "37           - 50")
    sensors = runtime.parse("iosxe", command, output)["summary"]["sensors"]
    assert sensors["35"] == {
        "name": name,
        "normal_range_min": -10,
        "normal_range_max": 70,
    }
    assert sensors["SYSTEM OUTLET-B"] == {
        "name": "SYSTEM OUTLET-B",
        "normal_range_min": 0,
        "maximum_sensor_value": 121,
    }
    assert sensors["37"] == {
        "name": "SYSTEM INLET-A",
        "normal_range_max": 50,
        "maximum_sensor_value": 121,
    }


def test_voltage_samples(runtime: Muninn) -> None:
    """A blank continuous reading must not shift the next voltage to its left."""
    command = _LOG + "rp active voltage detail"
    output = _capture(command, "002").replace("06:27:19   3   1", "06:27:19   3    ")
    data = runtime.parse("iosxe", command, output)
    assert data["summary"]["sensors"]["0"]["maximum_sensor_value_volts"] == 3
    assert data["summary"]["total_duration"] == {}
    assert data["continuous"]["sensor_voltage_volts"] == 0
    sample = data["continuous"]["voltage_volts"]["02/05/2026 06:27:19"]
    assert "1" not in sample and sample["2"] == 2


def test_inconsistent_sensor_id(runtime: Muninn) -> None:
    """Reject conflicting sensor labels across the two tables."""
    command = _LOG + "rp active voltage detail"
    output = _capture(command, "002").replace("CPU_P3P3V_S5", "CPU_P3P3V_S6", 1)
    with pytest.raises(ParseError, match="CPU_P3P3V_S5"):
        runtime.parse("iosxe", command, output)


def test_sensor_summary(runtime: Muninn) -> None:
    """Keep full-width names, absent maxima, and placeholder ranges distinct."""
    command = _LOG + "switch 1 temperature detail"
    output = _capture(command).replace(": 12", ": --", 1)
    output = output.replace("SYSTEM INLET".ljust(26), "A" * 26)
    output = output.replace("0 - 45                42", "0 - 45")
    output = output.replace("0 - 80", "--    ")
    summary = runtime.parse("iosxe", command, output)["summary"]
    assert "number_of_sensors" not in summary
    assert summary["sensors"]["0"]["name"] == "A" * 26
    assert "maximum_sensor_value" not in summary["sensors"]["0"]
    assert summary["sensors"]["1"] == {
        "name": "SYSTEM OUTLET",
        "maximum_sensor_value": 53,
    }
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command.removesuffix(" detail"), output)


def test_sensor_gaps(runtime: Muninn) -> None:
    """Use column positions to recover blank sample and histogram readings."""
    output = _capture(_VOLTAGE).replace("2   3   5", "2       5")
    output = output.replace("SYSTEM Rail-01".ljust(26), "B" * 26)
    continuous = runtime.parse("iosxe", _VOLTAGE, output)["continuous"]
    assert continuous["sensors"]["0"] == "B" * 26
    sample = continuous["voltage_volts"]["05/24/2023 09:58:13"]
    assert "13" not in sample and sample["14"] == 5
    command = _LOG + "switch 1 slot 1 temperature"
    output = _capture(command).replace("623m", "    ")
    summary = runtime.parse("iosxe", command, output)["summary"]
    assert summary["total_duration"]["19"] == {"0": "58d", "2": "0s", "3": "0s"}


def test_missing_elapsed_time(runtime: Muninn) -> None:
    """Omit individual duration placeholders in summaries and reset histories."""
    output = _capture(_UPTIME).replace("49 weeks", "-- weeks")
    output = output.replace("0     2     0", "-     2     0", 1)
    result = runtime.parse("iosxe", _UPTIME, output)
    assert "weeks" not in result["summary"]["total_uptime"]
    duration = result["continuous"]["05/16/2015 19:58:38"]["uptime"]
    assert "days" not in duration and duration["hours"] == 2


def test_local_service_columns(runtime: Muninn) -> None:
    """The same data can occur on two VLANs or be absent from a record."""
    command = "show mdns-sd cache"
    output = _capture(command)
    row = next(line for line in output.splitlines() if line.startswith("_ssh."))
    output += "\n" + row.replace("146\t", "147\t")
    output += "\n" + row.rsplit("\t", 1)[0].replace("146\t", "   \t")
    records = runtime.parse("iosxe", command, output)["cache"]["_ssh._tcp.local"]
    first, second, third = records["0242.2d01.2e01"]
    assert first["record_data"] == second["record_data"]
    assert second["vlan_id"] == "147"
    assert "record_data" not in third and "vlan_id" not in third


def test_service_flags(runtime: Muninn) -> None:
    """Blank flags leave later columns in place after a full-width name."""
    command = "show mdns-sd cache invalid"
    output = _capture(command).replace("0mysrv._ipp._tcp.local".ljust(52), "A" * 52)
    output = output.replace("Y        Y        N         Y", "Y                 N", 1)
    service = runtime.parse("iosxe", command, output)["services"]["A" * 52]
    assert service["d8eb.97b7.1e7b"] == {"ptr": True, "a_aaaa": False}


def test_remote_service_columns(runtime: Muninn) -> None:
    """Avoid shifting roles into a blank location or splitting numeric names."""
    command = "show mdns-sd cache remote"
    output = _capture(command).replace("Printer1_ipp._tcp.local".ljust(26), "A" * 26)
    output = output.replace("Default          none", "                 staff")
    output += (
        "\nPrinter Floor 7 Office._ipp._tcp.local   300/150     101        Default"
    )
    services = runtime.parse("iosxe", command, output)["services"]
    row = services["A" * 26]["100"]
    assert row["user_role"] == "staff" and "location_id" not in row
    assert "user_role" not in services["Printer Floor 7 Office._ipp._tcp.local"]["101"]
