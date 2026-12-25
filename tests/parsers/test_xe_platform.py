"""Exercise IOS-XE platform edge cases using captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "number"),
    [
        ("show_chassis_rmi/001_fibre", 7),
        ("show_switch_stack-mode/002_configured", 4),
        ("show_switch_stack-bandwidth/001_members", 1),
        ("show_switch_stack-ring_speed/001_half", 2),
        ("show_stack-power_load-shedding/002_ring", 9),
        ("show_redundancy_switchover_history/001_history", 4),
        ("show_redundancy_rpr/001_processors", 9),
        ("show_redundancy_application_group_1/002_media", 48),
        ("show_environment_stack/002_airflow", 6),
        ("show_env_stack/001_temperature", 8),
        ("show_env_all/002_sensors", 9),
        ("show_facility-alarm_status/002_indexed", 3),
        ("show_alarm_settings/001_relay", 4),
        ("show_romvar/002_quoted", 15),
    ],
)
def test_bad_or_duplicate_row(runtime: Muninn, case: str, number: int) -> None:
    """Neither an extra unreadable line nor a repeated key can disappear."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case)
    wrapped = f"R1# {command}\n{raw.rstrip()}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, raw
    )
    lines = raw.splitlines()
    row = lines[number - 1]
    for extra in (row, "  unreadable row"):
        output = "\n".join([*lines[:number], extra, *lines[number:]])
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output)
        assert extra.strip() in str(exc.value)


def test_stack_temperature_alias(runtime: Muninn) -> None:
    """Both spellings keep a bare temperature with its own member."""
    raw = _capture("show_env_stack/001_temperature")
    second = raw.replace("SWITCH: 1", "SWITCH: 2").replace("Switch 1", "Switch 2")
    output = raw + "\n" + second.replace("28 Degree", "31 Degree")
    result = runtime.parse("iosxe", "show env stack", output)
    assert result == runtime.parse("iosxe", "show environment stack", output)
    assert result["switches"]["1"]["temperature"]["value"] == 28
    assert result["switches"]["2"]["temperature"]["value"] == 31


def test_down_peer(runtime: Muninn) -> None:
    """A down group can omit the peer and all optional sections."""
    raw = _capture("show_redundancy_application_group_1/001_summary")
    output = raw.partition("Peer Role:")[0].replace("Up", "Down")
    group = runtime.parse("iosxe", "show redundancy application group 1", output)
    assert group["groups"]["1"]["aggregate_operational_state"] == "Down"
    assert "peer_role" not in group["groups"]["1"]


def test_repeated_source(runtime: Muninn) -> None:
    """One interface may have multiple alarm indices."""
    raw = _capture("show_facility-alarm_status/002_indexed")
    second = raw.splitlines()[2].replace("[1]", "[2]").replace("CRITICAL", "MINOR")
    result = runtime.parse("iosxe", "show facility-alarm status", raw + "\n" + second)
    alarms = result["alarms"]["TenGigabitEthernet0/0/0"]
    assert alarms["1"]["severity"] == "CRITICAL"
    assert alarms["2"]["severity"] == "MINOR"


def test_missing_bandwidth(runtime: Muninn) -> None:
    """Keep the failed member when bandwidth is unavailable."""
    raw = _capture("show_switch_stack-bandwidth/001_members")
    output = raw.replace("160G", "N/A").replace("Ready", "Down")
    result = runtime.parse("iosxe", "show switch stack-bandwidth", output)
    assert result["switches"]["2"]["state"] == "Down"
    assert "bandwidth_gbps" not in result["switches"]["2"]


@pytest.mark.parametrize(
    "case",
    [
        "show_environment_all/001_basic",
        "show_stack-power_detail/001_basic",
        "show_stack-power_detail_switch_1/001_standalone",
    ],
)
def test_released_layout_skips_extra_lines(runtime: Muninn, case: str) -> None:
    """Preserve the released parsers' handling of unfamiliar lines."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case)
    lines = raw.splitlines()
    lines.insert(12, "Additional platform information")
    assert runtime.parse("iosxe", command, "\n".join(lines)) == runtime.parse(
        "iosxe", command, raw
    )


def test_sparse_chassis(runtime: Muninn) -> None:
    """Keep either IP address in the column where the CLI prints it."""
    raw = _capture("show_chassis_rmi/001_fibre")
    raw = raw.replace("2      V02", "-         ").replace("169.254.138.6", " " * 13)
    result = runtime.parse("iosxe", "show chassis rmi", raw.replace("10.8.138.7", ""))
    first, second = result["chassis"].values()
    assert first["rmi_ip_address"] == "10.8.138.6"
    assert not {"ip_address", "priority", "hw_version"} & first.keys()
    assert second["ip_address"] == "169.254.138.7"
    assert "rmi_ip_address" not in second


def test_sparse_stack_members(runtime: Muninn) -> None:
    """Distinguish empty intermediate columns from empty last columns."""
    raw = _capture("show_switch_stack-mode/001_unconfigured")
    raw = raw.replace("V00", "   ").replace("None", "    ")
    member = runtime.parse("iosxe", "show switch stack-mode", raw)["switches"]["1"]
    assert member["mode"] == "N+1" and member["state"] == "Ready"
    assert "configured" not in member and "hw_version" not in member
    raw = _capture("show_switch_stack-bandwidth/001_members")
    raw = (
        raw.replace("160G", "    ", 1).replace("Ready", "Down", 1).replace("Ready", "")
    )
    members = runtime.parse("iosxe", "show switch stack-bandwidth", raw)["switches"]
    assert members["1"]["state"] == "Down" and "bandwidth_gbps" not in members["1"]
    assert members["2"]["bandwidth_gbps"] == 160 and "state" not in members["2"]


def test_sparse_load_shedding(runtime: Muninn) -> None:
    """A missing wattage must leave later readings aligned."""
    raw = _capture("show_stack-power_load-shedding/002_ring")
    raw = raw.replace("6600", "--").replace("0.0      8.8", "         8.8")
    result = runtime.parse(
        "iosxe", "show stack-power load-shedding", raw.replace("223.8", "N/A")
    )
    assert "total_power_w" not in result["power_stacks"]["Powerstack-2"]
    assert "consumed_switch_w" not in result["switches"]["2"]
    first = result["switches"]["1"]
    assert "consumed_high_w" not in first
    assert first["consumed_low_w"] == 8.8 and first["allocated_low_w"] == 22.3


def test_sparse_history(runtime: Muninn) -> None:
    """An absent reason must not absorb the switchover time."""
    raw = _capture("show_redundancy_switchover_history/001_history")
    raw = raw.replace("1        2", "         2").replace("Active lost GW", "")
    event = runtime.parse("iosxe", "show redundancy switchover history", raw)[
        "entries"
    ][0]
    assert "previous_active" not in event and "reason" not in event
    assert event["current_active"] == "2"
    assert event["time"].startswith("03:26:09")


def test_absent_media_peer(runtime: Muninn) -> None:
    """Retain reported statistics when the peer loses its timers."""
    raw = _capture("show_redundancy_application_group_1/002_media")
    raw = raw.partition("Present. Hold Timer:")[0] + "Absent"
    raw = raw.replace("priority 255", "priority -").replace(
        "Bytes 5744720032", "Bytes --"
    )
    raw = raw.replace("Peer Hello timer: 250", "Peer Hello timer: N/A")
    group = runtime.parse("iosxe", "show redundancy application group 1", raw)[
        "groups"
    ]["1"]
    assert "priority" not in group["protocol"]["active_peer"]
    media = group["media_context"]
    assert "bytes" not in media["stats"] and "peer_hello_timer" not in media
    assert media["active_peer"] == {"status": "Absent"}


def test_partial_thresholds(runtime: Muninn) -> None:
    """Read thresholds independently and skip unavailable fan speeds."""
    raw = _capture("show_alarm_settings/001_relay").replace("95C", "--")
    alarm = runtime.parse("iosxe", "show alarm settings", raw)["alarms"][
        "Temperature-Primary"
    ]
    assert "max_celsius" not in alarm and alarm["min_celsius"] == -30
    raw = _capture("show_environment_stack/001_members")
    raw = raw.replace("Yellow Threshold : 46 Degree Celsius", "").replace("14240", "--")
    member = runtime.parse("iosxe", "show environment stack", raw)["switches"]["1"]
    assert "speed" not in member["fans"]["1"]
    assert member["inlet_temperature"] == {
        "value": 37,
        "state": "green",
        "red_threshold": 56,
    }


def test_sparse_environment(runtime: Muninn) -> None:
    """Retain a wrapped sensor and a supply without PoE data."""
    raw = _capture("show_env_all/002_sensors").replace("12000", "N/A")
    name = "PS1 Extended Status word"
    raw = raw.replace("PS1 Status word", name + "\n" + " " * 16)
    raw = raw.replace("n/a      125", "         125")
    result = runtime.parse("iosxe", "show env all", raw)
    assert result == runtime.parse("iosxe", "show environment all", raw)
    member = result["switches"]["1"]
    assert member["sensors"][name]["reading"] == 0
    assert "reading" not in member["sensors"]["PS1 Vout"]
    supply = member["power_supplies"]["A"]
    assert "poe_power" not in supply and supply["watts"] == 125


def test_wrapped_alarm_source(runtime: Muninn) -> None:
    """Keep the alarm description intact when the relay is blank."""
    raw = _capture("show_facility-alarm_status/001_relay")
    name = "HundredGigabitEthernet1/0/128"
    raw = raw.replace("GigabitEthernet1/8", name + "\n" + " " * 18)
    result = runtime.parse(
        "iosxe",
        "show facility-alarm status",
        raw.replace("MAJ      Mar", "         Mar"),
    )
    assert "relay" not in result["alarms"][name]["1 Link Fault"]


def test_missing_supply_serial_and_power(runtime: Muninn) -> None:
    """Do not read the supply status as a serial number or wattages as PoE."""
    raw = _capture("show_env_all/001_status")
    raw = raw.replace("DCB1636C003", " " * 11).replace("Good", "    ", 1)
    result = runtime.parse("iosxe", "show env all", raw)
    supply = result["switches"]["1"]["power_supplies"]["A"]
    assert "serial_number" not in supply and "system_power" not in supply
    assert supply["status"] == "ok" and supply["watts_pair"] == [250, 775]


def test_full_alarm_source(runtime: Muninn) -> None:
    """Allow a long interface to leave a single space before severity."""
    raw = _capture("show_facility-alarm_status/001_relay")
    name = "TenGigabitEthernet1/0/12"
    raw = raw.replace("GigabitEthernet1/8       ", name + " ")
    alarms = runtime.parse("iosxe", "show facility-alarm status", raw)["alarms"]
    assert alarms[name]["1 Link Fault"]["severity"] == "MAJOR"


def test_unreported_fan_state(runtime: Muninn) -> None:
    """A placeholder fan state still leaves a speed and airflow."""
    raw = _capture("show_environment_stack/001_members")
    raw = raw.replace("OK     Front", "N/A    Front")
    member = runtime.parse("iosxe", "show environment stack", raw)["switches"]["1"]
    assert member["fans"]["1"] == {"speed": 14240, "airflow": "front to back"}
