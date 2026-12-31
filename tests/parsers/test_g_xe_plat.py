"""Check unusual IOS and IOS-XE platform layouts against the captured reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent
_FILE = "iosxe/show_monitor_capture_file_flash"


def _capture(case: str) -> tuple[str, str, str]:
    folder = _ROOT / case
    command = folder.parent / "command.txt"
    return (
        case.split("/")[0],
        command.read_text().strip()
        if command.exists()
        else folder.parent.name.replace("_", " "),
        (folder / "input.txt").read_text(),
    )


@pytest.mark.parametrize(
    ("case", "after"),
    [
        ("ios/show_environment/004_asr901", 34),
        ("ios/show_inventory/009_unnamed_chassis", 1),
        ("iosxe/show_environment_all/006_asic", 18),
        ("iosxe/show_environment_all/007_industrial", 8),
        ("iosxe/show_line/002_terminal_server", 12),
        (_FILE + "CSCwj19356.pcap_packet-number_4_detailed/001_lldp", 97),
        (_FILE + "CSCwj19356.pcap_packet-number_7291_detailed/001_netflow", 118),
        (_FILE + "file2.pcap_packet-number_32_detailed/001_dhcp", 82),
        ("iosxe/show_platform_integrity/002_signed", 15),
        ("iosxe/show_processes_cpu_sorted/002_per_core", 27),
        ("iosxe/show_sdm_prefer_custom/002_reserved_scale", 1),
        ("iosxe/show_sdm_prefer_custom/002_reserved_scale", 15),
        ("iosxe/show_stack-power_detail/002_ring", 23),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, after: int) -> None:
    """Unexpected data must be reported with the original row."""
    os, command, text = _capture(case)
    rows = text.splitlines()
    rows.insert(after, "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse(os, command, "\n".join(rows))


@pytest.mark.parametrize(
    "case",
    [
        "ios/show_environment/004_asr901",
        "ios/show_inventory/009_unnamed_chassis",
        "iosxe/show_line/002_terminal_server",
        "iosxe/show_processes_cpu_sorted/002_per_core",
    ],
)
def test_shared_layout(runtime: Muninn, case: str) -> None:
    """The two IOS registrations accept the same input."""
    _, command, text = _capture(case)
    assert runtime.parse("ios", command, text) == runtime.parse("iosxe", command, text)


def test_fan_without_speed(runtime: Muninn) -> None:
    """An idle fan need not report its speed."""
    _, command, text = _capture("ios/show_environment/004_asr901")
    result = runtime.parse("ios", command, text.replace("Failed", "Stopped"))
    assert result["fans"]["2"] == {"operation": "Stopped"}


def test_shared_chassis(runtime: Muninn) -> None:
    """Supervisors on one chassis can have different installation times."""
    os, command, text = _capture("iosxe/show_license_all/003_proxy")
    result = runtime.parse(os, command, text.replace("FOC2705Y8XF", "FOC2705Y8X0"))
    roles = result["trust_code_installed"]["FOC2705Y8X0"]
    assert roles["Active"]["installed_on"] == "Mar 13 21:32:51 2024 UTC"
    assert roles["Standby"]["installed_on"] == "Mar 13 21:32:52 2024 UTC"


def test_duplicate_tty(runtime: Muninn) -> None:
    """A repeated terminal line must not replace its first entry."""
    os, command, text = _capture("iosxe/show_line/002_terminal_server")
    with pytest.raises(ParseError, match="18 VTY"):
        runtime.parse(os, command, text + "\n" + text.splitlines()[19])


def test_unpowered_supply(runtime: Muninn) -> None:
    """Keep status when the industrial switch omits the voltage."""
    os, command, text = _capture("iosxe/show_environment_all/007_industrial")
    text = text.replace("OK      54V", "Alarm Disabled")
    assert runtime.parse(os, command, text)["power_supplies"]["B"] == {
        "type": "DC",
        "status": "alarm disabled",
    }


@pytest.mark.parametrize(
    "case",
    [
        "iosxe/show_line/002_terminal_server",
        _FILE + "CSCwj19356.pcap_packet-number_4_detailed/001_lldp",
    ],
)
def test_prompt_boundaries(runtime: Muninn, case: str) -> None:
    """Accept command echoes and closing prompts on CRLF terminals."""
    os, command, text = _capture(case)
    displayed = (
        text.replace(command, "R1#" + command)
        if command in text
        else f"R1#{command}\n{text}"
    )
    framed = "\r\n".join([*displayed.splitlines(), "R1#"])
    assert runtime.parse(os, command, framed) == runtime.parse(os, command, text)


def test_absent_monitor_values(runtime: Muninn) -> None:
    """Keep monitor state and units when readings are unavailable."""
    os, command, text = _capture("ios/show_environment/004_asr901")
    text = text.replace("Board Temperature: Normal", "")
    text = text.replace("+0.000 V", "--").replace("53   percent", "-   percent")
    text = text.replace("90 (high)", "N/A (high)").replace("45 (C)", "- (C)")
    result = runtime.parse(os, command, text)
    assert result["power_supplies"]["12AV"] == {"status": "Failed"}
    assert result["fans"]["1"] == {"operation": "Normal"}
    assert result["alert_settings"]["Board temperature"] == {
        "temperature_warning": "Enabled",
        "low_threshold_celsius": -40,
    }
    assert result["temperatures"]["Board temperature"] == {
        "unit": "C",
        "state": "Normal",
    }


def test_unnamed_wrapped_description(runtime: Muninn) -> None:
    """Join a wrapped chassis description and omit an unavailable VID."""
    os, command, text = _capture("ios/show_inventory/009_unnamed_chassis")
    edited = text.replace("chassis,", "chassis,\n").replace("2.11", "--")
    chassis = runtime.parse(os, command, edited)["inventory"]["34942674"]
    assert "vid" not in chassis
    assert chassis["description"] == text.split('"')[3]


def test_airflow_without_status(runtime: Muninn) -> None:
    """Keep airflow even when the fan status row is absent."""
    os, command, text = _capture("iosxe/show_environment_all/006_asic")
    text = text.replace("Switch 1 FAN 2 is OK", "")
    fans = runtime.parse(os, command, text)["switches"]["1"]["fans"]
    assert fans["2"] == {"airflow": "front to back"}


def test_industrial_columns(runtime: Muninn) -> None:
    """Keep industrial supply and sensor fields aligned across gaps."""
    os, command, text = _capture("iosxe/show_environment_all/007_industrial")
    text = text.replace("DC      OK      54V", "        Off     --")
    text = text.replace("48 C", "N/A").replace("80 C", "-- C")
    result = runtime.parse(os, command, text)
    assert result["power_supplies"]["B"] == {"status": "off"}
    assert result["supervisor"] == {
        "temperature_state": "GREEN",
        "red_threshold": 90,
        "critical_threshold": 96,
    }
    rows = text.splitlines()
    result = runtime.parse(os, command, "\n".join(rows[11:14] + rows[20:]))
    assert "contacts" not in result
    assert result["supervisor"] == {"temperature_state": "GREEN"}


def test_terminal_counters(runtime: Muninn) -> None:
    """Missing speeds and counters leave noise in its own column."""
    os, command, text = _capture("iosxe/show_line/002_terminal_server")
    text = text.replace("9600/9600", "--").replace("125        7", "-        7")
    text = text.replace("7        0/0", "7        --")
    assert runtime.parse(os, command, text)["lines"]["16"] == {
        "tty": 16,
        "type": "TTY",
        "active": False,
        "noise": 7,
    }


def test_released_terminal_rows(runtime: Muninn) -> None:
    """Full rows with a cropped heading used to parse, even with unrelated text."""
    os, command, text = _capture("ios/show_line/001_basic")
    edited = text.replace("   Int", "") + "\nother output"
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_dhcp_absent_names(runtime: Muninn) -> None:
    """An offer can omit both unused name fields."""
    os, command, text = _capture(
        _FILE + "file2.pcap_packet-number_32_detailed/001_dhcp"
    )
    edited = "\n".join(line for line in text.splitlines() if "not given" not in line)
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_wrapped_signature(runtime: Muninn) -> None:
    """Join signature lines without assuming a version."""
    os, command, text = _capture("iosxe/show_platform_integrity/002_signed")
    signature = text.splitlines()[-1]
    text = text.replace(signature, signature[:80] + "\n" + signature[80:])
    result = runtime.parse(
        os, command, text.replace("Signature version: 1", "Signature version: --")
    )
    assert result["signature"] == signature
    assert "signature_version" not in result


def test_per_core_columns(runtime: Muninn) -> None:
    """Keep a wrapped process name and omit missing samples independently."""
    os, command, text = _capture("iosxe/show_processes_cpu_sorted/002_per_core")
    text = text.replace("6%; one minute: 8%", "--%; one minute: 8%")
    text = text.replace("13521147", "--").replace("4.52", "N/A")
    text = text.replace(
        "iosd", "\n" + " " * text.splitlines()[5].index("Process") + "iosd"
    )
    result = runtime.parse(os, command, text)
    assert result["cores"]["0"] == {"cpu_util_one_min": 8, "cpu_util_five_min": 7}
    process = result["processes"]["5782"]
    assert "invoked" not in process and "cpu_five_sec" not in process
    assert (process["usecs"], process["cpu_one_min"], process["process"]) == (
        208,
        6.1,
        "iosd",
    )


def test_sdm_wide_feature(runtime: Muninn) -> None:
    """Read a full feature column and reject a repeated totals section."""
    os, command, text = _capture("iosxe/show_sdm_prefer_custom/002_reserved_scale")
    name = "X" * 50
    text = text.replace("Unicast MAC addresses*".ljust(52), name + "* ", 1)
    text = text.replace("4094 (**)", "-- (**)").replace("622592", "-")
    result = runtime.parse(os, command, text)
    assert result["features"][name]["proposed"] == 262144
    assert result["features"]["Number of VLANs"] == {"marker": "**"}
    assert result["resources"] == {}
    with pytest.raises(ParseError, match="Resource scale information"):
        runtime.parse(os, command, text + "\nResource scale information")


def test_ring_stack_placeholders(runtime: Muninn) -> None:
    """Omit missing power values and keep port numbers distinct."""
    os, command, text = _capture("iosxe/show_stack-power_detail/002_ring")
    text = text.replace("4400", "--").replace("capacity: 350", "capacity: -")
    text = text.replace("0000.0000.0000", "--", 1)
    stack = runtime.parse(os, command, text)["power_stacks"]["Powerstack-Ring-1"]
    assert "stack_total_input_power" not in stack
    assert "capacity" not in stack["switch"]
    assert stack["switch"]["neighbor_on_port"] == {"2": "0000.0000.0000"}


def test_blank_supply_status(runtime: Muninn) -> None:
    """A blank status leaves the power and voltage columns in place."""
    os, command, text = _capture("iosxe/show_environment_all/006_asic")
    edited = text.replace("  OK  ", "      ")
    supply = runtime.parse(os, command, edited)["switches"]["1"]["power_supplies"]["A"]
    assert "status" not in supply
    assert (supply["system_power"], supply["poe_power"], supply["watts"]) == (
        "good",
        "good",
        750,
    )
    os, command, text = _capture("iosxe/show_environment_all/007_industrial")
    supplies = runtime.parse(os, command, text.replace("  OK  ", "      "))[
        "power_supplies"
    ]
    assert supplies["B"] == {"type": "DC", "voltage_volts": 54}


def test_blank_terminal_counter(runtime: Muninn) -> None:
    """An empty Uses column must not shift a speed into autobaud."""
    os, command, text = _capture("iosxe/show_line/002_terminal_server")
    line = runtime.parse(os, command, text.replace("1007", "    "))["lines"]["1"]
    assert "uses" not in line and "autobaud" not in line
    assert line["tx_speed"] == 9600 and line["noise"] == 0


def test_blank_process_counter(runtime: Muninn) -> None:
    """A blank invocation count must not shift the following microseconds."""
    os, command, text = _capture("iosxe/show_processes_cpu_sorted/002_per_core")
    edited = text.replace("13521147", " " * 8)
    process = runtime.parse(os, command, edited)["processes"]["5782"]
    assert "invoked" not in process
    assert process["usecs"] == 208


def test_released_switch_table(runtime: Muninn) -> None:
    """Leading contacts cannot displace a recognized switch report."""
    os, command, text = _capture("iosxe/show_environment_all/001_basic")
    contacts = _capture("iosxe/show_environment_all/007_industrial")[2].split(
        "Supervisor Temperature"
    )[0]
    assert runtime.parse(os, command, contacts + text) == runtime.parse(
        os, command, text
    )


def test_released_single_scale(runtime: Muninn) -> None:
    """An unrelated note cannot switch a released table to the paired layout."""
    os, command, text = _capture("iosxe/show_sdm_prefer/003_scale")
    edited = text + "\nTemplate (current)\nother text"
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)
