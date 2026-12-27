"""Check VRP state changes, prompt handling and malformed rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "huawei_vrp"


def _capture(command: str) -> str:
    return next((_FIXTURES / command).glob("001_*/input.txt")).read_text()


def test_vrp_down_state_and_prompt() -> None:
    """Keep state text including a reason, and ignore the VRP prompt."""
    output = _capture("display_interface_dialer_1").replace(
        "state : UP", "state : DOWN (peer unavailable)", 1
    )
    result = Muninn.parse(
        "huawei",
        "display interface Dialer 1",
        f"<HUAWEI>display interface Dialer 1\n{output}\n<HUAWEI>",
    )
    assert result["interfaces"]["Dialer1"]["current_state"] == "DOWN (peer unavailable)"
    assert result["interfaces"]["Dialer1:0"]["control_protocols"]["IP6CP"] == "opened"


@pytest.mark.parametrize(
    "command",
    [
        "display_interface_brief",
        "display_device",
        "display_eth-trunk",
        "display_temperature",
        "display_interface",
        "display_version",
        "display_startup",
    ],
)
def test_vrp_bad_row(command: str) -> None:
    """An unexpected row must appear in the parse error."""
    output = _capture(command)
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("vrp", command.replace("_", " "), output + "\nunreadable row")


def test_vrp_duplicate_interface() -> None:
    """A long interface name and its abbreviation have the same identity."""
    output = _capture("display_interface_description")
    duplicate = output.splitlines()[12].replace("GE", "GigabitEthernet")
    with pytest.raises(ParseError, match="GigabitEthernet0/0/1"):
        Muninn.parse("vrp", "display interface description", output + "\n" + duplicate)


def test_vrp_partial_ntp() -> None:
    """An unsynchronized clock can omit the reference and measurements."""
    output = _capture("display_ntp_status").splitlines()[0]
    assert Muninn.parse(
        "vrp", "display ntp status", output.replace("synchronized", "unsynchronized")
    ) == {"clock_status": "unsynchronized"}


def test_vrp_blank_board_columns() -> None:
    """The model can contain a space even if the final role is absent."""
    output = _capture("display_device").replace("Normal    Master", "Normal", 2)
    board = Muninn.parse("vrp", "display device", output)["slots"]["15"]["board"]
    assert board["type"] == "CMU(MPU 9)"
    assert board["online"] == "Present"
    assert board["alarm"] == "Normal"
    assert "primary" not in board


def test_vrp_interface_description_columns() -> None:
    """The first word of a description must never become the protocol."""
    name = "GigabitEthernet10/11/123.23456"
    output = _capture("display_interface_description").replace(
        "GE0/0/1".ljust(30) + "up      up", name + "up        ", 1
    )
    interfaces = Muninn.parse("vrp", "display interface description", output)[
        "interfaces"
    ]
    assert interfaces[name] == {"phy": "up", "description": "<C4> work - station 1"}


def test_vrp_brief_wrapping_and_blank_errors() -> None:
    """Keep the parent trunk through a wrap and omit the blank output count."""
    output = (
        _capture("display_interface_brief")
        .replace("GigabitEthernet8/1/16", "GigabitEthernet8/1/16.1234\n" + " " * 23)
        .replace("4625          0", "4625", 1)
    )
    interfaces = Muninn.parse("vrp", "display interface brief", output)["interfaces"]
    assert interfaces["GigabitEthernet8/1/16.1234"]["trunk"] == "Eth-Trunk2"
    assert interfaces["Eth-Trunk4"]["input_errors"] == 4625
    assert "output_errors" not in interfaces["Eth-Trunk4"]


def test_vrp_member_columns() -> None:
    """Read a wrapped member name and a missing weight."""
    output = (
        _capture("display_eth-trunk")
        .replace("GigabitEthernet0/0/28", "GigabitEthernet0/0/28.1000\n" + " " * 21)
        .replace("Up          1", "Idle", 1)
    )
    ports = Muninn.parse("vrp", "display eth-trunk", output)["trunks"]["Eth-Trunk0"][
        "ports"
    ]
    assert ports["GigabitEthernet0/0/27"] == {"status": "Idle"}
    assert ports["GigabitEthernet0/0/28.1000"]["weight"] == 1


def test_vrp_ssid_columns() -> None:
    """Preserve spaces in a service name and allow either cell to be blank."""
    output = (
        _capture("display_service-set_all")
        .replace("Profile_my_guest_wifi", "Profile my guest wifi")
        .replace("Livebox_5ad8", " " * 12, 1)
        .replace("MyHome-5GHZ", "")
    )
    entries = Muninn.parse("vrp", "display service-set all", output)["service_sets"]
    assert entries["0"] == {"ssid": "Livebox_5ad8"}
    assert entries["2"] == {"name": "Profile my guest wifi", "ssid": "my_guest_wifi"}
    assert entries["8"] == {"name": "SSID8"}


def test_vrp_unreported_interface_fields() -> None:
    """Omit missing states, counters, and percentages."""
    output = (
        _capture("display_interface")
        .replace("0 unicast", "-- unicast")
        .replace("0%", "N/A%", 1)
        .replace("LCP initial", "LCP --")
        .replace("state : DOWN", "state : --", 1)
    )
    entries = Muninn.parse("vrp", "display interface", output)["interfaces"]
    cellular = entries["Cellular0/0/0"]
    assert "current_state" not in cellular
    assert "bandwidth_utilization_percent" not in cellular["input"]
    assert "control_protocols" not in entries["Dialer1"]
    assert entries["Wlan-Bss1"]["input"]["counters"] == {"broadcast": 0, "multicast": 0}


@pytest.mark.parametrize(
    ("command", "original", "placeholder", "key"),
    [
        ("dir", "801,664", "--", "free_kb"),
        ("display_service-set_all", "Total: 3", "Total: -", "total"),
        ("display_snmp-agent_community_read", "is 2", "is --", "total"),
        ("display_ntp_status", "10.00 ms", "N/A ms", "peer_dispersion_ms"),
    ],
)
def test_vrp_unreported_numbers(
    command: str, original: str, placeholder: str, key: str
) -> None:
    """Omit numeric placeholders even when followed by a unit."""
    output = _capture(command).replace(original, placeholder)
    assert key not in Muninn.parse("vrp", command.replace("_", " "), output)


def test_vrp_board_placeholders() -> None:
    """Omit missing memory and slot counts independently."""
    output = (
        _capture("display_version")
        .replace("8192 M", "-- M")
        .replace("2019/09/10   03:33:17", "--")
        .replace("MPU  Slot  Quantity : 2", "MPU  Slot  Quantity : -")
    )
    result = Muninn.parse("vrp", "display version", output)
    assert "startup_time" not in result["slots"]["MPU"]["11"]
    assert "SDRAM" not in result["slots"]["MPU"]["11"]["memory_mb"]
    assert "MPU" not in result["boards"]["BKP"]["slot_quantity"]


def test_vrp_missing_processor_version() -> None:
    """The NPU heading still starts a new section with a blank PCB version."""
    output = (_FIXTURES / "display_version/002_cx600/input.txt").read_text()
    output = output.replace("CX68L2XEFGFA REV B", "-")
    board = Muninn.parse("vrp", "display version", output)["slots"]["IPU"]["3"]
    assert board["cpu_versions"]["FPGA"] == board["npu_versions"]["FPGA"] == "107"
    assert "PCB" not in board["npu_versions"]


def test_vrp_board_without_components() -> None:
    """Keep the board model immediately before a new slot."""
    output = _capture("display_version")
    start = output.index("  PCB", output.index("MPU CR"))
    output = output[:start] + output[output.index("MPU (Master)") :]
    slots = Muninn.parse("vrp", "display version", output)["slots"]
    assert slots["MPU"]["11"]["model"] == "MPU CR5D0MPUK170"


def test_vrp_license_without_sale() -> None:
    """An item name is sufficient to start a new license item."""
    output = _capture("display_license_verbose").replace(
        " Sale name         : *****0VA5C00\n", ""
    )
    items = Muninn.parse("vrp", "display license verbose", output)["features"][
        "Trial0"
    ]["items"]
    assert "sale_name" not in items["*****LCK00"]
    assert items["*****40VA5C00"]["control_value"] == 80


def test_vrp_partial_module_report() -> None:
    """Omit absent tables and placeholder install times and totals."""
    output = _capture("display_module-information_verbose").partition("***")[0]
    output = output.replace("Total = 1", "Total = --").replace(
        "2020-05-29 09:57:32", "-"
    )
    result = Muninn.parse("vrp", "display module-information verbose", output)
    assert result == {
        "modules": {"semls": {"version": "xxxxxx", "package_name": "xxxxxx.MOD"}}
    }


def test_vrp_rate_intervals() -> None:
    """Retain the last and realtime samples even at the same duration."""
    output = _capture("display_interface").replace(
        "Realtime 80 seconds input rate 0", "Realtime 300 seconds input rate 32"
    )
    rates = Muninn.parse("vrp", "display interface", output)["interfaces"]["NULL0"][
        "input"
    ]["rates"]
    assert rates["Last 300 seconds"]["bits_per_second"] == 0
    assert rates["Realtime 300 seconds"]["bits_per_second"] == 32


def test_vrp_sensor_blank_threshold() -> None:
    """Blank temperature cells do not shift the adjacent thresholds."""
    output = _capture("display_temperature").replace("68    76", "      76", 1)
    sensors = Muninn.parse("vrp", "display temperature", output)["slots"]["2"][
        "sensors"
    ]
    sensor = sensors["LPUF41A"]["0"]["0"]["0"]
    assert "minor_c" not in sensor
    assert sensor["major_c"] == 76
    assert sensor["temperature_c"] == 38


def test_vrp_trunk_state_and_partner() -> None:
    """The partner header and the up-port label identify separate values."""
    output = (
        _capture("display_eth-trunk")
        .replace("Partner:", "")
        .replace("status: up          Number", "status: recovering Number")
    )
    trunk = Muninn.parse("vrp", "display eth-trunk", output)["trunks"]["Eth-Trunk1"]
    assert trunk["operate_status"] == "recovering"
    assert trunk["up_ports"] == 2
    assert trunk["partner_ports"]["GigabitEthernet0/0/11"]["system_priority"] == 65535


def test_vrp_invalid_module_time() -> None:
    """An arbitrary row with the right word count is still malformed."""
    output = _capture("display_module-information_verbose").replace(
        "2020-05-29 09:57:32", "unreadable"
    )
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse("vrp", "display module-information verbose", output)
