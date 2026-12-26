"""Regression checks for IOS-XR interface monitors and controller diagnostics."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_WIDE = "monitor_interface_TenGigE0_0_1_0_FortyGigE0_0_0_0_wide_full-name"
_CALENDARS = "show_controllers_fia_diagshell_0_diag_egr_calendars_location_all"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "old", "new"),
    [
        ("monitor_interface", "81.2G/0", "broken"),
        (_WIDE, "Interface : FortyGigE0/0/0/0", "Interface : TenGigE0/0/1/0"),
        (_CALENDARS, "101000014", "bad rate"),
        ("show_platform_vm", "0/0/CPU0", "0/RP0/CPU0"),
        ("show_platform_summary_location_all", "380 Watts", "bad Watts"),
        ("admin_show_controller_fabric_health", "6/0/6", "invalid"),
        ("show_controllers_hundredgige_all", "0x8001=", "0x8000="),
        ("admin_show_controller_fabric_health", "0/FC1", "0/FC0"),
        ("show_controllers_hundredgige_all", "Lane 1 Tx power", "Lane 0 Tx power"),
        ("show_platform_security_tam_device-info_location_all", "Device PID", "bad"),
        (
            "show_controller_fia_diagshell_0_l2_show_location_all",
            "Trunk=0",
            "Trunk=bad",
        ),
    ],
)
def test_corrupt_row(runtime: Muninn, directory: str, old: str, new: str) -> None:
    """Reject unreadable rows and duplicates with the offending text."""
    path = _ROOT / directory / "command.txt"
    cmd = path.read_text().strip() if path.exists() else directory.replace("_", " ")
    raw = _capture(directory)
    assert old in raw
    with pytest.raises(ParseError) as error:
        runtime.parse("iosxr", cmd, raw.replace(old, new, 1))
    assert new in str(error.value)


def test_monitor_variants(runtime: Muninn) -> None:
    """Only captured command forms are registered."""
    runtime.parse(
        "iosxr", "monitor interface filter physical", _capture("monitor_interface")
    )
    cmd = "monitor interface Te0/0/1/0 Fo0/0/0/0"
    raw = _capture(_WIDE)
    runtime.parse("iosxr", cmd + " wide full-name", raw)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxr", cmd + " full-name wide", raw)
    raw = _capture("monitor_interface_TenGigE0_0_1_0").replace("is up", "is down")
    result = runtime.parse("iosxr", "monitor interface Te0/0/1/0 full-name", raw)
    entry = result["samples"]["00:00:02"]["interfaces"]["TenGigabitEthernet0/0/1/0"]
    assert entry["status"] == entry["line_protocol"] == "down"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxr", "monitor interface Te0/0/1/0|include", raw)


def test_calendar_nodes(runtime: Muninn) -> None:
    """Keep the same port under two nodes and omit a missing rate in place."""
    raw = _capture(_CALENDARS)
    other = raw[raw.index("Node ID:") :].replace("0/0/CPU0", "0/1/CPU0")
    other = other.replace("LOW", "Future").replace("336671", "-")
    cmd = 'show controllers fia diagshell 2 "diag egr_calendars" location all'
    nodes = runtime.parse("iosxr", cmd, raw + "\n" + other)
    assert nodes["0/0/CPU0"]["0"]["egq_port_rate"] == 336671
    port = nodes["0/1/CPU0"]["0"]
    assert "egq_port_rate" not in port
    assert port["priority"] == "Future" and port["egq_if_rate"] == 990000


def test_partial_hundredgige(runtime: Muninn) -> None:
    """An unavailable PHY leaves the printed controller state intact."""
    raw = _capture("show_controllers_hundredgige_all").partition("Phy:")[0]
    raw = raw.replace("Up", "Down").replace("Green On", "N/A")
    result = runtime.parse("iosxr", "show controllers hundredgige all", raw)
    assert result["interfaces"]["HundredGigabitEthernet0/0/0/0"] == {
        "admin_state": "enabled",
        "oper_state": "Down",
    }


def test_policer_type(runtime: Muninn) -> None:
    """Retain an unfamiliar type without moving the rate columns."""
    raw = _capture("show_lpts_pifib_hardware_police_location")
    result = runtime.parse(
        "iosxr",
        "show lpts pifib hardware police location 0/7/CPU0",
        raw.replace("Static", "Adaptive", 1),
    )
    flow = result["flow_types"]["unconfigured-default"]
    assert flow["type"] == "Adaptive" and flow["current_rate"] == 2500


@pytest.mark.parametrize(
    "directory",
    [
        "show_asic_errors_all_location",
        "show_cef_drops_location",
        "show_controllers_fabric_fia_drops_egress_location",
        "show_controllers_fabric_fia_drops_ingress_location",
        "show_controllers_fabric_fia_errors_egress_location",
        "show_controllers_fabric_fia_errors_ingress_location",
        "show_lpts_pifib_hardware_police_location",
    ],
)
def test_released_output(runtime: Muninn, directory: str) -> None:
    """Released parsers accept extra footer lines after their counters."""
    cmd = (_ROOT / directory / "command.txt").read_text().strip()
    raw = _capture(directory)
    assert runtime.parse("iosxr", cmd, raw + "\nEnd of report\n") == runtime.parse(
        "iosxr", cmd, raw
    )


def test_vm_sparse_columns(runtime: Muninn) -> None:
    """Blank partner and address fields stay in place after a wrapped node."""
    raw = _capture("show_platform_vm").replace("NONE", "    ").replace("192.0.0.4", "")
    name = "0/very-long-RP0/CPU0"
    raw = raw.replace("0/RP0/CPU0      ", name + "\n" + " " * 16)
    result = runtime.parse("iosxr", "show platform vm", raw)
    assert result[name] == {"node_type": "RP (ACTIVE)", "sw_status": "FINAL Band"}
    assert result["0/0/CPU0"]["ip_address"] == "192.0.0.6"


def test_sparse_monitor(runtime: Muninn) -> None:
    """A long name can wrap and missing byte or drop pairs retain their positions."""
    raw = _capture("monitor_interface").replace("#monitor", "# monitor")
    raw = raw.replace("Fo0/0/0/0", "FortyGigabitEthernet0/0/0/0\n")
    raw = raw.replace("81.2G/0", "       ").replace("0/0             0/0", "3/1", 1)
    sample = runtime.parse("iosxr", "monitor interface", raw.replace("\n", "\r\n"))
    traffic = sample["samples"]["00:00:08"]["interfaces"][
        "FortyGigabitEthernet0/0/0/0"
    ]["traffic"]
    assert "input_bytes" not in traffic and "output_total_drops" not in traffic
    assert traffic["output_bytes"] == "7.5G" and traffic["input_total_drops"] == 3


def test_sparse_deltas(runtime: Muninn) -> None:
    """Counters and deltas can each be absent."""
    raw = _capture("monitor_interface_TenGigE0_0_1_0")
    raw = raw.replace("58190551", " " * 8).replace(
        "49426443                            1", "49426443"
    )
    result = runtime.parse("iosxr", "monitor interface Te0/0/1/0", raw)
    traffic = result["samples"]["00:00:02"]["interfaces"]["TenGigabitEthernet0/0/1/0"][
        "traffic"
    ]
    assert traffic["input_packets_delta"] == 0 and "input_packets" not in traffic
    assert (
        traffic["output_packets"] == 49426443 and "output_packets_delta" not in traffic
    )


def test_l2_placeholders(runtime: Muninn) -> None:
    """Omit missing numeric fields and retain the static flag."""
    directory = "show_controller_fia_diagshell_0_l2_show_location_all"
    raw = _capture(directory).replace("Trunk=0", "Trunk=-").replace("0x3001", "N/A")
    cmd = (_ROOT / directory / "command.txt").read_text().strip()
    entry = runtime.parse("iosxr", cmd, raw)["0/0/CPU0"]["2524"]["fc:00:00:ff:01:0c"]
    assert entry == {"gport": "0xc000000", "static": True}


def test_fabric_partial(runtime: Muninn) -> None:
    """Accept the admin echo, unavailable counts, and an absent rack section."""
    cmd = "admin show controller fabric health"
    raw = "RP/0/RP0/CPU0:R1# " + cmd + "\n" + _capture(cmd.replace(" ", "_"))
    raw = raw.replace("36/30/6", "36/N/A/6").replace("|  Ok |", "|     |", 1)
    raw = raw.replace("1        No", "-")
    result = runtime.parse("iosxr", cmd, raw.partition("Rack Health:")[0])
    assert "rack_health" not in result
    assert "0/FC0" not in result["collaborator_process_state"]["sfe_status"]
    assert result["router_health"]["sfe_asics"] == {"total": 36, "down": 6}
    assert result["router_health"]["planes"]["2"] == {
        "admin_state": "UP",
        "plane_state": "DN",
    }


def test_sparse_controller(runtime: Muninn) -> None:
    """Keep current status and individual measurements on a partially reported port."""
    raw = _capture("show_controllers_hundredgige_all")
    raw = re.sub(r"Previous (PCS|Alarm) Status:.*?Current", "Current", raw, flags=re.S)
    raw = raw.replace("0.5442 mW", "- mW").replace("27.8658 degC", "N/A degC")
    raw = raw.replace("Lane 0 : 0                0", "Lane 0 :                  7")
    raw = raw.replace("9000 ms", "- ms").replace("MTU: 9216 bytes", "MTU: - bytes", 1)
    raw = raw.replace("No unicast addresses in filter", "").replace(
        "Signal Degrade: 10e-6 (no-alarm)", ""
    )
    result = runtime.parse("iosxr", "show controllers hundredgige all", raw)
    name = "HundredGigabitEthernet0/0/0/0"
    assert "unicast_filter" not in result["interfaces"][name]["mac_address"]
    assert "signal_degrade" not in result["interfaces"][name]["operational_values"]
    config = result["management"][name]["config"]
    assert "mtu_bytes" not in config and config["carrier_delay"] == {"down_ms": 50}
    diag = result["diagnostics"]["FBN19122017"]
    assert "previous" not in diag["pcs"] and "previous_alarm_status" not in diag
    assert diag["pcs"]["bip_errors"]["0"] == {"odd": 7}
    assert "temperature_c" not in diag["cpak"]
    lane = diag["cpak"]["lanes"]["0"]
    assert "tx_power_mw" not in lane and lane["tx_power_dbm"] == -2.6
