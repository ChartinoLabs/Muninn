"""Edge cases based on the controller and multicast CLI captures."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_ETHERNET = "show controllers ethernet-controller "
_SCAN = "show consistency-checker mcast l3 start "


def _capture(command: str) -> str:
    directory = _ROOT / command.replace(" ", "_").replace("/", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize("scope", ["vrf blue 239.1.1.1 10.0.0.1", "vlan 42 239.1.1.1"])
def test_single_entry_scope(runtime: Muninn, scope: str) -> None:
    """Unscoped acknowledgments cannot establish VRF or VLAN support."""
    output = _capture(_SCAN + "239.1.1.1").replace("2256", "21")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _SCAN + scope, output)


def test_vdsl_without_line_data(runtime: Muninn) -> None:
    """A down controller may omit the entire line table."""
    command = "show controller VDSL 0/0/0"
    output = _capture(command).split("Line 0:")[0].replace("is UP", "is DOWN")
    result = runtime.parse("iosxe", command, output)
    assert result["status"] == "DOWN"
    assert "lines" not in result


@pytest.mark.parametrize("missing", ["N/A", ""])
def test_link_state(runtime: Muninn, missing: str) -> None:
    """Keep a multiword state and omit the missing MIB count."""
    command = _ETHERNET + "Gi1/0/4 link-status"
    output = (
        _capture(command)
        .replace("LinkUp", "waiting for sync")
        .replace("553413504", missing)
    )
    result = runtime.parse("iosxe", command, output)
    assert result["phy_status"]["phy_link_status"] == "waiting for sync"
    assert "TX legal frames counter" not in result["mib_counters"]


@pytest.mark.parametrize(
    ("command", "old", "new", "message"),
    [
        ("show controller T1", "0 Slip Secs", "bad Slip Secs", "bad Slip Secs"),
        ("show controller VDSL 0/0/0", "1335", "oops", "oops"),
        (_ETHERNET + "Gi1/0/1 phy detail", "0001 : 7949", "0000 : 7949", "7949"),
        (_ETHERNET + "Gi1/4 preemption drops", "[13]", "[bad]", "bad"),
        (_ETHERNET + "Gi1/0/24 mac", '"RESET":', '"INACTIVE":', "INACTIVE"),
        ("show controllers power inline module 1", "17   7", "17", "Timers"),
        ("show crypto datapath ipv4 snapshot non-zero", "118", "oops", "oops"),
        ("show controllers power inline module 1", "FF   0", "zz   0", "zz"),
        ("show crypto datapath ipv4 snapshot non-zero", "378", "bad", "bad"),
        (
            "show crypto datapath ipv4 snapshot non-zero",
            "  crypto check",
            "  stray\n  crypto check",
            "stray",
        ),
        (_ETHERNET + "Gi1/0/24 mac", '"PRE_INIT": 0', '"PRE_INIT": "bad"', "bad"),
        (_ETHERNET + "Gi1/0/24 mac", '"index_0": {}', '"index_0": false', "index_0"),
        (_ETHERNET + "Gi1/0/4 link-status", "TX legal frames counter", "junk", "junk"),
        (
            _ETHERNET + "Gi1/4 preemption stats",
            "64 byte frames",
            "64 byte frames   corrupt",
            "corrupt",
        ),
        ("show controller VDSL 0/0/0", "14.2", "NaN", "NaN"),
        (
            _ETHERNET + "Gi1/0/4 link-status",
            "553413504",
            "N/A\nTX legal frames counter : 987",
            "987",
        ),
        (
            "show controller T1",
            "0 Slip Secs",
            "- Slip Secs, 9 Slip Secs",
            "9 Slip Secs",
        ),
        (
            "show crypto datapath ipv4 snapshot non-zero",
            "245      1st round ok",
            "-      2nd round ok",
            "118",
        ),
        (
            "show controllers power inline module 1",
            "Command 1",
            "Command 0 on each port : -\nCommand 1",
            "Command 0",
        ),
        (_SCAN + "all", "run-id 2252", "run-id 777", "777"),
    ],
)
def test_invalid_row(
    runtime: Muninn, command: str, old: str, new: str, message: str
) -> None:
    """Reject unreadable rows, duplicate keys, and inconsistent identifiers."""
    output = _capture(command).replace(old, new, 1)
    with pytest.raises(ParseError, match=message):
        runtime.parse("iosxe", command, output)


def test_interval_placeholders(runtime: Muninn) -> None:
    """Omit unavailable interval lengths and counters without changing sections."""
    command = "show controller T1"
    output = _capture(command).replace("446", "--").replace("0 Slip", "not set Slip")
    entry = runtime.parse("iosxe", command, output)["controllers"]["T1 0/1/0"]
    assert "elapsed_seconds" not in entry["current_interval"]
    assert "Slip Secs" not in entry["current_interval"]["counters"]
    assert entry["total_data"]["last_hours"] == 24


def test_serial_controller_name(runtime: Muninn) -> None:
    """T3 describes the serial mode in this capture."""
    output = _capture("show controller Serial1/0/0").replace("is up", "is down")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show controller T3", output)


def test_sparse_dsl_tables(runtime: Muninn) -> None:
    """Keep blank transceiver, band, and channel readings aligned."""
    command = "show controller VDSL 0/0/0"
    output = (
        _capture(command)
        .replace("1335", "    ")
        .replace("7.8", "   ")
        .replace("14.2 dBm", "N/A")
        .replace("55434", "")
    )
    line = runtime.parse("iosxe", command, output)["lines"]["0"]
    assert "total_fecc" not in line["transceivers"]["XTU-R (DS)"]
    assert line["transceivers"]["XTU-C (US)"]["total_fecc"] == 962
    assert line["transceivers"]["XTU-C (US)"]["actual_power_dbm"] == 8.8
    assert "line_attenuation_db" not in line["bands"]["D2"]
    assert line["bands"]["D3"]["line_attenuation_db"] == 8.6
    assert "speed_kbps" not in line["channels"]["US"]["Channel0"]


def test_wrapped_header_and_port_state(runtime: Muninn) -> None:
    """Read the interface ID after a line break and keep text states."""
    command = _ETHERNET + "Te1/0/13 port-info"
    output = (
        _capture(command)
        .replace(" (if_id", "\n (if_id")
        .replace(
            "Admin link state ........... [1]", "Admin link state ........... [dormant]"
        )
    )
    result = runtime.parse("iosxe", command, output)
    assert result["if_id"] == 1043
    assert result["port_context"]["admin_link_state"] == "dormant"


@pytest.mark.parametrize(
    ("suffix", "key"), [("drops", "express_tx_drops"), ("handshake", "verify_rx")]
)
def test_empty_counter(runtime: Muninn, suffix: str, key: str) -> None:
    """Omit an empty bracketed reading."""
    command = _ETHERNET + "Gi1/4 preemption " + suffix
    output = _capture(command).replace("[13]", "[]")
    assert key not in runtime.parse("iosxe", command, output)[suffix]


def test_preemption_columns(runtime: Muninn) -> None:
    """Keep a lone count under its printed heading."""
    command = _ETHERNET + "Gi1/4 preemption stats"
    row = "0                    0"
    output = (
        _capture(command).replace(row, "                    7", 1).replace(row, "9", 1)
    )
    counters = runtime.parse("iosxe", command, output)["receive"]
    assert "Total frames received" not in counters["express"]
    assert counters["preemptable"]["Total frames received"] == 7
    assert counters["express"]["64 byte frames"] == 9
    assert "64 byte frames" not in counters["preemptable"]


def test_partial_register(runtime: Muninn) -> None:
    """Retain the register name when both readings are unavailable."""
    command = _ETHERNET + "Gi1/0/1 phy detail"
    output = _capture(command).replace("1940", "N/A").replace("0001 1001 0100 0000", "")
    assert runtime.parse("iosxe", command, output)["registers"]["0000"] == {
        "name": "Control Register"
    }


def test_partial_mac_dump(runtime: Muninn) -> None:
    """Omit unprinted objects and keep empty addressed banks keyed by SerDes ID."""
    command = _ETHERNET + "Gi1/0/24 mac"
    lines = _capture(command).splitlines()
    dump = json.loads("\n".join(lines[7:-1]))
    del dump["mpp_port_0_0_36:6"]
    phy = dump["multiport_phy_0_0_36"]
    del phy["eye_capture"]
    phy["reg_dump"]["Quad_Reg"] = []
    output = "\n".join([*lines[:7], json.dumps(dump)])
    result = runtime.parse("iosxe", command, output)
    assert "diagnostic" not in result and "mpp_ports" not in result
    parsed = result["multiport_phys"]["multiport_phy_0_0_36"]
    assert "eye_capture" not in parsed
    assert parsed["reg_dump"]["Quad_Reg"] == {}


def test_single_poe_path(runtime: Muninn) -> None:
    """Report the one printed log path."""
    command = "show controllers power inline"
    output = _capture(command).splitlines()[1]
    assert runtime.parse("iosxe", command, output) == {
        "firmware_logs": "/flash/poe_fw_logs_sw1*"
    }


def test_blank_poe_timer(runtime: Muninn) -> None:
    """Keep timers aligned with the unnamed port columns."""
    command = "show controllers power inline module 1"
    output = (
        _capture(command).replace("N     N", "      N", 1).replace("17   7", "     7")
    )
    ports = runtime.parse("iosxe", command, output)["instances"]["0"]["ports"]
    assert "pending_event_flag" not in ports[0]
    assert ports[1]["pending_event_flag"] == "N"
    assert "timers" not in ports[4]
    assert ports[9]["timers"] == 31
