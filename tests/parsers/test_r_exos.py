"""EXOS registration, column boundaries, and malformed rows."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.runtime import Muninn


def _capture(case: str) -> str:
    return (Path(__file__).parent / "extreme_exos" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "command"),
    [
        ("show_ports_information/002_stack", "show ports 1:1-1:4,2:55 information"),
        (
            "show_ports_information_port-number/001_stack",
            "show ports 1:* information port-number",
        ),
        (
            "show_ports_information_detail/001_members",
            "show ports 1-2 information detail",
        ),
        (
            "show_ports_transceiver_information_detail/003_alarm",
            "show ports 1,5,7,11 transceiver information detail",
        ),
    ],
)
def test_port_list(runtime: Muninn, case: str, command: str) -> None:
    """Port selectors precede the information keywords."""
    raw = _capture(case)
    base = case.split("/")[0].replace("_", " ")
    assert runtime.parse("exos", command, raw) == runtime.parse(
        "extreme_exos", base, raw
    )


def test_link_state(runtime: Muninn) -> None:
    """A different state preserves the adjacent link count."""
    raw = _capture("show_ports_information/001_legacy")
    raw = raw.replace("ready     - / -567", "down     - / -567")
    ports = runtime.parse("exos", "show ports information", raw)["ports"]
    assert ports["4"][0]["link_state"] == "down"
    assert ports["4"][0]["link_ups"] == 567
    assert ports["17"][0]["link_ups"] == 1234


@pytest.mark.parametrize(
    ("case", "index"),
    [
        ("show_fdb/001_bindings", 2),
        ("show_iparp/001_settings", 1),
        ("show_ipconfig/001_irdp", 16),
        ("show_ports_information_detail/001_members", 23),
        ("show_ports_information_detail/001_members", 57),
        ("show_ports_transceiver_information_detail/001_stack", 4),
        ("show_sharing/001_legacy", 14),
        ("show_vlan/001_routers", 16),
        ("show_vlan_description/001_descriptions", 43),
        ("show_ports_information/002_stack", 5),
        ("show_ports_information_detail/001_members", 11),
        ("show_ports_transceiver_information_detail/002_channels", 60),
        ("show_sharing/001_legacy", 5),
        ("show_vlan/001_routers", 7),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, index: int) -> None:
    """An unrecognized data row identifies the offending text."""
    rows = _capture(case).splitlines()
    rows[index] = "broken row"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("exos", case.split("/")[0].replace("_", " "), "\n".join(rows))


def test_duplicate_neighbor(runtime: Muninn) -> None:
    """A second remote port survives, but an exact duplicate fails."""
    raw = _capture("show_lldp_neighbors/002_management")
    row = raw.splitlines()[4]
    command = "show lldp neighbors"
    extra = row.replace(" 8 ", " 9 ")
    result = runtime.parse("exos", command, raw.replace(row, row + "\n" + extra))
    assert set(result["neighbors"]["15"]["00:00:5E:00:53:30"]) == {"8", "9"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("exos", command, raw.replace(row, row + "\n" + row))


def test_invalid_boolean(runtime: Muninn) -> None:
    """An unexpected preemption token is not a negative answer."""
    raw = _capture("show_vrrp/001_states").replace(" Y 1 ", " X 1 ")
    with pytest.raises(ParseError, match="Invalid boolean"):
        runtime.parse("exos", "show vrrp", raw)


def test_boundary_prompts(runtime: Muninn) -> None:
    """Keep column offsets intact across command echoes and prompts."""
    raw = _capture("show_ports_information/002_stack")
    command = "show ports 1:* information"
    framed = f"* Slot-1 edge.1 # {command}\n{raw}\nSlot-1 edge.2 #"
    assert runtime.parse(
        "exos", command, framed.replace("\n", "\r\n")
    ) == runtime.parse("exos", command, raw)


def test_repeated_display_name(runtime: Muninn) -> None:
    """A display label can repeat, but a physical port number is unique."""
    raw = _capture("show_ports_information/002_stack")
    command = "show ports information"
    ports = runtime.parse("exos", command, raw.replace("Server-1>", "Uplink-A>"))[
        "ports"
    ]
    assert [row["link_ups"] for row in ports["Uplink-A>"]] == [0, 295]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("exos", command, raw.replace("1:3 ", "1:2 "))


def test_sparse_port(runtime: Muninn) -> None:
    """A missing STP count or QoS profile leaves later cells in place."""
    raw = _capture("show_ports_information/001_legacy")
    raw = raw.replace("0    1 3288", "-      3288", 1).replace(
        "none    1 a", "        1 a", 1
    )
    entry = runtime.parse("exos", "show ports information", raw)["ports"]["1"][0]
    assert "link_ups" not in entry and "num_stp" not in entry
    assert entry["num_vlan"] == 3288 and entry["load_master"] == "1"
    assert "qos_profile" not in entry


def test_port_scope_and_events(runtime: Muninn) -> None:
    """Scope ports by virtual router even without a previous event time."""
    raw = _capture("show_ports_information_detail/001_members")
    raw = raw.replace(
        "Port:\t2\n\tVirtual-router:\tVR-Default",
        "Port:\t1\n\tVirtual-router:\tVR-Other",
    )
    raw = raw.replace("        Last: Mon Apr 12 12:30:24 2021", "")
    routers = runtime.parse("exos", "show ports information detail", raw)[
        "virtual_routers"
    ]
    assert routers["VR-Other"]["1"]["link_ups"] == 1
    assert routers["VR-Default"]["1"]["link_ups"] == 0
    assert "last_link_up" not in routers["VR-Default"]["1"]


@pytest.mark.parametrize(
    ("case", "old", "new", "path"),
    [
        ("fdb/001_bindings", "0041", "    ", "vlans 0101 00:0c:29:4b:34:cf age"),
        ("iparp/001_settings", "20 minutes", "-- minutes", "timeout_minutes"),
        (
            "iparp/001_settings",
            "4092",
            "-",
            "virtual_routers VR-Default 10.128.32.4 00:d0:59:17:74:83 vid",
        ),
        (
            "ipconfig/001_irdp",
            "10.255.254.3    /16",
            " " * 19,
            "interfaces VLAN0255 ip_address",
        ),
        ("ipconfig/001_irdp", "    0\n", "\n", "interfaces VLAN0255 nsia"),
        ("ipconfig/001_irdp", "450", "-", "irdp minimum_interval"),
        (
            "ipconfig/001_irdp",
            "Current: 4",
            "Current: -",
            "max_shared_gateways_current",
        ),
        (
            "lldp_neighbors/002_management",
            "120     23",
            "        23",
            "neighbors 15 00:00:5E:00:53:30 8 ttl",
        ),
        (
            "ports_information_detail/001_members",
            "4 members",
            "- members",
            "virtual_routers VR-Default 1 trunk_members",
        ),
        (
            "ports_information_detail/001_members",
            "Tag = 1,",
            "Tag = -,",
            "virtual_routers VR-Default 1 vlans Default internal_tag",
        ),
        (
            "ports_transceiver_information_detail/001_stack",
            "850 nm",
            "N/A nm",
            "ports 1:54 wavelength_nm",
        ),
        (
            "sharing/002_minimum",
            "L2        A",
            "          A",
            "trunks 45 members 45 algorithm",
        ),
        (
            "sharing/001_legacy",
            "R        0",
            "R        -",
            "trunks 1 members 1 link_up_transitions",
        ),
        (
            "slot/001_stack",
            "Empty          0",
            "Empty          -",
            "slots Slot-4 ports",
        ),
        (
            "stacking/001_ring",
            "1     Active",
            "-     Active",
            "nodes e0:a1:29:00:00:01 slot",
        ),
        (
            "stacking/001_ring",
            "Master   CA-",
            "         CA-",
            "nodes e0:a1:29:00:00:01 role",
        ),
        ("version/001_stack", "Rev AD", "Rev N/A", "units Slot-1 revision"),
        (
            "vlan/001_routers",
            "11/16",
            "- /16",
            "virtual_routers VR-Default 19 active_ports",
        ),
        (
            "vrrp/001_states",
            "00:00:00:00:00:00",
            " " * 17,
            "vlans Vlan-C 0003 master_mac_address",
        ),
        (
            "vrrp/001_states",
            "1  2  3 N",
            "-  2  3 N",
            "vlans Vlan-B 0002 tracked_pings",
        ),
        ("vrrp/001_states", "N N  N", "N    N", "vlans Default 0001 group"),
    ],
)
def test_missing_cell(
    runtime: Muninn, case: str, old: str, new: str, path: str
) -> None:
    """A blank or placeholder removes only the intended field."""
    raw = _capture("show_" + case)
    command = "show " + case.split("/")[0].replace("_", " ")
    expected = runtime.parse("exos", command, raw)
    entry = expected
    *keys, field = path.split()
    for key in keys:
        entry = entry[key]
    del entry[field]
    assert runtime.parse("exos", command, raw.replace(old, new, 1)) == expected


def test_stack_current_only(runtime: Muninn) -> None:
    """Read the current selection independently of the configured one."""
    raw = _capture("show_stacking/003_standalone").replace(
        "Native          N/A", "                Alternate"
    )
    port = runtime.parse("exos", "show stacking", raw)["ports"]["1"]
    assert port == {"native": False, "alternate": False, "current": "Alternate"}


@pytest.mark.parametrize(
    ("case", "old", "new"),
    [
        ("iparp/001_settings", "VR-Default    ", "VR-Default\n              "),
        ("ipconfig/001_irdp", "VLAN0255     ", "VLAN0255\n             "),
        (
            "lldp_neighbors/001_stack",
            "WORKSTATION-A      ",
            "WORKSTATION-A\n" + " " * 27,
        ),
        (
            "vlan/001_routers",
            "example-long-vlan-name ",
            "example-long-vlan-name\n                ",
        ),
        (
            "vlan_description/001_descriptions",
            "Mgmt            4095",
            "Mgmt\n                4095",
        ),
        (
            "vlan_description/001_descriptions",
            "> Indicates description string truncated past 57 characters",
            "",
        ),
        ("sharing/001_legacy", "-      R", "       R"),
        ("stacking/003_standalone", "N/A", ""),
    ],
)
def test_optional_formatting(runtime: Muninn, case: str, old: str, new: str) -> None:
    """Wrapped names and optional text preserve the same values."""
    raw = _capture("show_" + case)
    command = "show " + case.split("/")[0].replace("_", " ")
    assert old in raw
    assert runtime.parse("exos", command, raw.replace(old, new, 1)) == runtime.parse(
        "exos", command, raw
    )


def test_patch_continuation(runtime: Muninn) -> None:
    """Reject unexpected text after an image version."""
    raw = _capture("show_switch/001_patches").replace("patch1-56", "patch broken row")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("exos", "show switch", raw)


def test_short_jumbo_placeholder(runtime: Muninn) -> None:
    """An unpadded placeholder keeps the load master in its own field."""
    raw = _capture("show_ports_information/001_legacy").replace("9216", "-", 1)
    entry = runtime.parse("exos", "show ports information", raw)["ports"]["1"][0]
    assert "jumbo_size" not in entry and entry["load_master"] == "1"


def test_long_chassis_id(runtime: Muninn) -> None:
    """Keep the entire chassis ID when the remote port wraps."""
    chassis = "WORKSTATION-GROUND-FLOOR"
    raw = _capture("show_lldp_neighbors/001_stack").replace(
        "WORKSTATION-A      ", chassis + "\n" + " " * 27
    )
    neighbors = runtime.parse("exos", "show lldp neighbors", raw)["neighbors"]
    assert neighbors["1:5"][chassis]["00:00:5E:00:53:01"]["age"] == 638


@pytest.mark.parametrize(
    ("case", "index", "bad"),
    [
        ("show_fdb/001_bindings", 2, "    x - broken row"),
        ("show_ipconfig/001_irdp", 17, "(bad) broken row"),
        ("show_stacking/003_standalone", 6, "stacking-support: broken row"),
    ],
)
def test_misplaced_text(runtime: Muninn, case: str, index: int, bad: str) -> None:
    """Reject legend-like data and text before the configuration column."""
    rows = _capture(case).splitlines()
    rows[index] = bad
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("exos", case.split("/")[0].replace("_", " "), "\n".join(rows))


def test_unaddressed_vlan_flags(runtime: Muninn) -> None:
    """Exclude address padding from flags on an unnumbered VLAN."""
    flags = "------I--------------------"
    raw = _capture("show_vlan/001_routers").replace(
        "-" * 47 + "   ANY", "-" * 20 + flags + "   ANY", 1
    )
    vlan = runtime.parse("exos", "show vlan", raw)["virtual_routers"]["VR-Default"][
        "17"
    ]
    assert vlan["flags"] == flags and "protocol_address" not in vlan
