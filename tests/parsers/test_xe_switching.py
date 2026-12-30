"""Edge cases derived from IOS-XE switching captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "token"),
    [
        ("show interfaces mtu", "show_interfaces_mtu/001_stack", "1500"),
        ("show interfaces accounting", "show_interfaces_accounting/001_idle", "22150"),
        ("show vlan filter", "show_vlan_filter/001_ranges", "3-5,15"),
        ("show vlan mapping", "show_vlan_mapping/001_translation", "20"),
        (
            "show spanning-tree mst detail",
            "show_spanning-tree_mst_detail/001_local_root",
            "493",
        ),
        (
            "show spanning-tree interface Gi1/0/1 detail",
            "show_spanning-tree_interface_Gi1_0_1_detail/001_guard",
            "sent 12",
        ),
    ],
)
def test_bad_row(command: str, case: str, token: str) -> None:
    """One bad row must not disappear from an otherwise readable table."""
    output = _capture(case).replace(token, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn().parse("iosxe", command, output)


def test_duplicate_secondary_vlan() -> None:
    """A repeated interface is valid only with another secondary VLAN."""
    output = _capture("show_interfaces_private-vlan_mapping/001_secondary")
    with pytest.raises(ParseError, match="501"):
        Muninn().parse(
            "iosxe",
            "show interfaces private-vlan mapping",
            output.replace("502", "501"),
        )


def test_port_down() -> None:
    """A port may have a different state and omit its detailed counters."""
    output = _capture("show_spanning-tree_interface_Gi3_0_46_detail/001_learning")
    header = output.splitlines()[0].replace("designated learning", "down")
    result = Muninn().parse(
        "iosxe", "show spanning-tree interface Gi3/0/46 detail", header
    )
    port = result["instances"]["MST0"]["GigabitEthernet3/0/46"]
    assert port["status"] == "down"
    assert "bpdu" not in port


def test_accounting_placeholder() -> None:
    """Omit an unavailable rate without dropping adjacent zero rates."""
    output = _capture("show_interfaces_Gi0_0_0_accounting/001_rates")
    output = output.replace("370708           0", "370708         N/A")
    data = Muninn().parse("iosxe", "show interfaces Gi0/0/0 accounting", output)
    counters = data["interfaces"]["GigabitEthernet0/0/0"]["protocols"]["Other"]
    assert "rx_bps" not in counters
    assert counters["rx_pps"] == 0


def test_vlan_status_and_id() -> None:
    """Keep new status values and reject an unrelated extended table."""
    output = _capture("show_vlan_id_100/001_no_ports").replace("active", "down")
    runtime = Muninn()
    result = runtime.parse("iosxe", "show vlan id 100", output)
    assert result["vlans"]["100"]["status"] == "down"
    with pytest.raises(ParseError, match="101  enet"):
        runtime.parse(
            "iosxe", "show vlan id 100", output.replace("100  enet", "101  enet")
        )


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show vlan", "show_vlan/001_basic"),
        (
            "show spanning-tree detail",
            "show_spanning-tree_detail/002_rstp_root_single_port",
        ),
    ],
)
def test_released_parsers_keep_skipping_unrelated_lines(
    command: str, case: str
) -> None:
    """Stricter single-entry views must leave released commands unchanged."""
    output = _capture(case)
    runtime = Muninn()
    assert runtime.parse(
        "iosxe", command, output + "\nunrecognized detail\n"
    ) == runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    "case",
    [
        "show_interfaces_Te3_1_3_capabilities/001_cable",
        "show_system_mtu/001_global",
        "show_vlan_mapping/001_translation",
        "show_vlan_filter/001_ranges",
        "show_vlan_access-map/002_ipv6",
        "show_vlan_id_540/001_remote_span",
        "show_interfaces_accounting/001_idle",
        "show_spanning-tree_mst_detail/002_remote_root",
        "show_spanning-tree_interface_Gi1_0_1_detail/001_guard",
        "show_interfaces_mtu/001_stack",
    ],
)
def test_framing(case: str) -> None:
    """Prompts and command echoes at the edges leave all data intact."""
    runtime = Muninn()
    directory = (_FIXTURES / case).parent
    override = directory / "command.txt"
    command = (
        override.read_text().strip()
        if override.exists()
        else directory.name.replace("_", " ")
    )
    output = _capture(case)
    framed = f"edge-1# {command}\n{output}\nedge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, output
    )


def test_stack_capture_does_not_establish_module_form() -> None:
    """Neither stack capture represents a single module."""
    with pytest.raises(ParserNotFoundError):
        Muninn().parse(
            "iosxe",
            "show interfaces mtu module 1",
            _capture("show_interfaces_mtu/001_stack"),
        )


def test_mtu_name_without_mtu() -> None:
    """Keep numeric names and names that fill their column."""
    output = _capture("show_interfaces_mtu/001_stack")
    output = output.replace("LINK_to_DNAC_switc 1500", "1234").replace(
        "Fo1/0/1                         ", "Fo1/0/1      abcdefghijklmnopqrs"
    )
    ports = Muninn().parse("iosxe", "show interfaces mtu", output)["interfaces"]
    assert ports["FortyGigabitEthernet2/0/1"] == {"name": "1234"}
    assert ports["FortyGigabitEthernet1/0/1"] == {
        "name": "abcdefghijklmnopqrs",
        "mtu": 1500,
    }


def test_blank_flow_control_columns() -> None:
    """A missing oper state or pause count cannot shift the receive columns."""
    output = _capture("show_flowcontrol_interface_Twe3_0_1/001_disagree")
    output = output.replace("Unsupp.  on", "         on").replace(
        "2395193 0", "2395193"
    )
    data = Muninn().parse("iosxe", "show flowcontrol interface Twe3/0/1", output)
    assert data["interfaces"]["TwentyFiveGigE3/0/1"] == {
        "send_admin": "Unsupp.",
        "receive_admin": "on",
        "receive_oper": "disagree",
        "rx_pause": 2395193,
    }


def test_sparse_accounting() -> None:
    """Keep the multiword protocol and the counters following a blank cell."""
    output = _capture("show_interfaces_accounting/002_descriptions")
    output = output.replace("154          2", "             2")
    data = Muninn().parse("iosxe", "show interfaces accounting", output)
    assert data["interfaces"]["GigabitEthernet12"]["protocols"]["DEC MOP"] == {
        "pkts_in": 2,
        "pkts_out": 2,
        "chars_out": 154,
    }


def test_extra_accounting_counter() -> None:
    """An extra counter cannot become part of the protocol name."""
    output = _capture("show_interfaces_accounting/002_descriptions")
    with pytest.raises(ParseError, match="42241938 45"):
        Muninn().parse(
            "iosxe",
            "show interfaces accounting",
            output.replace("42241938", "42241938 45"),
        )


def test_wrapped_speed_list() -> None:
    """Read a speed list continued after a comma."""
    output = _capture("show_interfaces_capabilities/001_copper")
    output = output.replace(
        "10,100,1000,auto", "10,100,\n                         1000,auto", 1
    )
    ports = Muninn().parse("iosxe", "show interfaces capabilities", output)[
        "interfaces"
    ]
    assert ports["GigabitEthernet1/0/1"]["speed"] == ["10", "100", "1000", "auto"]


def test_blank_native_tagging_columns() -> None:
    """Mode and state can be independently blank."""
    output = _capture("show_vlan_dot1q_tag_native/001_trunks")
    output = output.replace("trunk", "     ", 1).rstrip().removesuffix("disabled")
    ports = Muninn().parse("iosxe", "show vlan dot1q tag native", output)["interfaces"]
    assert ports["TwoGigabitEthernet1/0/4"] == {"tagging_state": "disabled"}
    assert ports["GigabitEthernet3/0/24"] == {"operational_mode": "trunk"}


def test_global_native_tagging() -> None:
    """The global setting can precede the port table, with or without rows."""
    command = "show vlan dot1q tag native"
    table = _capture("show_vlan_dot1q_tag_native/001_trunks")
    ports = Muninn().parse("iosxe", command, table)["interfaces"]
    output = "dot1q native vlan tagging is disabled globally\n\n" + table
    expected = {"native_vlan_tagging": "disabled", "interfaces": ports}
    assert Muninn().parse("iosxe", command, output) == expected
    headings = output[: output.index("Tw1/0/4")]
    expected = {"native_vlan_tagging": "disabled"}
    assert Muninn().parse("iosxe", command, headings) == expected


def test_vlan_mapping_blanks() -> None:
    """Keep each interface's own columns without inferring a total."""
    output = _capture("show_vlan_mapping/001_translation")
    output = (
        output.replace("configured: 2", "configured: -")
        .replace("20", "  ", 1)
        .rstrip()
        .removesuffix("1-to-1")
    )
    result = Muninn().parse("iosxe", "show vlan mapping", output)
    assert "total_mappings" not in result
    assert result["interfaces"]["TwentyFiveGigE1/0/12"]["10"] == {"operation": "1-to-1"}
    assert result["interfaces"]["TwentyFiveGigE2/0/1"]["10"] == {"translated_vlan": 20}


def test_missing_vlan_values() -> None:
    """Retain identifiers when the final column is blank."""
    output = _capture("show_interfaces_private-vlan_mapping/001_secondary")
    runtime = Muninn()
    data = runtime.parse(
        "iosxe",
        "show interfaces private-vlan mapping",
        output.replace("community", "", 1),
    )
    assert data["interfaces"]["VLAN70"]["71"] == {}
    usage = _capture("show_vlan_internal_usage/001_routed")
    data = runtime.parse(
        "iosxe", "show vlan internal usage", usage.replace("GigabitEthernet0/0", "")
    )
    assert data["vlans"]["1006"] == {}


def test_vlan_id_missing_values() -> None:
    """Keep the translation columns when MTU and Remote SPAN are unavailable."""
    output = _capture("show_vlan_id_540/001_remote_span")
    output = output.replace("1500", "    ").replace("Disabled", "-")
    data = Muninn().parse("iosxe", "show vlan id 540", output)
    vlan = data["vlans"]["540"]
    assert "mtu" not in vlan and "remote_span" not in vlan
    assert vlan["trans1"] == vlan["trans2"] == 0
    assert data["private_vlans"] == {}


def test_optional_access_map_sections() -> None:
    """Missing sections cannot consume a neighboring sequence."""
    output = _capture("show_vlan_access-map/001_empty_clauses")
    output = output.replace("  Match clauses:\n", "", 1).replace(
        "  Action:\n    forward\n", "", 1
    )
    maps = Muninn().parse("iosxe", "show vlan access-map", output)["access_maps"]
    assert maps["ed"]["20"] == {"action": "drop"}
    assert maps["fg"]["10"] == {"match_clauses": {}}


def test_wrapped_filter() -> None:
    """Keep the final range on a continuation line."""
    output = _capture("show_vlan_filter/001_ranges").replace("3-5,15", "3-5,\n  15")
    maps = Muninn().parse("iosxe", "show vlan filter", output.replace("100", "-"))[
        "vlan_maps"
    ]
    assert maps == {"mordred": ["3-5", "15"], "karim": []}


def test_wrapped_interface() -> None:
    """A long interface may leave the settings on a continuation line."""
    output = _capture("show_flowcontrol_interface_Gi1_0_1/001_legacy")
    wrapped = output.replace("Gi1/0/1", "GigabitEthernet1/0/1\n       ")
    command = "show flowcontrol interface Gi1/0/1"
    runtime = Muninn()
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, output
    )


def test_wrapped_vlan_name_and_long_status() -> None:
    """Read the wrapped status as a whole word."""
    output = _capture("show_vlan_id_100/001_no_ports")
    name = "east-campus-users-restricted-network"
    output = output.replace(
        "VLAN0100                         active", f"{name}\n{' ' * 38}inconsistent"
    )
    vlan = Muninn().parse("iosxe", "show vlan id 100", output)["vlans"]["100"]
    assert (vlan["name"], vlan["status"], vlan["ports"]) == (name, "inconsistent", [])


def test_sparse_mst_details() -> None:
    """Omit unavailable values without losing another instance of a port."""
    output = _capture("show_spanning-tree_mst_detail/001_local_root")
    output = output.replace("age 35", "age -", 1).replace("sent 493", "sent N/A", 1)
    output = output.replace("1-99,201-4094", "none")
    instances = Muninn().parse("iosxe", "show spanning-tree mst detail", output)[
        "instances"
    ]
    name = "GigabitEthernet1/0/23"
    assert instances["0"]["mapped_vlans"] == []
    assert "max_age" not in instances["0"]["operational"]
    assert instances["0"]["interfaces"][name]["bpdu"] == {"received": 0}
    assert instances["10"]["interfaces"][name]["mrecords"]["sent"] == 493


def test_sparse_port_details() -> None:
    """Unavailable timers and counters leave their siblings intact."""
    output = _capture("show_spanning-tree_interface_Gi3_0_46_detail/001_learning")
    output = output.replace("age 0", "age N/A").replace("sent 9", "sent -")
    data = Muninn().parse(
        "iosxe", "show spanning-tree interface Gi3/0/46 detail", output
    )
    port = data["instances"]["MST0"]["GigabitEthernet3/0/46"]
    assert port["timers"] == {"forward_delay": 13, "hold": 0}
    assert port["bpdu"] == {"received": 0}
