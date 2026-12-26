"""IOS-XR parser edge cases based on the command captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "cisco_iosxr"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "directory",
    [
        "show_hsrp_bfd",
        "show_hsrp_statistics",
        "show_interface_sparse",
        "show_inventory_vendor-type",
        "show_lslib_server_producer_detail",
        "show_diag_details",
    ],
)
def test_unreadable_row(runtime: Muninn, directory: str) -> None:
    """Report a damaged row even after a complete record."""
    text = _capture(directory) + "\n    corrupted data row\n"
    with pytest.raises(ParseError, match="corrupted data row"):
        runtime.parse("ios-xr", directory.replace("_", " "), text)


def test_bfd_groups(runtime: Muninn) -> None:
    """Preserve another group on the same destination and reject duplicates."""
    text = _capture("show_hsrp_bfd")
    row = text.splitlines()[3]
    cmd = "show hsrp bfd"
    extra = row.replace("inactive", "down").replace(" 10", " 11")
    data = runtime.parse("ios-xr", cmd, text + "\n" + extra)
    interface = "GigabitEthernet0/2/0/17"
    groups = data["interfaces"][interface]["12.0.0.2"][interface]
    assert groups["11"]["state"] == "down"
    assert groups["10"]["state"] == "inactive"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("ios-xr", cmd, text + "\n" + row)


def test_sparse_placeholders(runtime: Muninn) -> None:
    """Keep a new state and omit a missing numeric column."""
    text = _capture("show_interface_sparse").replace("up", "testing", 1)
    text = text.replace("10000000", "N/A", 1)
    entry = runtime.parse("ios-xr", "show interface sparse", text)["interfaces"][
        "BVI100"
    ]
    assert entry["operational_state"] == "testing"
    assert "max_bandwidth_kbit" not in entry
    assert entry["effective_bandwidth_kbit"] == 10000000


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        (
            "show controllers optics 0/0/0/2 observable-info",
            "show controller optics 0/0/0/2 observable-info\n"
            "Tue Jan 14 21:03:38.702 UTC\n\n"
            "Observable information is not available on the port\n",
        ),
        (
            "show controller optics 0/0/0/25 prbs-capability-info",
            "RP/0/RP0/CPU0:ios#show controllers optics 0/0/0/25 prbs-capability-info \n"
            "Mon Sep 22 17:43:57.835 UTC\n\n"
            "PRBS capability information is not available on the port\n",
        ),
    ],
)
def test_unavailable_optics(runtime: Muninn, command: str, reply: str) -> None:
    """Both captured unavailable-port replies have no data."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, reply)
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, reply + "RP/0/RP0/CPU0:ios#")


def test_received_routes(runtime: Muninn) -> None:
    """Instance queries share the route layout and preserve dotted local ASNs."""
    path = next(_ROOT.glob("show_bgp_instance_*_received_routes"))
    text = _capture(path.name).replace("65125", "1.101")
    command = path.name.replace("_", " ")
    text = text.replace(
        "0             0 65004.19113 ?", "N/A             0 65004.19113 ?"
    )
    second = text[text.index("BGP VRF") :].replace("UIE-INET-EDGE", "blue")
    data = runtime.parse("ios-xr", command, text + "\n" + second)
    vrfs = data["instances"]["default"]["vrfs"]
    assert vrfs["UIE-INET-EDGE"]["local_as"] == "1.101"
    assert vrfs["blue"]["total_paths"] == 185
    rd = vrfs["blue"]["route_distinguishers"]["911:16003"]
    path = rd["routes"]["10.200.160.104/29"]["10.156.17.25"][0]
    assert "metric" not in path and path["weight"] == 0
    assert path["as_path"] == "65004.19113"


def _edited(runtime: Muninn, directory: str, *edits: tuple[str, str]) -> dict:
    path = next(_ROOT.glob(directory))
    command = path / "command.txt"
    cmd = (
        command.read_text().strip() if command.exists() else path.name.replace("_", " ")
    )
    text = _capture(path.name)
    for old, new in edits:
        assert old in text
        text = text.replace(old, new, 1)
    return runtime.parse("ios-xr", cmd, text)


def test_inventory_compatibility(runtime: Muninn) -> None:
    """Other inventory commands tolerate extra lines and keep the printed names."""
    text = _capture("show_inventory_vendor-type").split("Vendor Type:")[0]
    text = text.replace("Rack 0", "Gi0/0/1").replace("PID:", "extra row\nPID:")
    for cmd in ("show inventory", "show inventory raw"):
        result = runtime.parse("ios-xr", cmd, text)
        assert result["Gi0/0/1"]["vid"] == "V00"


def test_prefix_compatibility(runtime: Muninn) -> None:
    """Non-detail prefix queries still ignore unfamiliar header and path rows."""
    text = _capture("show_bgp_ipv4_unicast_101.0.0.2_32")
    text = text.replace("Versions:", "extra row\nVersions:") + "\n  extra row"
    data = runtime.parse("ios-xr", "show bgp ipv4 unicast 101.0.0.2/32", text)
    assert "flags" not in data
    assert "if_handle" not in data["paths"]["1"]
    assert data["paths"]["1"]["advertised_update_groups"] == ["0.3"]


def test_detail_paths(runtime: Muninn) -> None:
    """Preserve non-placeholder attributes and reject duplicate details."""
    pattern = "show_bgp_vrf_SRV6_*_detail"
    data = _edited(
        runtime,
        pattern,
        ("metric 30", "metric -"),
        ("version 181", "version N/A"),
        ("Tpose-len:16", "Tpose-len:--"),
        ("Behavior:62", "Behavior:--"),
        ("SS-TLV Count:1", "SS-TLV Count:N/A"),
    )
    path = data["paths"]["1"]
    assert "next_hop_metric" not in path and "version" not in path
    assert path["if_handle"] == "0x00000000"
    sid = path["sids"]["fc00:c000:2003::"]
    assert "transpose_length" not in sid and sid["transpose_offset"] == 48
    assert "behavior" not in sid and "sub_sub_tlv_count" not in sid
    with pytest.raises(ParseError, match="Duplicate metric"):
        _edited(runtime, pattern, ("metric 0,", "metric 0, metric 1,"))
    label = "Received Label 0xe0030"
    with pytest.raises(ParseError, match="Duplicate"):
        _edited(runtime, pattern, (label, label + "\n" + label))
    with pytest.raises(ParseError, match="bad row"):
        _edited(runtime, pattern, (label, "bad row"))


def test_bfd_blank_timer_and_wrapped_name(runtime: Muninn) -> None:
    """Retain the multiplier without shifting it into the interval."""
    interface = "GigabitEthernet0/2/0/17"
    data = _edited(
        runtime,
        "show_hsrp_bfd",
        (" 15    3", "       3"),
        ("Gi0/2/0/17       ", interface + "\n" + " " * 17),
    )
    assert data["interfaces"][interface]["12.0.0.2"][interface]["10"] == {
        "state": "inactive",
        "multiplier": 3,
    }


def test_npu_blanks(runtime: Muninn) -> None:
    """The port type and speed columns are independently optional."""
    data = _edited(
        runtime,
        "show_controllers_npu_voq-usage_*",
        ("1G", ""),
        ("local    10G", "         10G"),
        ("Gi0/0/0/0    ", "GigabitEthernet0/0/0/0\n" + " " * 13),
    )
    interfaces = data["nodes"]["0/0/CPU0"]
    gi = interfaces["GigabitEthernet0/0/0/0"]["0"]["0"]
    te = interfaces["TenGigabitEthernet0/0/0/2"]["0"]["0"]
    assert "port_speed" not in gi and gi["voq_port_type"] == "local"
    assert "voq_port_type" not in te and te["port_speed"] == "10G"


def test_optics_blanks(runtime: Muninn) -> None:
    """Missing unit and threshold cells leave later alarms in place."""
    data = _edited(
        runtime,
        "show_controllers_optics_all_observable-info",
        ("Unit: %", ""),
        ("80 ", "   "),
        ("n   n     n   n", "n   n     n"),
    )
    age = data["ports"]["Optics0/0/0/22"]["Laser Age"]
    assert "unit" not in age
    lane = age["readings"]["Lane0"]
    assert "high_warning" not in lane and lane["high_alarm"] == 90
    assert "tca_alarm_high" not in lane and lane["tca_alarm_low"] == "n"


def test_protection_wrap(runtime: Muninn) -> None:
    """A long main interface name can wrap before the instance."""
    name = "enterprise-customer-vfi-000000001"
    data = _edited(
        runtime,
        "show_l2vpn_forwarding_protection_*",
        (
            "ves-vfi-1                    0          FORWARDING",
            name + "\n" + " " * 33 + "0",
        ),
    )
    assert data["vfis"][name]["0"] == {}


def test_segment_placeholders(runtime: Muninn) -> None:
    """Retain a down segment when its EVI is missing."""
    data = _edited(
        runtime,
        "show_l2vpn_forwarding_xconnect_*",
        ("evi: 1001", "evi: --"),
        ("10001, status: Bound", "10001, status: down"),
    )
    segment = data["xconnects"]["0xc0000002"]["segments"]["2"]
    assert "evi" not in segment and segment["ac_id"] == 10001
    assert segment["status"] == "down"


def test_dhcp_blank_counter(runtime: Muninn) -> None:
    """Preserve a transmitted count next to a blank."""
    data = _edited(
        runtime,
        "show_dhcp_vrf_default_ipv4_server_statistics",
        ("0  |            0", "   |            7"),
    )
    counts = data["vrfs"]["default"]["IPv4"]["message_types"]["DISCOVER"]
    assert counts == {"transmit": 7, "drop": 0}


def test_producer_blank_counter(runtime: Muninn) -> None:
    """Distinguish the two sets of NLRI counts."""
    data = _edited(
        runtime, "show_lslib_server_producer_detail", ("9          0", "           0")
    )
    node = data["producers"]["ospfv3"]["10"]["statistics"]["nlri"]["Node"]
    assert "update" not in node["initial_data"] and node["cumulative"]["update"] == 9


def test_topology_placeholders(runtime: Muninn) -> None:
    """Keep a dotted AS and omit unavailable lengths and totals."""
    data = _edited(
        runtime,
        "show_lslib_*_node_detail",
        ("47 bytes", "-- bytes"),
        ("AS Number: 0", "AS Number: 1.101"),
        ("9 entries", "N/A entries"),
    )
    first = next(iter(data["entries"].values()))
    assert "nlri_length_bytes" not in first and "retrieved_entries" not in data
    assert first["local_node"]["as_number"] == "1.101"


def test_diagnostic_rows(runtime: Muninn) -> None:
    """Recognize a missing wattage and reject unknown labels with blank values."""
    with pytest.raises(ParseError, match="bad label"):
        _edited(runtime, "show_diag_details", ("512", "512\n    bad label: --"))
    data = _edited(runtime, "show_diag_details", ("2000 Watts", "-- Watts"))
    info = data["idproms"]["0/PM0"]["PSU2KW_ACPI IDPROM"]["info"]
    assert "maximum_power_consumption_watts" not in info


@pytest.mark.parametrize(
    ("pattern", "value", "field"),
    [
        ("show_interface_sparse", "139.39.39.1/24", "ipv4_address"),
        ("show_dhcp_ipv4_server_interface_*", "CATL", "profile_name"),
        (
            "show_ipv4_virtual_address_status",
            "88fc.5dc4.9d90",
            "active_interface_mac_address",
        ),
        ("show_controllers_optics_*_appsel_active", "0x11", "host_lane_assign"),
        ("show_inventory_vendor-type", "1.3.6.1.4.1.9.12.3.1.3.2753", "vendor_type"),
    ],
)
def test_blank_fields(runtime: Muninn, pattern: str, value: str, field: str) -> None:
    """Blank labeled values are omitted."""
    data = _edited(runtime, pattern, (value, ""))
    entry = next(iter(data.get("interfaces", data.get("instances", data)).values()))
    if "vrfs" in data:
        entry = next(iter(data["vrfs"]["default"].values()))
    assert field not in entry


def test_full_interface_columns(runtime: Muninn) -> None:
    """Separate an interface from an adjacent handle or destination."""
    data = _edited(
        runtime, "show_controllers_npu_voq-usage_*", ("Gi0/0/0/0    ", "Gi0/0/0/12345")
    )
    port = data["nodes"]["0/0/CPU0"]["GigabitEthernet0/0/0/12345"]
    assert port["0"]["0"]["handle_hex"] == "108"
    bfd = _edited(runtime, "show_hsrp_bfd", ("Gi0/2/0/17       ", "Gi0/2/0/17.123456"))
    assert "12.0.0.2" in bfd["interfaces"]["GigabitEthernet0/2/0/17.123456"]


def test_blank_weight(runtime: Muninn) -> None:
    """An AS number in the Path column is never the weight."""
    data = _edited(
        runtime, "show_bgp_ipv4_unicast_111*_brief", ("100 65401", "    65401")
    )
    path = data["routes"]["111.111.111.111/32"]["108.10.0.2"][0]
    assert "weight" not in path and path["as_path"] == "65401"


@pytest.mark.parametrize(
    ("directory", "command"),
    [
        ("show_hsrp_bfd", "show hsrp bfd Gi0/2/0/17 12.0.0.2"),
        ("show_hsrp_statistics", "show hsrp Gi0/2/0/17 10 statistics"),
        (
            "show_lslib_server_producer_detail",
            "show lslib server producer ospfv3 instance-id 10",
        ),
        (
            "show_bgp_instance_*_received_routes",
            "show bgp instance all all all neighbors 10.156.17.25 received routes",
        ),
        (
            "show_controllers_npu_voq-usage_*",
            "show controllers npu other interface Gi0/0/0/0 instance all location all",
        ),
    ],
)
def test_unproven_forms(runtime: Muninn, directory: str, command: str) -> None:
    """A capture of a different command cannot establish these layouts."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("ios-xr", command, _capture(next(_ROOT.glob(directory)).name))


def test_blank_prbs_mode(runtime: Muninn) -> None:
    """Omit a blank cell in a pipe-delimited capability list."""
    data = _edited(
        runtime,
        "show_controller_optics_*_prbs-capability-info",
        (" | Sink |", " |      |"),
    )
    assert data["supported"]["modes"] == ["Source", "Source-Sink"]
