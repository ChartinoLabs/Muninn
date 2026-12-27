"""Edge cases for Catalyst FED forwarding reports."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(path: str) -> str:
    return (
        Path(__file__).parent
        / "iosxe"
        / f"show_platform_software_fed_{path}"
        / "input.txt"
    ).read_text()


def test_unknown_state_and_missing_counter(runtime: Muninn) -> None:
    """Keep new states while omitting unavailable hit ages."""
    raw = _capture("switch_active_ip_route/001_hits")
    output = raw.replace("2800", "N/A").replace("21\n", "never\n")
    routes = runtime.parse(
        "iosxe", "show platform software fed standby ip route", output
    )["vrfs"]["0"]
    assert "seconds_since_hit" not in routes["127.0.0.0/8"]
    assert routes["100.8.14.110/32"]["seconds_since_hit"] == "never"


def test_state_without_sdk(runtime: Muninn) -> None:
    """An inactive route may have no hardware programming."""
    raw = _capture("switch_active_ip_route_2.2.2.3/001_states")
    output = raw.split("NPD:", 1)[0].replace("success", "down")
    route = runtime.parse(
        "iosxe", "show platform software fed switch 3 ip route 2.2.2.3", output
    )
    assert route["state"]["status"] == "down"
    assert "npd" not in route


@pytest.mark.parametrize("change", ["bad row", "duplicate"])
def test_pool_row_error(runtime: Muninn, change: str) -> None:
    """Reject malformed rows and repeated ranges with the offending text."""
    raw = _capture("active_nat_pools/001_ranges")
    row = raw.splitlines()[2].strip()
    added = row if change == "duplicate" else change
    with pytest.raises(ParseError) as error:
        runtime.parse(
            "iosxe",
            "show platform software fed switch 2 nat pools",
            raw.replace(row, row + "\n" + added),
        )
    assert added in str(error.value)


def test_invalid_flag(runtime: Muninn) -> None:
    """A new value in a Yes/No column must not silently become false."""
    raw = _capture("switch_active_nat_rules/001_mixed")
    with pytest.raises(ParseError, match="unexpected"):
        runtime.parse(
            "iosxe",
            "show platform software fed standby nat rules",
            raw.replace("Yes", "unexpected"),
        )


def test_no_pipe_argument(runtime: Muninn) -> None:
    """An output filter is outside the registered argument syntax."""
    raw = _capture("switch_active_ip_adj/001_table")
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe",
            "show platform software fed switch active ip adj 10.1.1.2|count",
            raw,
        )


def test_unreadable_ipsec_counter(runtime: Muninn) -> None:
    """Include the first damaged counter row in the error."""
    raw = _capture("active_ipsec_counters_if-id_all/001_vrfs")
    with pytest.raises(ParseError, match="broken counter"):
        runtime.parse(
            "iosxe",
            "show platform software fed switch standby ipsec counters if-id all",
            raw.replace("Packet Format Check Error", "broken counter"),
        )


def test_ipv4_ecr_with_ports(runtime: Muninn) -> None:
    """The full IPv4 query resolves to just one parser."""
    raw = _capture("switch_active_ip_ecr_exact-route_10.1.1.1_10.1.1.2/001_ethernet")
    result = runtime.parse(
        "iosxe",
        "show platform software fed switch 1 ip ecr exact-route "
        "10.1.1.1 10.1.1.2 22250 80 6",
        raw.replace("GigabitEthernet", "Gi"),
    )
    assert result == {"dest_port": "GigabitEthernet2/0/10"}


def _edited(runtime: Muninn, path: str, output: str) -> dict:
    command = path.split("/")[0].replace("_", " ")
    return runtime.parse("iosxe", f"show platform software fed {command}", output)


def test_hit_columns_with_missing_dgid(runtime: Muninn) -> None:
    """MPLS must stay in its column even without DGID or a hit age."""
    path = "switch_active_ip_route/001_hits"
    rows = _capture(path).splitlines()
    rows[2] = rows[2].replace("0     0         2025", "0          24   2025")[:-1]
    entry = _edited(runtime, path, "\n".join(rows))["vrfs"]["0"]["0.0.0.0/0"]
    assert entry["mpls"] == "24"
    assert "dgid" not in entry and "seconds_since_hit" not in entry


def test_npi_route_blanks(runtime: Muninn) -> None:
    """Keep parent information when mask length and SGT are unavailable."""
    path = "active_ip_route_vrf_blue/001_sgt"
    raw = (
        _capture(path).replace("32  ", "--  ").replace("0x5f                0", "0x5f")
    )
    route = _edited(runtime, path, raw)["routes"]["0x5bb0d60dd878"]
    assert route == {
        "address": "100.60.2.200",
        "parent_type": "IPNEXTHOP_ID",
        "parent_object_id": "0x5f",
    }


def test_inactive_adjacency(runtime: Muninn) -> None:
    """Leave the next hop type between the absent MAC and interface."""
    path = "switch_active_ip_adj/001_table"
    raw = _capture(path).replace("8024.8f24.4902", " " * 14)
    raw = raw.replace("NORMAL", "Idle").replace("Port-channel241", "")
    assert _edited(runtime, path, raw)["adjacencies"]["0xb"] == {
        "ip_address": "10.1.1.2",
        "nexthop_type": "Idle",
    }


def test_sparse_pbr_rows(runtime: Muninn) -> None:
    """Read a wrapped port and retain blank cells on independent rows."""
    path = "switch_active_pbr_usage_route-map_TC1-PBR-A/001_ports"
    raw = _capture(path).replace("Gi1/0/13", "GigabitEthernet1/0/13\n")
    raw = raw.replace("Success", " " * 7, 2).replace("TC1-PBR-A", "", 1)
    raw = raw.replace("1        TC1", "         TC1", 1)
    interfaces = _edited(runtime, path, raw)["interfaces"]
    assert interfaces["GigabitEthernet1/0/13"]["IPv4"] == {"cg_id": "1"}
    assert interfaces["TwentyFiveGigE2/0/2"]["IPv4"] == {"route_map_name": "TC1-PBR-A"}
    with pytest.raises(ParseError, match="garbage row"):
        _edited(runtime, path, raw + "\ngarbage row")


def test_optional_fib_counters(runtime: Muninn) -> None:
    """Allow a missing EM count and an omitted update section."""
    path = "switch_active_ip_route_summary/001_counters"
    rows = _capture(path).splitlines()
    raw = "\n".join([*rows[:2], *rows[3 : rows.index("Failed Platform updates:")]])
    data = _edited(runtime, path, raw)
    assert data["hardware"]["0"] == {"lpm_entries": 5}
    assert "failed" not in data["routes"]


def test_pending_ipsec_flow(runtime: Muninn) -> None:
    """Preserve an unfamiliar status on a single direction."""
    path = "active_ipsec_counters_if-id_0x48b/001_current"
    raw = _capture(path).split("Current Outbound")[0].replace("Current", "Pending")
    interface = _edited(runtime, path, raw)["interfaces"]["0x48b"]
    assert interface["inbound"]["53"]["status"] == "Pending"
    assert "outbound" not in interface


def test_ipsec_flow_without_sa(runtime: Muninn) -> None:
    """Keep a flow while its SA is absent."""
    path = "active_ipsec_counters_if-id_all/001_vrfs"
    raw = _capture(path).split("SA Index")[0]
    interface = _edited(runtime, path, raw)["interfaces"]["0x5c"]
    assert interface == {"inbound": {"11": {"fvrf_id": "0", "ivrf_id": "0"}}}


def test_route_detail_placeholders(runtime: Muninn) -> None:
    """Omit unavailable route and SDK codes independently."""
    path = "switch_active_ip_route_10.10.1.0_detail/001_lookup"
    raw = _capture(path).replace("DA:0", "DA:-").replace("is_host:0", "is_host:N/A")
    raw = raw.replace("(0) success", "(-) idle").replace("route(3)", "route(-)")
    raw = raw.replace("normal(0)", "normal(-)").replace("l3ac(70)", "l3ac(-)")
    route = _edited(runtime, path, raw)
    assert "da" not in route and "api_type_code" not in route["npd"]
    assert "is_host" not in route["npd"]["sdk"]
    assert route["state"] == {"status": "idle", "flags": "0x800"}
    hop = route["sdk_object"]["next_hop"]
    assert "nh_type_code" not in hop and "port_type_code" not in hop


def test_duplicate_adjacency_state(runtime: Muninn) -> None:
    """An adjacent second state cannot stand in for missing NPD details."""
    path = "switch_active_ip_route_2.2.2.3/001_states"
    raw = _capture(path).split("NPD: fec_oid")[0]
    with pytest.raises(ParseError, match="State:"):
        _edited(runtime, path, raw + "State:(1) down")


@pytest.mark.parametrize(
    ("path", "end", "parent", "field"),
    [
        (
            "switch_active_pbr_info_route-map_TC4-PBR-A/001_ipv4",
            "Route-Map Sequence",
            ("route_maps", "TC4-PBR-A", "2"),
            "sequences",
        ),
        ("active_mpls_forwarding_label_16_detail/001_drop", "lspa_handle:", (), "aal"),
        (
            "active_mpls_lspa_all/001_per_prefix",
            "SDK:",
            ("vrfs", "6", "0x118805ecce0"),
            "sdk",
        ),
        ("switch_active_mpls_rlist_summary/001_counts", "Current Lspvif", (), "lspvif"),
        ("switch_active_nat_rules/001_mixed", "DYNAMIC Rules:", (), "dynamic"),
    ],
)
def test_omitted_block(
    runtime: Muninn, path: str, end: str, parent: tuple[str, ...], field: str
) -> None:
    """Omit sections that have no heading in a partial report."""
    data = _edited(runtime, path, _capture(path).split(end)[0])
    for key in parent:
        data = data[key]
    assert field not in data


def test_unavailable_ids(runtime: Muninn) -> None:
    """Omit placeholders in interface and ACL identifiers."""
    path = "switch_active_ip_urpf/001_attachment"
    data = _edited(runtime, path, _capture(path).replace("id 223", "id --"))
    assert "interface_id" not in data["interfaces"]["Vlan2"]
    path = "active_nat_acl/001_global"
    assert "oid" not in _edited(runtime, path, _capture(path).replace("1082", "-"))


def test_missing_destination(runtime: Muninn) -> None:
    """Reject a placeholder as the sole result of an exact route query."""
    path = "switch_active_ip_ecr_exact-route_10.1.1.1_10.1.1.2/001_ethernet"
    with pytest.raises(ParseError, match="Dest Port: -"):
        _edited(runtime, path, _capture(path).replace("GigabitEthernet2/0/10", "-"))


def test_wrapped_nat_interface(runtime: Muninn) -> None:
    """Join the continuation after a long NAT interface name."""
    path = "switch_active_nat_interfaces/001_domains"
    name = "FourHundredGigabitEthernet1/0/23"
    raw = _capture(path).replace("GigabitEthernet1/0/23", name + "\n")
    assert _edited(runtime, path, raw)["interfaces"][name]["domain"] == "outside"


def test_blank_nat_port(runtime: Muninn) -> None:
    """Retain the address when the port after the colon is blank."""
    path = "active_nat_flows/001_protocols"
    raw = _capture(path).replace(":60", ":  ", 1)
    flow = _edited(runtime, path, raw)["vrfs"]["0"]["0xa"]
    assert flow["inside_local"] == {"ip": "12.0.0.2"}


def test_empty_nat_ace(runtime: Muninn) -> None:
    """Reject a pipe row without any ACE data."""
    path = "active_nat_acl/001_global"
    rows = _capture(path).splitlines()
    rows[2] = " |" * rows[2].count("|")
    with pytest.raises(ParseError, match="Invalid NAT row"):
        _edited(runtime, path, "\n".join(rows))


def test_outbound_vrf_without_status(runtime: Muninn) -> None:
    """Use the flow row to associate a VRF when the status heading is absent."""
    path = "active_ipsec_counters_if-id_0x48b/001_current"
    raw = _capture(path)
    output = raw.split("Current Inbound")[0] + raw.split("Current Outbound Flow:")[1]
    interface = _edited(runtime, path, output)["interfaces"]["0x48b"]
    assert "inbound" not in interface
    assert interface["outbound"]["54"]["vrf"] == "0"


def test_gid_placeholder(runtime: Muninn) -> None:
    """The slash in N/A is part of the missing GID."""
    path = "switch_active_ip_route_50.0.2.2/001_host"
    raw = _capture(path).replace("nh_gid/oid:8/", "nh_gid/oid:N/A/")
    adj = _edited(runtime, path, raw)["adjacency"]
    assert "nh_gid" not in adj and adj["nh_oid"] == "0x456"


def test_wrapped_pool(runtime: Muninn) -> None:
    """A wrapped pool name must still group all its ranges."""
    path = "active_nat_pools/001_ranges"
    name = "translation_pool_" * 3
    raw = _capture(path).replace("my_pool_3", name + "\n")
    pool = _edited(runtime, path, raw)["pools"]["0x10"]
    assert pool["pool_name"] == name and len(pool["ranges"]) == 5


@pytest.mark.parametrize(
    ("path", "original", "broken"),
    [
        ("switch_active_ip_route_summary/001_counters", "ipv4route add ok", "garbage"),
        ("switch_active_ip_urpf/001_attachment", "223", "garbage row"),
        ("active_nat_acl/001_global", "1082", "garbage row"),
    ],
)
def test_malformed_fields(
    runtime: Muninn, path: str, original: str, broken: str
) -> None:
    """Reject a malformed identifier or an unrelated counter in a known section."""
    with pytest.raises(ParseError, match=broken):
        _edited(runtime, path, _capture(path).replace(original, broken))
