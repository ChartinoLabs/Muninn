"""NX-OS routing and diagnostic cases derived from the captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(directory: str) -> str:
    return next(
        (Path(__file__).parent / "nxos" / directory).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("directory", "variant"),
    [
        ("show_ip_igmp_interface_vrf_all", "show ip igmp interface"),
        ("show_ip_igmp_interface_vrf_all", "show ip igmp interface vrf blue"),
        ("show_ip_msdp_peer_vrf_all", "show ip msdp peer vrf blue"),
        ("show_ip_msdp_peer_vrf_all", "show ip msdp peer"),
        ("show_ipv6_pim_interface_vrf_all", "show ipv6 pim interface"),
        ("show_ipv6_pim_interface_vrf_all", "show ipv6 pim interface Eth2/1"),
        ("show_ip_pim_rp", "show ip pim rp vrf blue"),
        ("show_routing_10.4.1.1", "show routing vrf blue"),
        ("show_routing_10.4.1.1", "show routing 10.16.1.1 vrf all"),
        ("show_ipv6_pim_interface_vrf_all", "show ipv6 pim interface Eth2/1 vrf blue"),
        ("show_ipv6_routers_vrf_all", "show ipv6 routers"),
        ("show_routing_10.4.1.1", "show routing 10.16.1.0/24 vrf blue"),
    ],
)
def test_variants(runtime: Muninn, directory: str, variant: str) -> None:
    """Changing the command arguments must not alter the reported values."""
    raw = _capture(directory)
    expected = runtime.parse("nxos", directory.replace("_", " "), raw)
    assert runtime.parse("nxos", variant, raw) == expected
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", variant + " | include foo", raw)


@pytest.mark.parametrize(
    "directory",
    [
        "show_configuration_session_summary",
        "show_hardware_internal_bigsur_all-ports_detail",
        "show_fabricpath_route",
        "show_l2rib_internal_permanently-frozen-list",
        "show_ipv6_mld_snooping_groups",
        "show_ipv6_routers_vrf_all",
        "show_routing_10.4.1.1",
    ],
)
def test_bad_row(runtime: Muninn, directory: str) -> None:
    """A malformed data row must identify the offending text."""
    raw = _capture(directory).rstrip() + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("nxos", directory.replace("_", " "), raw)


def test_duplicate_probe(runtime: Muninn) -> None:
    """A repeated ICMP sequence cannot silently replace a reply."""
    raw = _capture("ping_10.1.1.1").replace("icmp_seq=1 ", "icmp_seq=0 ")
    with pytest.raises(ParseError, match="Duplicate 0"):
        runtime.parse("nxos", "ping 10.1.1.1", raw)


def test_port_down(runtime: Muninn) -> None:
    """Keep a new link state and omit the missing speed."""
    directory = "show_hardware_internal_bigsur_all-ports_detail"
    raw = _capture(directory).replace("up(1)", "down").replace(": 40000", ": N/A")
    port = runtime.parse("nxos", directory.replace("_", " "), raw)["ports"]["40gb1/1"]
    assert port["port_oper"]["link_state"] == "down"
    assert "oper_speed" not in port["port_oper"]


@pytest.mark.parametrize(
    "command",
    [
        "show ip bgp 99.0.0.0/24",
        "show isis hostname",
        "show isis hostname vrf blue",
        "show ipv6 pim rp",
        "show ipv6 pim rp vrf blue",
        "show ipv6 pim interface Eth2/1|count",
    ],
)
def test_unverified_forms(runtime: Muninn, command: str) -> None:
    """Exclude unsupported layouts and attached filters."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("nxos", command)


def test_repeated_list_values(runtime: Muninn) -> None:
    """Preserve repeated values in the released IGMP and PIM lists."""
    raw = _capture("show_ip_igmp_snooping_groups").replace("Vlan13", "Eth1/29")
    vlans = runtime.parse("nxos", "show ip igmp snooping groups", raw)["vlans"]
    assert vlans["13"]["groups"]["*/*"]["ports"] == ["Ethernet1/29"] * 2
    raw = _capture("show_ip_pim_rp").rstrip() + "\n225.0.0.0/8"
    vrf = runtime.parse("nxos", "show ip pim rp", raw)["vrfs"]["default"]
    assert vrf["rps"]["22.22.22.22"]["group_ranges"] == ["225.0.0.0/8"] * 2


def test_mld_columns(runtime: Muninn) -> None:
    """Leave gaps around a wrapped port list and a full-width IPv6 group."""
    raw = _capture("show_ipv6_mld_snooping_groups").replace("-    R", "     R")
    raw = raw.replace("ff1e::1:1:22       ", "ff1e:1234:2345::123")
    raw = raw.replace("Eth1/5/2", "", 1)
    vlans = runtime.parse("nxos", "show ipv6 mld snooping groups", raw)["vlans"]
    group = vlans["1"]["groups"]["*/*"]
    assert group["ports"][-1] == "Ethernet1/41" and "version" not in group
    assert vlans["461"]["groups"]["ff1e:1234:2345::123"] == {
        "type": "D",
        "version": "v1",
    }


@pytest.mark.parametrize("separator", ["", "\n" + " " * 24])
def test_session_columns(runtime: Muninn, separator: str) -> None:
    """Handle a full or wrapped name without shifting owner and creation time."""
    raw = _capture("show_configuration_session_summary")
    name = "A" * 24
    raw = raw.replace("ACL-SESSION1            ", name + separator)
    raw = raw.replace("02:37:14 UTC Oct 28 2017", "")
    raw = raw.replace("ACL-SESS22              ntc", "ACL-SESS22                 ")
    sessions = runtime.parse("nxos", "show configuration session summary", raw)
    assert sessions["sessions"] == {
        name: {"session_owner": "ntc"},
        "ACL-SESS22": {"creation_time": "02:37:55 UTC Oct 28 2017"},
    }


def test_ping_placeholders(runtime: Muninn) -> None:
    """Retain reported totals and RTTs across missing fields."""
    raw = _capture("ping_10.1.1.1").replace("101 data", "N/A data")
    raw = raw.replace("11 packets transmitted", "- packets transmitted")
    raw = raw.replace("3.927/", "N/A/").replace("ttl=254", "ttl=not set")
    result = runtime.parse("nxos", "ping 10.1.1.1", raw)
    assert not {"data_bytes", "packets_transmitted", "rtt_avg_ms"} & result.keys()
    assert result["packets_received"] == 11 and result["rtt_max_ms"] == 5.575
    assert "ttl" not in result["packet_data"]["0"]


def test_ping_request_state(runtime: Muninn) -> None:
    """Keep an unfamiliar request status."""
    directory = "ping_10.1.1.2_source_10.3.3.3_count_11"
    raw = _capture(directory).replace("timed out", "unreachable", 1)
    result = runtime.parse("nxos", directory.replace("_", " "), raw)
    assert result["packet_data"]["0"] == {"result": "unreachable"}


def test_missing_last_columns(runtime: Muninn) -> None:
    """Keep the identified entry when its last column is empty."""
    directory = "show_l2rib_internal_permanently-frozen-list"
    raw = _capture(directory).replace("Sat Jan 27 08:46:01.447 UTC", "")
    tables = runtime.parse("nxos", directory.replace("_", " "), raw)["topologies"]
    assert tables["190"]["0050.5699.7898"] == {}
    raw = _capture("show_fabricpath_route").replace("isis_l2mp-default", "", 1)
    tables = runtime.parse("nxos", "show fabricpath route", raw)["topologies"]
    paths = tables["Topology-Default"]["routes"]["1"]["20"]["0"]["next_hops"]
    assert "protocol" not in paths[0] and paths[1]["protocol"] == "isis_l2mp-default"


def test_unset_numbers(runtime: Muninn) -> None:
    """A two-word placeholder leaves adjacent values intact."""
    raw = _capture("show_terminal").replace("511 columns", "not set columns")
    assert "width_columns" not in runtime.parse("nxos", "show terminal", raw)
    raw = _capture("show_ipv6_routers_vrf_all").replace("MTU 1500", "MTU not set")
    routers = runtime.parse("nxos", "show ipv6 routers", raw)["interfaces"][
        "Ethernet1/1"
    ]
    assert "mtu" not in routers["fe80::f816:3eff:feff:e5a2"]
    raw = _capture("show_routing_10.4.1.1").replace("tag 65000", "tag not set")
    routes = runtime.parse("nxos", "show routing vrf all", raw)["vrfs"]["default"]
    path = routes["routes"]["10.4.1.1/32"]["next_hops"][1]
    assert path["modifier"] == "hidden" and "tag" not in path


def test_hardware_placeholders(runtime: Muninn) -> None:
    """Skip missing diagnostics while retaining independently reported counts."""
    directory = "show_hardware_internal_bigsur_all-ports_detail"
    raw = _capture(directory).replace("speed              : 1\n", "speed : auto\n")
    raw = raw.replace("47 (2fh)", "N/A", 1).replace("lock 0h: f", "lock 0h: -")
    raw = raw.replace("92 0x 0 0-2 1 1 41 -2", "-").replace("| 2823262146", "|")
    raw = raw.replace("941735 usecs", "-- usecs").replace("0x1 (1)", "N/A (1)")
    raw = raw.replace("0x0000000000000000", "--")
    ports = runtime.parse("nxos", directory.replace("_", " "), raw)["ports"]
    assert ports["sup1"]["card_config"]["speed"] == "auto"
    assert "TX_PKT_SIZE_IS_65_TO_127" not in ports["sup1"]["mac_statistics"]
    assert "serdes" not in ports["sup1"]["sbus_addresses"]
    sbus = ports["40gb1/1"]["sbus_addresses"]
    assert "0h" not in sbus["fi_block_lock"]
    assert "dfe_a" not in sbus["dfe_tune_result"]["0"]
    xcvr = ports["40gb1/1"]["xcvr"]
    assert "usecs" not in xcvr["link"]["link_up"]
    assert xcvr["counters"]["link_up"] == 1
    assert "bit_error_rate" not in xcvr["counters"]
    assert xcvr["counters"]["bit_error_rate_since_linkup"] == 0
