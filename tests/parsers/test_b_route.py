"""Coverage for filtered IOS and IOS-XE tables and single-prefix CEF lookups."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_CASES = Path(__file__).parent / "iosxe"


@pytest.mark.parametrize(
    ("command", "case"),
    [
        (
            "show ip dhcp snooping binding 0019.0900.0002",
            "show_ip_dhcp_snooping_binding/003_interface_2_0_4",
        ),
        (
            "show arp vrf Mgmt-vrf GigabitEthernet0/0",
            "show_arp_GigabitEthernet0_0/001_single_interface",
        ),
        ("show arp vrf red 192.168.111.111", "show_arp_192.168.111.111/001_dot1q"),
        ("show ip mrib vrf red route", "show_ip_mrib_route/002_vxlan"),
        ("show ipv6 routers vrf default", "show_ipv6_routers/002_conflict"),
        ("show ipv6 routers vrf RAGUARD", "show_ipv6_routers/002_conflict"),
        ("show ip multicast vrf VRF1", "show_ip_multicast/001_basic"),
        (
            "show nat64 translations v6 translated 5.5.5.5",
            "show_nat64_translations/002_mixed",
        ),
        ("show ip pim vrf VRF1 interface df", "show_ip_pim_interface_df/002_local"),
        (
            "show ipv6 nhrp traffic interface tunnel100",
            "show_ip_nhrp_traffic_interface_Tunnel100/001_tunnel",
        ),
        ("show ipv6 nhrp stats", "show_ip_nhrp_stats/001_tunnels"),
    ],
)
def test_shared_capture(runtime: Muninn, command: str, case: str) -> None:
    """A filter can select a table with the same layout and values."""
    directory = _CASES / case
    raw = (directory / "input.txt").read_text()
    expected = json.loads((directory / "expected.json").read_text())
    assert runtime.parse("iosxe", command, raw) == expected


@pytest.mark.parametrize(
    ("released", "filtered"),
    [
        ("show arp", "show arp vrf red Gi0/1"),
        ("show arp", "show arp vrf red 192.0.2.1"),
        (
            "show ip dhcp snooping binding",
            "show ip dhcp snooping binding 0000.1111.abcd",
        ),
        ("show dns-lookup cache", "show dns-lookup hostname example.org"),
        ("show ip igmp groups detail", "show ip igmp groups 239.1.2.3 detail"),
        ("show ip nhrp vrf blue", "show ip nhrp vrf blue 192.0.2.1"),
        ("show ip pim vrf blue interface", "show ip pim interface"),
        ("show ip pim vrf blue neighbor", "show ip pim neighbor"),
        ("show ip route", "show ip route vrf blue static"),
        ("show ip route", "show ip route vrf blue connected"),
        ("show ip route", "show ip route vrf blue bgp"),
        ("show ip vrf", "show ip vrf blue"),
        ("show ip vrf detail blue", "show ip vrf detail"),
        ("show ipv6 mld groups detail", "show ipv6 mld vrf blue groups detail"),
        ("show ipv6 neighbors", "show ipv6 neighbors vrf blue Te1/3.5"),
        ("show isis topology", "show isis topology flex-algo 130"),
        ("show route-map all", "show route-map VPN-LEAK4"),
        ("show table-map", "show table-map qos"),
        ("show track", "show track 17"),
        ("show vrf", "show vrf blue"),
    ],
)
def test_shared_parser(runtime: Muninn, released: str, filtered: str) -> None:
    """A filter must preserve the released reader and schema on both platforms."""
    (base,) = runtime.registry.get_parser_candidates("iosxe", released)
    (selected,) = runtime.registry.get_parser_candidates("iosxe", filtered)
    assert selected.parser_cls is base.parser_cls
    try:
        (ios,) = runtime.registry.get_parser_candidates("ios", released)
    except ParserNotFoundError:
        return
    if ios.parser_cls is base.parser_cls:
        (ios_filtered,) = runtime.registry.get_parser_candidates("ios", filtered)
        assert ios_filtered.parser_cls is base.parser_cls


@pytest.mark.parametrize(
    "command",
    [
        "show ip vrf interfaces",
        "show vrf ipv6",
        "show route-map summary",
        "show table-map all",
        "show ip route vrf blue router1",
        "show ip route router1",
        "show ipv6 route router6",
        "show ip cef summary detail",
        "show nat64 translations protocol detail",
        "show nat64 translations protocol udp",
        "show ipv6 neighbors vrf blue interface",
        "show ip vrf BLUE | include Gi",
    ],
)
def test_excluded_commands(runtime: Muninn, command: str) -> None:
    """Keywords, pipes, and arbitrary route arguments are not names."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", command)


def test_cef_paths(runtime: Muninn) -> None:
    """A repair belongs to the preceding path even when neighbors repeat."""
    raw = (_CASES / "show_ip_cef_10.169.196.241/001_repair/input.txt").read_text()
    raw = raw.replace("10.19.198.26", "10.19.198.25")
    command = "show ip cef 10.169.196.241"
    prefix = runtime.parse("iosxe", command, raw)["prefixes"]["10.169.196.241/32"]
    paths = prefix["next_hops"]["10.19.198.25"]
    assert "repair_path" not in paths["GigabitEthernet0/1/6"]
    assert paths["GigabitEthernet0/1/7"]["repair_path"]["next_hop"] == "10.19.198.29"
    for bad in (raw.replace("repair:", "bad row"), raw.replace("0/1/7", "0/1/6")):
        with pytest.raises(ParseError, match="bad row|Duplicate"):
            runtime.parse("iosxe", command, bad)


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show ipv6 nhrp stats", "show_ip_nhrp_stats/001_tunnels"),
        ("show ipv6 nhrp stats Tunnel100", "show_ipv6_nhrp_stats_Tunnel100/001_events"),
    ],
)
def test_ipv6_stats_echo(runtime: Muninn, command: str, case: str) -> None:
    """The IPv6 echo precedes the legend for either table layout."""
    raw = (_CASES / case / "input.txt").read_text()
    echoed = f"edge# {command}\n{raw}\nedge#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, echoed) == runtime.parse(
        "iosxe", command, raw
    )


def test_named_vrf_echo(runtime: Muninn) -> None:
    """A bare command echo must not create a VRF named show."""
    raw = (_CASES / "show_ip_vrf_VRF1/001_interfaces/input.txt").read_text()
    result = runtime.parse("iosxe", "show ip vrf VRF1", raw.replace("R1_xe#", ""))
    assert list(result["vrfs"]) == ["VRF1"]


@pytest.mark.parametrize("table_id", ["--", "<not set>", "0x101"])
def test_vrf_table_flags(runtime: Muninn, table_id: str) -> None:
    """Keep the unnamed table's flags separate even without a numeric ID."""
    raw = (_CASES / "show_ip_vrf_detail/001_table/input.txt").read_text()
    raw = raw.replace("Table ID = 1", f"Table ID = {table_id}")
    vrf = runtime.parse("iosxe", "show ip vrf detail", raw)["vrfs"]["Mgmt-intf"]
    assert vrf["flags"] == "0x1808"
    assert vrf["table"]["flags"] == "0x0"
    assert vrf["table"].get("table_id") == (table_id if table_id == "0x101" else None)


def test_indented_algorithm(runtime: Muninn) -> None:
    """Indentation of a level heading must not hide its algorithm."""
    raw = (_CASES / "show_isis_topology_flex-algo_129/001_levels/input.txt").read_text()
    raw = raw.replace("Flex-algo 129", "  Flex-algo  129")
    assert (
        runtime.parse("iosxe", "show isis topology flex-algo 129", raw)["flex_algo"]
        == 129
    )


def test_track_placeholders(runtime: Muninn) -> None:
    """Unavailable names must not be returned as tracking clients or VRFs."""
    raw = (_CASES / "show_track_1/001_route/input.txt").read_text()
    raw = raw.replace("LAN-VRF4", "N/A").replace("VPN-LEAK4", "--")
    track = runtime.parse("iosxe", "show track 1", raw)["tracks"]["1"]
    assert "vrf" not in track
    assert "tracked_by_route_maps" not in track


def test_cef_wrapped_paths(runtime: Muninn) -> None:
    """Keep wrapped egresses and label stacks with the original hop."""
    raw = (_CASES / "show_ip_cef_192.168.100.252/001_stack/input.txt").read_text()
    command = "show ip cef 192.168.100.252"
    wrapped = raw.replace("ip cef", "ip  cef").replace(" Gigabit", "\n      Gigabit")
    wrapped = wrapped.replace(" label ", "\n      label ").replace(
        " 453955", "\n      453955"
    )
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, raw
    )
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, wrapped.replace("453955", "bad row"))
