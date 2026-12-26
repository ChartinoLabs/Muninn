"""Edge cases for IOS-XE IP services and routing commands."""

import shlex
from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError


def _capture(command: str) -> str:
    root = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(root.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "old", "new"),
    [
        ("show ip http server secure status", "TLSv1.2", "TLSv1.2\nbroken row"),
        ("show ip http server all", "rsa-aes-cbc-sha2", "rsa-aes-cbc-sha2\nbroken"),
        ("show dmvpn ipv6", "N - NATed", "broken\nN - NATed"),
        ("show ip nhrp self", "show ip nhrp self", "show ip nhrp self\nbroken"),
        ("show ip bgp all neighbors 10.1.1.1 routes", "192.168.121.0", "broken"),
        (
            "show ip bgp all neighbors 10.1.1.1 routes",
            "For address family: VPNv4 Unicast",
            "For address family: VPNv4 Unicast\nbroken",
        ),
        ("show ip sla application", "icmpEcho", "icmpEcho\nbroken"),
        ("show ip nhrp self", "(no-socket)", "broken"),
        ("show ip bgp ipv4 mdt vrf vpn144", "Status codes:", "broken\nStatus codes:"),
        ("show ip http server all", "180 seconds", "180 broken"),
        ("show arp application", "99789", "broken"),
        ("show ip dhcp snooping track server", "68ca.e423.b846", "broken"),
        ("show ip http server secure status", "443", "broken"),
        ("show ip http server all", "39278 0 0", "39278 broken 0"),
        ("show ip nhrp traffic", "69 Resolution", "broken Resolution"),
        ("show nhrp stats detail", "2[0]", "broken"),
        ("show ip nhrp self", "MEF ext data:", "broken"),
        ("show ip nat translations total", ": 1", ": 1\nbroken"),
        ("show ip nat pool name natpool1", "254", "broken"),
        ("show ip bgp all neighbors 10.1.1.1 routes", "10.6.6.6", "broken"),
        ("show nat64 mappings static addresses", "v6v4", "v6v4 broken"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, old: str, new: str) -> None:
    """Reject malformed data even when other rows are valid."""
    raw = _capture(command)
    assert old in raw
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, raw.replace(old, new, 1))


def test_down_peer(runtime: Muninn) -> None:
    """Keep the peer state and omit a placeholder duration."""
    raw = _capture("show dmvpn ipv6").replace("UP", "Waiting").replace("00:02:39", "-")
    result = runtime.parse("iosxe", "show dmvpn ipv6", raw)
    peer = result["interfaces"]["Tunnel1"]["IPv6"]["peers"]["2001:DB8:1201::122"]
    entry = peer["targets"]["FD00:192::1201/128"]
    assert entry["state"] == "Waiting"
    assert "uptime" not in entry


def test_https_transition(runtime: Muninn) -> None:
    """Retain transitional states without inferring a Boolean."""
    command = "show ip http server secure status"
    raw = _capture(command).replace("Enabled", "Starting").replace("INVALID_TP", "N/A")
    server = runtime.parse("iosxe", command, raw)["http_secure_server"]
    assert server["status"] == "Starting"
    assert "enabled" not in server and "trustpoint" not in server


def test_duplicate_event(runtime: Muninn) -> None:
    """A second event with the same direction and name cannot replace the first."""
    command = "show nhrp stats detail"
    raw = _capture(command).replace("[R]Down", "[R]UP", 1)
    with pytest.raises(ParseError, match="duplicate"):
        runtime.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    ("command", "variant"),
    [
        ("show ip name-servers", "show ip name-servers vrf BLUE"),
        (
            "show ip bgp all neighbors 10.1.1.1 routes",
            "show bgp all neighbors 10.1.1.1 routes",
        ),
        ("show ip aliases default-vrf", "show ip aliases"),
        ("show nhrp stats detail", "show ip nhrp stats detail"),
        ("show nhrp stats Tunnel100 detail", "show ip nhrp stats Tunnel100 detail"),
        (
            "show nat64 mappings static addresses",
            "show nat64 mappings static addresses 2009::2",
        ),
        (
            "show nat64 mappings static addresses",
            "show nat64 mappings static addresses 5.5.5.5",
        ),
    ],
)
def test_scoped_commands(runtime: Muninn, command: str, variant: str) -> None:
    """A command argument never supplies an unprinted value."""
    raw = _capture(command)
    assert runtime.parse("iosxe", variant, raw) == runtime.parse("iosxe", command, raw)
    assert (
        runtime.registry.get_parser_candidates("iosxe", command)[0].parser_cls
        is runtime.registry.get_parser_candidates("iosxe", variant)[0].parser_cls
    )


def test_rib_without_policy(runtime: Muninn) -> None:
    """Excerpt from the Mgmt-vrf reply in ShowIpRibVrfDatabaseDetail."""
    raw = """RIB table name: Mgmt-vrf
Table ID: 0x1
Table is base
Forwarding mode: Strict
CEF forwarding is enabled
Route count: 3
Supernet mask count: 1
Gateway of last resort is 10.85.120.129 to network 0.0.0.0
Network 0/0 exists
State: Up
Replicated recursion policy: None
Last default path event 0x0
Default path change is FALSE
static route ownerQ has elements
connected route ownerQ has elements"""
    raw += "\n" + raw.replace("Mgmt-vrf", "BLUE").replace("State: Up", "State: Idle")
    result = runtime.parse("iosxe", "show ip rib vrf Mgmt-vrf database detail", raw)
    assert result["vrfs"]["BLUE"]["state"] == "Idle"
    table = result["vrfs"]["Mgmt-vrf"]
    assert table["route_owner_queues_with_elements"] == ["static", "connected"]
    assert table["gateway_of_last_resort"]["address"] == "10.85.120.129"
    assert "replicated_recursion_policy" not in table


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        ("show arp application", "99789", "--", "applications 203 subblocks"),
        (
            "show dmvpn ipv6",
            "v4/v6): 2",
            "v4/v6): -",
            "interfaces Tunnel1 IPv6 total_nbma_peers",
        ),
        (
            "show ip dhcp sip session detail",
            "Count: 1",
            "Count: -",
            "total_dhcp_session_count",
        ),
        (
            "show ip dhcp snooping track server",
            "Jul 18 2024 09:02:36",
            "",
            "vlans 10 20.1.2.1 last_updated",
        ),
        (
            "show ip bgp neighbors 3.3.3.3 received prefix-filter",
            "3 entries",
            "-- entries",
            'address_families "IPv4 Unicast" 3.3.3.3 total_entries',
        ),
        ("show ip nat bpa", "16", "N/A", "bulk_port_allocation port_step_size"),
        (
            "show ip nat pool name natpool1",
            "254",
            "-",
            "pools natpool1 resources Addresses available",
        ),
        (
            "show nat64 mappings static addresses",
            "v6v4      10",
            "v6v4      -",
            "addresses 5.5.5.5 v6v4 ref_count",
        ),
        (
            "show ip nhrp traffic",
            "Total 5266",
            "Total --",
            "interfaces Tunnel100 sent total",
        ),
        (
            "show ip nhrp traffic detail",
            "Packet Queue size: 0[0](1)",
            "",
            "global_statistics packet_queue_size",
        ),
        ("show ip http server all", "Reading: 0", "Reading: --", "statistics reading"),
        (
            "show ip http server all",
            "auth-retry 0",
            "auth-retry -",
            "http_server auth_retry_count",
        ),
        (
            "show ip http server all",
            "39278 0 0",
            "39278 - 0",
            "current_connections 127.0.0.1 21111 127.0.0.1 39278 in_bytes",
        ),
        (
            "show ip http server all",
            "Nginx pool = 915",
            "Nginx pool = -",
            "nginx_internal_counters pool",
        ),
        (
            "show ip rsvp sender detail filter dst-port 30",
            "label 3",
            "label -",
            "session_types 7 paths FC000428 fast_reroute label",
        ),
        (
            "show ip rsvp sender detail filter dst-port 30",
            "Session Name: rt3_t30",
            "",
            "session_types 7 paths FC000428 session_attributes session_name",
        ),
        (
            "show ip nhrp self",
            "Reset",
            "-",
            "interfaces Tunnel11 192.240.1.6/32 192.240.1.6 "
            "metadata_exchange_framework 1 state",
        ),
    ],
)
def test_missing_values(
    runtime: Muninn, command: str, old: str, new: str, path: str
) -> None:
    """Omit missing counters and optional fields without losing their neighbors."""
    raw = _capture(command)
    assert old in raw
    expected = runtime.parse("iosxe", command, raw)
    entry = expected
    *parents, field = shlex.split(path)
    for parent in parents:
        entry = entry[parent]
    del entry[field]
    assert runtime.parse("iosxe", command, raw.replace(old, new, 1)) == expected


def test_wrapped_application(runtime: Muninn) -> None:
    """Associate a wrapped name with the ID on the next line."""
    command = "show arp application"
    raw = _capture(command).replace("Ether204", "Ether\n                    204")
    assert (
        runtime.parse("iosxe", command, raw)["applications"]["204"]["application"]
        == "ASR1000-RP SPA Ether"
    )


def test_separate_dhcp_vrfs(runtime: Muninn) -> None:
    """Keep the same client in two VRFs independent."""
    command = "show ip dhcp sip session detail"
    raw = _capture(command)
    second = (
        raw[raw.index("DHCP SIP Session context") :]
        .replace("VRF ID               :0", "VRF ID               :1")
        .replace(":Up", ":Idle")
    )
    sessions = runtime.parse("iosxe", command, raw + "\n" + second)["sessions"]
    assert sessions["0"]["3010.e495.b058"]["current_state"] == "Up"
    assert sessions["1"]["3010.e495.b058"]["current_state"] == "Idle"


def test_dns_resolver_order(runtime: Muninn) -> None:
    """Retain resolver preference across mixed VRF annotations."""
    command = "show ip dns view"
    raw = _capture(command).split("DNS Server settings:", 1)[0]
    raw += "\n  10.10.201.144 (vrf 65528)\n  10.10.201.2"
    view = runtime.parse("iosxe", command, raw)["views"]["default"]
    assert "server" not in view
    assert view["resolver"]["name_servers"] == [
        {"address": "10.10.201.132"},
        {"address": "10.10.201.144", "vrf": "65528"},
        {"address": "10.10.201.2"},
    ]


def test_pool_column(runtime: Muninn) -> None:
    """A blank Assigned column leaves the Available count in place."""
    command = "show ip nat pool name natpool1"
    raw = _capture(command).replace("0                  254", "                   254")
    pool = runtime.parse("iosxe", command, raw)["pools"]["natpool1"]
    assert pool["resources"]["Addresses"] == {"available": 254}


@pytest.mark.parametrize("blank", ["status", "secure_status"])
def test_blank_module_status(runtime: Muninn, blank: str) -> None:
    """Keep the description separate when either status column is blank."""
    command = "show ip http server all"
    raw = (
        Path(__file__).parent / "iosxe/show_ip_http_server_all/002_aligned/input.txt"
    ).read_text()
    cells = "         Active" if blank == "status" else "Active         "
    raw = raw.replace("Active   Active", cells, 1)
    name = "X" * 22
    raw = raw.replace("HTTP_IFS              1", name + "1")
    module = runtime.parse("iosxe", command, raw)["application_session_modules"][name]
    assert blank not in module
    assert module["description"] == "HTTP based IOS File Server"
    assert "Active" in module.values()


def test_wrapped_module(runtime: Muninn) -> None:
    """Read an overflowing module name before its handle."""
    command = "show ip http server all"
    name = "HTTP_IFS" * 8
    raw = _capture(command).replace("HTTP_IFS 1", name + "\n  1")
    assert (
        runtime.parse("iosxe", command, raw)["application_session_modules"][name][
            "handle"
        ]
        == 1
    )


def test_label_wrap_and_placeholders(runtime: Muninn) -> None:
    """Preserve a wrapped prefix with an absent inbound label."""
    command = "show ip bgp vpnv4 all label"
    raw = (
        _capture(command)
        .replace("3.3.3.0/24 ", "3.3.3.0/24\n ")
        .replace("nolabel/21", "N/A/21")
    )
    table = runtime.parse("iosxe", command, raw)["route_distinguishers"]["10:10"]
    assert table["prefixes"]["3.3.3.0/24"]["next_hops"]["100.0.0.3"] == {
        "out_label": 21
    }


def test_neighbor_columns(runtime: Muninn) -> None:
    """Preserve internal path type and columns with CRLF and prompts."""
    command = "show ip bgp all neighbors 10.1.1.1 routes"
    raw = (
        _capture(command).replace("65001 i", "1.101 i").replace("0    100", "-    100")
    )
    raw = raw.replace("        PE2#", "PE2#").replace("\n", "\r\n")
    family = runtime.parse("iosxe", command, raw)["address_families"]["VPNv4 Unicast"]
    routes = family["route_distinguishers"]["65000:100"]["routes"]
    path = routes["192.168.122.0"]["paths"][0]
    assert "metric" not in path and path["locprf"] == 100 and path["as_path"] == "1.101"


@pytest.mark.parametrize(
    ("command", "extra"),
    [
        ("show ip http server status", "HTTP server vendor option: value"),
        ("show ip nhrp", "Vendor extension: enabled"),
        ("show ip nat translations", "Unrecognized banner"),
        ("show bgp all", "Unrecognized footer"),
    ],
)
def test_released_reports(runtime: Muninn, command: str, extra: str) -> None:
    """Older commands still accept previously ignored rows."""
    raw = _capture(command)
    edited = extra + "\n" + raw if "nat" in command else raw + "\n" + extra
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, raw
    )


@pytest.mark.parametrize(
    ("row", "value"),
    [
        (
            " *>   6.6.6.6/32       0.0.0.0                                0 ?",
            "6.6.6.6/32",
        ),
        ("Total number of prefixes 42", "42"),
    ],
)
def test_unexpected_mdt_data(runtime: Muninn, row: str, value: str) -> None:
    """Reject data outside the MDT result instead of silently dropping it."""
    command = "show ip bgp ipv4 mdt vrf vpn144"
    raw = _capture(command).replace(
        "Route Distinguisher:", f"{row}\nRoute Distinguisher:"
    )
    with pytest.raises(ParseError, match=value):
        runtime.parse("iosxe", command, raw)


def test_long_metric(runtime: Muninn) -> None:
    """A large right-aligned metric may begin before the column title."""
    command = "show ip bgp ipv4 mdt vrf vpn144"
    raw = (
        _capture(command)
        .replace("         0    100", "4294967295    100")
        .replace("*>i", "*Li")
    )
    rd = runtime.parse("iosxe", command, raw)["route_distinguishers"]["144:1"]
    path = rd["routes"]["20.20.20.20/32"]["paths"][0]
    assert path["metric"] == 4294967295
    assert path["status_codes"] == "*L" and path["path_type"] == "i"


def test_released_bgp_all_with_prefix_total(runtime: Muninn) -> None:
    """A neighbor prefix total must not change how the released reader handles IPv6."""
    raw = (
        Path(__file__).parent
        / "iosxe/show_bgp_all/003_ipv6_local_and_mapped_next_hops/input.txt"
    ).read_text()
    edited = raw.replace(
        "For address family: IPv4 Multicast", "Total number of prefixes 3"
    )
    assert runtime.parse("iosxe", "show ip bgp all", edited) == runtime.parse(
        "iosxe", "show ip bgp all", raw
    )


def test_wrapped_neighbor_route(runtime: Muninn) -> None:
    """Keep a wrapped IPv6 network with its mapped next hop and path attributes."""
    command = "show ip bgp all neighbors 10.1.1.1 routes"
    raw = (
        _capture(command)
        .replace("VPNv4", "VPNv6")
        .replace(
            "192.168.122.0    10.6.6.6",
            "2001:db8:cdc9:121::/64\n                              ::FFFF:10.6.6.6",
        )
    )
    family = runtime.parse("iosxe", command, raw)["address_families"]["VPNv6 Unicast"]
    rd = family["route_distinguishers"]["65000:100"]
    path = rd["routes"]["2001:db8:cdc9:121::/64"]["paths"][0]
    assert path["next_hop"] == "::FFFF:10.6.6.6"
    assert path["path_type"] == "i" and path["as_path"] == "65001"
    assert (path["metric"], path["locprf"], path["weight"]) == (0, 100, 0)
