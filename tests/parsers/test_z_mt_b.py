"""RouterOS IP menus, routing peers, and ping edge cases."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "mikrotik_routeros"


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "case",
    [
        "ip_address_print/001_comments",
        "ip_arp_print_without-paging/002_sparse",
        "ip_dhcp-server_lease_print/001_columns",
        "ip_firewall_filter_print_all_without-paging/001_rules",
        "ip_route_print_terse/001_ipv6",
        "routing_bgp_peer_print_status/001_opensent",
        "ping/003_multicast",
    ],
)
def test_invalid_row(runtime: Muninn, case: str) -> None:
    """Even a final malformed row must be reported."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("routeros", command, _capture(case) + "\n9 broken row")


def test_duplicate_address(runtime: Muninn) -> None:
    """A prefix can repeat across interfaces but not on the same interface."""
    text = _capture("ip_address_print/004_repeated_prefix")
    with pytest.raises(ParseError, match="Duplicate.*vlan4009"):
        runtime.parse(
            "routeros", "ip address print", text.replace("vlan4011", "vlan4009")
        )


def test_peer_state(runtime: Muninn) -> None:
    """A peer can have a dotted AS number and no negotiated session."""
    text = _capture("routing_bgp_peer_print_status/001_opensent")
    text = text.replace("65001", "1.101").replace("opensent", "down")
    peers = runtime.parse(
        "routeros", "routing bgp peer print status without-paging", text
    )
    peer = peers["instances"]["default"]["peer1"]
    assert peer["remote_as"] == "1.101"
    assert peer["state"] == "down"
    assert "prefix_count" not in peer


def test_ospf_links(runtime: Muninn) -> None:
    """Two links to a single router ID must both survive."""
    text = _capture("routing_ospf_neighbor_print_terse_without-paging/001_states")
    text = text.replace("1.2.3.5 ", "1.2.3.4 ").replace("vlan2", '"Gi0/1 backup"')
    result = runtime.parse("routeros", "routing ospf neighbor print terse", text)
    links = result["instances"]["default"]["1.2.3.4"]
    assert set(links) == {"vlan1", "Gi0/1 backup"}
    assert "adjacency" not in links["Gi0/1 backup"]


def test_neighbor_interfaces(runtime: Muninn) -> None:
    """Quoted interface names can contain spaces, commas, and equals signs."""
    text = _capture("ip_neighbor_print_detail/001_single")
    text = text.replace(
        "interface=ether1", r'interface="Lo0 \"A\", WAN","Gi0/1 role=backup"'
    )
    neighbors = runtime.parse("routeros", "ip neighbor print detail", text)["neighbors"]
    assert neighbors["12:34:56:78:90:AB"]["interface"] == [
        'Lo0 "A", WAN',
        "Gi0/1 role=backup",
    ]


def test_packet_counts(runtime: Muninn) -> None:
    """Keep grouped counts numeric and omit unavailable counters."""
    text = _capture("ip_firewall_connection_print_terse_without-paging/001_protocols")
    text = text.replace("47 603", "1 047 603").replace("53 460", "--")
    result = runtime.parse("routeros", "ip firewall connection print terse", text)
    connection = result["connections"][0]
    assert connection["orig_bytes"] == 1047603
    assert "repl_bytes" not in connection


def test_existing_flag_and_comment_boundaries(runtime: Muninn) -> None:
    """Route and chain labels inside an interface comment remain free text."""
    text = _capture("interface_bonding_print_detail/002_multiline")
    text = text.replace("R ;;;", "R;;;").replace(
        "and other things", "chain=backup\nand other things"
    )
    result = runtime.parse("routeros", "interface bonding print detail", text)
    bond = result["interfaces"]["bond1"]
    assert bond["flags"] == ["R"]
    assert bond["comment"] == "Link to Mikrotik\nchain=backup\nand other things"


def test_ping_status(runtime: Muninn) -> None:
    """Keep a multiword failure status without inventing reply measurements."""
    text = _capture("ping/004_timeouts").replace("timeout", "host unreachable")
    result = runtime.parse("routeros", "ping without-paging", text)
    assert result["responses"]["0"] == {
        "host": "88.80.88.88",
        "status": "host unreachable",
    }


def test_ping_terminal(runtime: Muninn) -> None:
    """A bare ping echo can precede the heading."""
    text = _capture("ping/002_mac")
    terminal = f"[admin@mt] > /ping\n{text}\n[admin@mt] >".replace("\n", "\r\n")
    assert runtime.parse("routeros", "ping", terminal) == runtime.parse(
        "routeros", "ping", text
    )


def test_sparse_ping(runtime: Muninn) -> None:
    """A blank SIZE must not move TTL, and absent totals cannot be inferred."""
    text = _capture("ping/001_ipv4").replace("56  64", "    64", 1)
    result = runtime.parse(
        "routeros", "ping", text.replace("received=13", "received=--")
    )
    assert result["responses"]["0"] == {"host": "8.8.8.8", "ttl": 64, "time": "157ms"}
    assert "received" not in result["summary"]


def test_table_wrapping(runtime: Muninn) -> None:
    """An interface may fill its column or push STATUS to the next line."""
    text = _capture("ip_arp_print_without-paging/001_status")
    text = text.replace("bridge-lan  stale", "bridge-extended\n" + " " * 50 + "stale")
    text = text.replace("bridge-lan  reachable", "bridge-lan12reachable")
    entries = runtime.parse("routeros", "ip arp print", text)["entries"]
    assert entries["192.168.1.10"]["interface"] == "bridge-extended"
    assert entries["192.168.1.10"]["status"] == "stale"
    assert entries["192.168.1.11"]["interface"] == "bridge-lan12"
    assert entries["192.168.1.11"]["status"] == "reachable"


def test_short_arp_row(runtime: Muninn) -> None:
    """The shortened flag column can precede an address with no further data."""
    text = _capture("ip_arp_print_without-paging/001_status").split("  C7:")[0]
    entries = runtime.parse("routeros", "ip arp print", text)["entries"]
    assert entries["192.168.1.11"] == {"flags": ["D"]}


def test_wrapped_lease(runtime: Muninn) -> None:
    """Keep the server after a long host name and allow a blank last column."""
    text = _capture("ip_dhcp-server_lease_print/001_columns")
    text = text.replace("raspberrypi  ", "raspberrypi-001\n" + " " * 49, 1)
    leases = runtime.parse(
        "routeros", "ip dhcp-server lease print", text.replace("3m6s", "")
    )["leases"]
    lease = leases["10.0.1.94"]
    assert lease["host_name"] == "raspberrypi-001" and lease["server"] == "Clients"
    assert "last_seen" not in lease


def test_quoted_address_lists(runtime: Muninn) -> None:
    """Only unquoted commas separate address lists."""
    text = _capture("ip_dhcp-server_lease_print_terse_without-paging/001_conflict")
    text = text.replace('address-lists=""', 'address-lists="WAN, core",backup')
    result = runtime.parse("routeros", "ip dhcp-server lease print terse", text)
    assert result["leases"]["192.168.69.254"]["address_lists"] == [
        "WAN, core",
        "backup",
    ]


def test_unreadable_rule_after_comment(runtime: Muninn) -> None:
    """An invalid line must not become part of a firewall comment."""
    text = _capture("ip_firewall_filter_print_all_without-paging/001_rules")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "routeros",
            "ip firewall filter print all",
            text.replace("chain=input", "broken row\n      chain=input", 1),
        )


def test_route_destination(runtime: Muninn) -> None:
    """Reject a malformed destination even when other assignments are valid."""
    text = _capture("ip_route_print_detail/001_paths")
    with pytest.raises(ParseError, match="dst-address=bad"):
        runtime.parse(
            "routeros", "ip route print detail", text.replace("0.0.0.0/0", "bad", 1)
        )


def test_dynamic_route_wrap(runtime: Muninn) -> None:
    """An unnumbered route can have indented gateway fields."""
    text = _capture("ip_route_print_terse/001_ipv6")
    text = text.replace(" 0 ADS  ", "DAv ").replace(
        " gateway=", " routing-table=main\n     gateway=", 1
    )
    result = runtime.parse("routeros", "ip route print terse", text)
    path = result["routing_tables"]["main"]["::/0"][0]
    assert path["gateway"] == ["pppoe-out1"] and path["flags"] == ["D", "A", "v"]


def test_unknown_state_and_wrapped_interface(runtime: Muninn) -> None:
    """An unknown state is still a reported state."""
    text = _capture("routing_ospf_neighbor_print/001_adjacencies")
    text = text.replace("vlan68", "WAN\n     backup").replace('"Full"', '"unknown"')
    result = runtime.parse("routeros", "routing ospf neighbor print", text)
    assert (
        result["instances"]["default"]["89.188.172.2"]["WAN backup"]["state"]
        == "unknown"
    )


def test_unavailable_network_and_ttl(runtime: Muninn) -> None:
    """Keep the address assignment and DNS answer when a value is unavailable."""
    text = _capture("ip_address_print/001_comments").replace("1.2.3.4 ", "-- ")
    result = runtime.parse("routeros", "ip address print", text)
    assert result["addresses"]["1.2.3.6/30"]["ether1"] == {}
    text = _capture("ip_dns_cache_print_terse_without-paging/001_records")
    result = runtime.parse(
        "routeros", "ip dns cache print terse", text.replace("1m44s", "-")
    )
    assert result["records"]["google.com"]["A"]["216.58.215.142"] == {}


def test_placeholder_attribute(runtime: Muninn) -> None:
    """The identifiers still name a row if its only attribute is unavailable."""
    text = _capture("ip_firewall_address-list_print_terse/002_ipv6")
    cmd = "ip firewall address-list print terse"
    lists = runtime.parse("routeros", cmd, text.replace("dynamic=no", "dynamic=--", 1))
    assert lists["address_lists"]["Supervision"]["2a05:c100::/48"] == [{}]
    with pytest.raises(ParseError, match="dynamic=maybe"):
        runtime.parse("routeros", cmd, text.replace("dynamic=no", "dynamic=maybe", 1))
    text = _capture("ip_route_print_terse/001_ipv6").split(" gateway=")[0]
    text = text.replace("ADS", "") + " distance=--"
    assert runtime.parse("routeros", "ip route print terse", text)["routes"][
        "::/0"
    ] == [{}]
