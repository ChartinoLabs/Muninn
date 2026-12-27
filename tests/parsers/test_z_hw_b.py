"""Exercise VRP routing, switching and security variations on real captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "huawei_vrp"


def _capture(command: str, case: str = "001") -> str:
    return next((_FIXTURES / command).glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "display_acl_all",
        "display_ap_all",
        "display_arp_all",
        "display_arp_brief",
        "display_bgp_peer",
        "display_bgp_peer_verbose",
        "display_ip_routing-table_verbose",
        "display_ip_vpn-instance",
        "display_ip_vpn-instance_interface",
        "display_ipv6_neighbors",
        "display_isis_peer",
        "display_lldp_neighbor",
        "display_mac-address",
        "display_mpls_te_tunnel",
        "display_nat_server",
        "display_port_vlan",
        "display_traffic-filter_applied-record",
        "display_vlan",
        "display_vlan_brief",
    ],
)
def test_bad_row(command: str) -> None:
    """Report the offending row even in a repeated or multiline section."""
    output = _capture(command)
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("vrp", command.replace("_", " "), output + "\nunreadable row")


@pytest.mark.parametrize(
    "prefix", ["", "ipv6 ", "vpnv4 all ", "vpnv4 vpn-instance lab "]
)
def test_peer_forms(prefix: str) -> None:
    """Accept each peer command with a prompt and non-established states."""
    command = f"display bgp {prefix}peer"
    output = _capture("display_bgp_peer").replace("Established", "Down")
    result = Muninn.parse("vrp", command, f"<HUAWEI>{command}\n{output}\n<HUAWEI>")
    assert result["peers"]["192.168.1.11"]["state"] == "Down"
    for address in ("", " 10.10.10.10"):
        data = _capture("display_bgp_peer_verbose", "002").split("BGP current event")[0]
        data = data.replace("Established, Up for 00h11m41s", "Idle(Admin)")
        result = Muninn.parse("vrp", f"{command}{address} verbose", data)
        peer = result["peers"]["10.10.10.10"]
        assert peer["current_state"] == "Idle(Admin)"
        assert "up_for" not in peer and "received" not in peer


def test_duplicate_binding() -> None:
    """Reject an identical MAC binding while accepting other MACs on the IP."""
    output = _capture("display_arp_all", "002").replace(
        "9055-aee1-934b", "346e-9d5e-0c92", 1
    )
    with pytest.raises(ParseError, match="346e-9d5e-0c92"):
        Muninn.parse("vrp", "display arp all", output)


@pytest.mark.parametrize(
    ("command", "case", "word"),
    [
        ("display_version", "004", "Yes"),
        ("display_version", "005", "No"),
        ("display_lldp_neighbor", "001", "Yes"),
        ("display_ipv6_neighbors", "001", "TRUE"),
    ],
)
def test_invalid_boolean(command: str, case: str, word: str) -> None:
    """Invalid boolean spellings must not turn into false."""
    output = _capture(command, case).replace(word, "invalid", 1)
    with pytest.raises(ParseError, match="invalid"):
        Muninn.parse("vrp", command.replace("_", " "), output)


def test_unreported_poe() -> None:
    """A placeholder in the PoE field carries no state."""
    output = _capture("display_version", "004").replace("Yes", "--")
    result = Muninn.parse("vrp", "display version", output)
    assert "support_poe" not in result["slots"]["BKP"]["0"]


def test_ap_wide_state() -> None:
    """A longer state must not shift the station count or uptime."""
    output = _capture("display_ap_all").replace("nor    0", "recovering    0")
    output = output.replace("4D:1H:10M:0S    -         -", "4D:1H:10M:0S    P")
    ap = Muninn.parse("vrp", "display ap all", output)["aps"]["0"]
    assert ap["extra_info"] == "P"
    assert (ap["state"], ap["sta"], ap["uptime"]) == ("recovering", 0, "4D:1H:10M:0S")


def test_missing_neighbor_fields() -> None:
    """Separate a missing flag from an explicit false value."""
    output = _capture("display_ipv6_neighbors").replace("TRUE", "FALSE", 1)
    output = output.replace("TRUE", "-").replace("STALE", "Down")
    neighbors = Muninn.parse("vrp", "display ipv6 neighbors", output)["neighbors"]
    assert neighbors["2::1"]["GigabitEthernet0/0/0"]["is_router"] is False
    assert (
        "is_router"
        not in neighbors["FE80::727B:E8FF:FEE9:D329"]["GigabitEthernet0/0/1"]
    )


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        ("acl_all", "7 rules", "-- rules", "acls 2000 rule_count"),
        ("acl_all", "94 matches", "N/A matches", "acls 2000 rules 5 matches"),
        ("ap_all", "[1]", "[--]", "states fault count"),
        ("arp_all", "D-0", "   ", "entries 10.10.10.2 b8d6-f6ff-739b type"),
        ("bgp_peer", "47622", "     ", "peers 192.168.1.11 messages_received"),
        ("bgp_peer", "626h43m", "       ", "peers 192.168.1.11 up_down"),
        ("bgp_peer", "4      635", "       635", "peers 192.168.1.11 version"),
        (
            "bgp_peer_verbose",
            "advertised and received",
            "--",
            "peers 11.11.11.11 address_families",
        ),
        ("ip_vpn-instance", "1:2", "   ", "vpn_instances red IPv4 rd"),
        (
            "isis_peer",
            "28s      L2       --",
            "--       L2",
            "instances 1 peers RR-BD3515597G9-01H GigabitEthernet0/2/0 "
            "hold_time_seconds",
        ),
        ("mac-address", "dynamic", "", "vlans 10 b8d6-f6ff-7390 type"),
        ("mac-address", "XGE0/0/1", "        ", "vlans 10 b8d6-f6ff-7390 learned_from"),
        (
            "mpls_te_tunnel",
            "-/2080",
            "-/N/A",
            "tunnels Tunnel1_RR-KL2414993-01H_to_RAW-KL1956-01H 29 out_label",
        ),
        (
            "nat_server",
            "/80(www)",
            "/--(www)",
            "interfaces Dialer1 current-interface 8080 6 inside_port",
        ),
        ("port_vlan", "access       2     -", "access       2", ""),
        (
            "port_vlan",
            "trunk        1     1 191",
            "trunk              1 191",
            "interfaces GigabitEthernet0/0/1 pvid",
        ),
        (
            "vlan",
            "enable  disable    VLAN",
            "        disable    VLAN",
            "vlans 1 mac_learning",
        ),
        ("vlan", "TG:Eth-Trunk0(U)", "", "vlans 1555 ports"),
        ("vlan", "1555 common", "1555       ", "vlans 1555 type"),
    ],
)
def test_omitted_field(command: str, old: str, new: str, path: str) -> None:
    """A blank or placeholder must leave every other cell unchanged."""
    text = _capture("display_" + command)
    cli = "display " + command.replace("_", " ")
    expected = Muninn.parse("vrp", cli, text)
    if path:
        *parents, key = path.split()
        entry = expected
        for name in parents:
            entry = entry[name]
        del entry[key]
    assert old in text
    assert Muninn.parse("vrp", cli, text.replace(old, new, 1)) == expected


@pytest.mark.parametrize(
    ("command", "name", "collection", "wide"),
    [
        ("bgp_peer", "192.168.1.11", "peers", "2001:db8:1234:abcd::1234"),
        (
            "ip_vpn-instance",
            "red",
            "vpn_instances",
            "customer-with-a-long-instance-name",
        ),
        (
            "port_vlan",
            "GigabitEthernet0/0/1",
            "interfaces",
            "XGigabitEthernet100/100/100.123",
        ),
        (
            "traffic-filter_applied-record",
            "Vlanif1",
            "interfaces",
            "XGigabitEthernet100/100/100.123",
        ),
    ],
)
def test_wrapped_name(command: str, name: str, collection: str, wide: str) -> None:
    """Keep indented columns with the identifier on the preceding line."""
    text = _capture("display_" + command)
    cli = "display " + command.replace("_", " ")
    rows = Muninn.parse("vrp", cli, text)[collection]
    edited = "\n".join(
        line.replace(name, wide + "\n" + " " * len(name), 1)
        if line.strip().startswith(name + " ")
        else line
        for line in text.splitlines()
    )
    assert Muninn.parse("vrp", cli, edited)[collection][wide] == rows[name]


def test_long_ap_name() -> None:
    """Keep a long AP name separate from its group and model."""
    output = _capture("display_ap_all")
    name = "West building conference room number five"
    edited = output.replace("APW_0055(WC VIP)                 ", name + " ")
    ap = Muninn.parse("vrp", "display ap all", output)["aps"]["0"]
    assert Muninn.parse("vrp", "display ap all", edited)["aps"]["0"] == {
        **ap,
        "name": name,
    }


def test_wide_vlan_fields() -> None:
    """Read the ports after an overlong name and status."""
    output = _capture("display_vlan_brief").replace(
        "1                     enable", "1    very-long-building-name suspended"
    )
    vlan = Muninn.parse("vrp", "display vlan brief", output)["vlans"]["1"]
    assert (vlan["name"], vlan["status"]) == ("very-long-building-name", "suspended")
    assert vlan["ports"]["UT"]["MultiGE0/0/0"] == "U"


def test_no_vpn_interfaces() -> None:
    """A VPN with zero interfaces can omit its list."""
    output = _capture("display_ip_vpn-instance_interface")
    output = output.split("Interface Number")[0] + "Interface Number : 0"
    result = Muninn.parse("vrp", "display ip vpn-instance interface", output)
    assert result["vpn_instances"]["cftv"]["interfaces"] == []


def test_optional_lldp_fields() -> None:
    """A shorter hardware section must not consume the following VLAN field."""
    output = _capture("display_lldp_neighbor", "004").replace(
        "Device model name    :S5735-S32ST4X", ""
    )
    output = output.replace("speed(10000)/duplex(Full)", "--")
    result = Muninn.parse("vrp", "display lldp neighbor", output)
    neighbor = result["interfaces"]["XGigabitEthernet0/0/6"]["neighbors"]["1"]
    assert neighbor["devices"]["0"] == {"serial_number": "XXXXXXXXXX"}
    assert neighbor["pvid"] == 1 and "speed" not in neighbor


def test_lldp_description() -> None:
    """An advertised description can start with an interface abbreviation."""
    output = _capture("display_lldp_neighbor", "003").replace("eth0", "GE0/0/1 to AP")
    result = Muninn.parse("vrp", "display lldp neighbor", output)
    neighbor = result["interfaces"]["GigabitEthernet0/0/22"]["neighbors"]["1"]
    assert neighbor["port_description"] == "GE0/0/1 to AP"


def test_wide_vlan_settings() -> None:
    """Keep forwarding columns together after a long state word."""
    output = _capture("display_vlan", "002").replace("enable", "WaitingForUpdates")
    vlan = Muninn.parse("vrp", "display vlan", output)["vlans"]["3"]
    assert vlan["status"] == vlan["mac_learning"] == "WaitingForUpdates"
    assert vlan["description"] == "SOME_TEST"


def test_blank_arp_type_and_expiry() -> None:
    """Keep the VPN after a binding without type or expiry."""
    output = _capture("display_arp_all", "002").replace("I -", "   ", 1)
    vpns = Muninn.parse("vrp", "display arp all", output)["vpn_instances"]
    assert vpns["__LOCAL_OAM_VPN__"]["192.168.0.1"]["4cf5-5b2e-3d0a"] == {
        "interface": "Ethernet0/0/0"
    }


def test_peer_without_prefix_count() -> None:
    """Keep the entire final state when it exceeds the header width."""
    output = _capture("display_bgp_peer").replace(
        "Established      551", "WaitingForUpdates"
    )
    peers = Muninn.parse("vrp", "display bgp peer", output)["peers"]
    assert peers["192.168.1.11"]["state"] == "WaitingForUpdates"
    assert "prefixes_received" not in peers["192.168.1.11"]


def test_empty_membership_row() -> None:
    """A malformed continuation cannot silently reset the tag mode."""
    output = _capture("display_vlan").replace("1555 common", "garbage:\n1555 common")
    with pytest.raises(ParseError, match="garbage:"):
        Muninn.parse("vrp", "display vlan", output)
