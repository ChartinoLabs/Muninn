"""Exercise NX-OS filters, missing values, and malformed rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(directory: str) -> str:
    return next(
        (Path(__file__).parent / "nxos" / directory).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    "directory",
    [
        "show_bfd_ipv6_neighbors",
        "show_bgp_l2vpn_evpn_route-type_5",
        "show_bgp_ipv4_unicast_path-attribute_unknown",
        "show_candidate_summary",
        "show_checkpoint_summary",
        "show_dampening_interface",
        "show_ip_dhcp_snooping_binding_vlan_1001_static_evpn",
        "show_forwarding_route_ipsg_vrf_all",
        "show_forwarding_route_ipsg_module_1_vrf_vxlan-3001",
        "show_ip_dhcp_relay_statistics_interface_vlan_1001",
        "show_ipv6_dhcp_relay_statistics_interface_vlan_1001",
        "show_diagnostic_content_module_2",
        "show_diagnostic_result_module_2_test_11_detail",
        "show_dockerbox_status",
        "show_ipv6_eigrp_topology",
        "show_fabricpath_isis_adjacency",
        "show_mac_address-table_local_vni_2001001",
    ],
)
def test_bad_row(directory: str) -> None:
    """An unreadable row must fail even after valid entries."""
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse(
            "nxos", directory.replace("_", " "), _capture(directory) + "\nbad row"
        )


def test_down_session() -> None:
    """Keep a wrapped peer with missing discriminator and hold time."""
    output = _capture("show_bfd_ipv6_neighbors").replace("Up", "Down")
    output = output.replace("1090519045", "-").replace("150(3)", "N/A(3)")
    result = Muninn().parse("nxos", "show bfd ipv6 neighbors", output)
    peer = result["neighbors"]["fe80::2"]["Ethernet1/34"]
    assert peer["state"] == "Down"
    assert "holddown" not in peer and "remote_discriminator" not in peer


def test_eigrp_timers() -> None:
    """Preserve a named process and distinguish missing timers from zero."""
    output = _capture("show_ip_eigrp_neighbors").replace("65535", "1.101")
    output = output.replace("12 03:44:02 20", "never 03:44:02 --")
    result = Muninn().parse("nxos", "show ip eigrp neighbors vrf all", output)
    peer = result["processes"]["1.101"]["vrfs"]["default"]["neighbors"]["10.20.150.2"]
    assert peer["hold_time"] == "never" and "srtt" not in peer
    assert peer["queue_count"] == 0


def test_binding_identity() -> None:
    """One MAC may bind multiple addresses, but a repeated key is ambiguous."""
    output = _capture("show_ip_dhcp_snooping_binding_vlan_1001_static")
    row = output.splitlines()[-1]
    cmd = "show ip dhcp snooping binding interface nve1 vlan 1001 static"
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("nxos", cmd, output + "\n" + row)
    result = Muninn().parse("nxos", cmd, output + "\n" + row.replace(".53", ".54"))
    assert set(result["bindings"]["1001"][row.split()[0]]) == {
        "100.10.1.53",
        "100.10.1.54",
    }


def test_path_identity() -> None:
    """Advertisements refer to path IDs even when paths share a next hop."""
    output = _capture("show_bgp_ipv6_unicast_2001_DB8_1_1_64")
    cmd = "show bgp ipv6 unicast 2001:DB8:1::1/64"
    output = output.replace("2001:DB8:2::1", "::ffff:192.168.1.0")
    result = Muninn().parse("nxos", cmd, output)
    family = result["vrfs"]["default"]["address_families"]["IPv6 Unicast"]
    paths = family["prefixes"]["2001:DB8:1::1/64"]["paths"]
    assert paths["1"]["advertised_to"] == ["30::2"]
    assert paths["2"]["advertised_to"] == []
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("nxos", cmd, output.replace("path-id 2", "path-id 1"))


def test_port_count() -> None:
    """A short result row must not shift subsequent port numbers."""
    directory = "show_diagnostic_result_module_2_test_11_detail"
    output = _capture(directory).replace("U  U  U", "U  U", 1)
    with pytest.raises(ParseError, match="Misaligned"):
        Muninn().parse("nxos", directory.replace("_", " "), output)


def test_blank_srtt() -> None:
    """Keep the RTO, queue, and sequence columns aligned after a blank SRTT."""
    path = Path(__file__).parent / "nxos/show_ip_eigrp_neighbors/002_multiple_vrfs"
    output = (path / "input.txt").read_text().replace("1    50", "     50", 1)
    result = Muninn().parse("nxos", "show ip eigrp neighbors vrf all", output)
    peer = result["processes"]["100"]["vrfs"]["default"]["neighbors"]["10.13.90.1"]
    assert "srtt" not in peer and peer["rto"] == 50
    assert peer["queue_count"] == 0 and peer["sequence_number"] == 16


@pytest.mark.parametrize(
    "directory",
    ["show_bfd_neighbors", "show_mac_address-table", "show_ip_eigrp_neighbors"],
)
def test_released_console_text(directory: str) -> None:
    """The released tables tolerate unrelated console output between rows."""
    output = _capture(directory)
    command = directory.replace("_", " ")
    rows = output.splitlines()
    rows.insert(-1, "unrelated console message")
    parser = Muninn()
    assert parser.parse("nxos", command, "\n".join(rows)) == parser.parse(
        "nxos", command, output
    )


def test_vrf_neighbor_rows() -> None:
    """A wrapped interface keeps its timers, and bad rows fail on the VRF command."""
    path = Path(__file__).parent / "nxos/show_ip_eigrp_neighbors/002_multiple_vrfs"
    output = (path / "input.txt").read_text().replace("Eth1/2.90", "Ethernet1/2.9010\n")
    cmd = "show ip eigrp neighbors vrf all"
    result = Muninn().parse("nxos", cmd, output)
    peer = result["processes"]["100"]["vrfs"]["default"]["neighbors"]["10.13.90.1"]
    assert peer["interface"] == "Ethernet1/2.9010" and peer["hold_time"] == 13
    full = output.replace("9010\n       13", "901013")
    assert full != output and Muninn().parse("nxos", cmd, full) == result
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse("nxos", cmd, output + "\nbad row")


def test_bfd_blank_type() -> None:
    """A BSID stays in its own column when the type is missing."""
    output = _capture("show_bfd_ipv4_neighbors").replace("SH       N/A", "         453")
    output = output.replace("1090519053/", "-/").replace("6000(3)", "never(-)")
    result = Muninn().parse("nxos", "show bfd ipv4 neighbors", output)
    peer = result["neighbors"]["10.10.12.2"]["Ethernet1/35"]
    assert peer["bsid"] == "453" and "session_type" not in peer
    assert peer["holddown"] == "never" and "holddown_multiplier" not in peer
    assert "local_discriminator" not in peer
    legacy = "nx#show bfd neighbors\n" + output.replace("P1#", "extra console text")
    assert Muninn().parse("nxos", "show bfd neighbors", legacy) == result


def test_wrapped_bfd_addresses() -> None:
    """The two addresses and session data may each occupy a line."""
    output = _capture("show_bfd_ipv6_neighbors").replace(
        "fe80::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\n"
    )
    result = Muninn().parse(
        "nxos", "show bfd ipv6 neighbors", output.replace(" SH ", " ")
    )
    peer = result["neighbors"]["fe80::2"]["Ethernet1/34"]
    assert "session_type" not in peer and peer["our_address"].endswith(":ffff")


def test_bgp_attribute_rows() -> None:
    """Keep wrapped next hops and peers and reject duplicate originators."""
    output = _capture("show_bgp_ipv4_unicast_192.168.11.11_32")
    output = output.replace(" (metric", "\n      (metric").replace(
        "192.168.30.2", "192.168.30.2 192.168.30.3"
    )
    cmd = "show bgp ipv4 unicast 192.168.11.11/32"
    result = Muninn().parse("nxos", cmd, output)
    family = result["vrfs"]["default"]["address_families"]["IPv4 Unicast"]
    path = family["prefixes"]["192.168.11.11/32"]["paths"]["1"]
    assert path["next_hop"] == "192.168.1.0"
    assert path["advertised_to"] == ["192.168.30.2", "192.168.30.3"]
    line = "Originator: 192.168.1.0 Cluster list: -"
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse(
            "nxos", cmd, output.replace("Originator:", line + "\nOriginator:")
        )


def test_bgp_placeholders() -> None:
    """Missing version and VNI do not hide an EVPN prefix."""
    output = (
        _capture("show_bgp_l2vpn_evpn_route-type_5")
        .replace("version 349", "version -")
        .replace("L3VNI 501004", "L3VNI N/A")
    )
    result = Muninn().parse("nxos", "show bgp l2vpn evpn route-type 5", output)
    family = result["vrfs"]["default"]["address_families"]["L2VPN EVPN"]
    rd = family["route_distinguishers"]["1004:4"]
    assert "l3vni" not in rd and "version" not in next(iter(rd["prefixes"].values()))


def test_bgp_network_wrap() -> None:
    """An absent next hop must not consume the next network."""
    directory = "show_bgp_ipv4_unicast_path-attribute_unknown"
    output = (
        _capture(directory)
        .replace("20.1.1.1", "", 1)
        .replace("2.2.2.3/32", "192.168.101.101/32\n")
    )
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert result["networks"] == {"2.2.2.2/32": [], "192.168.101.101/32": ["20.1.1.1"]}


def test_summary_fields() -> None:
    """Session boundaries survive missing timestamps and descriptions retain spaces."""
    output = (
        _capture("show_candidate_summary")
        .split("\n", 1)[1]
        .replace("Description           :", "Description           : edge  switch")
    )
    sessions = Muninn().parse("nxos", "show candidate summary", output)["sessions"]
    assert "created_timestamp" not in sessions["session-43"]
    assert sessions["session-35"]["commit_description"] == "edge  switch"
    output = (
        _capture("show_checkpoint_summary")
        .replace("26,154", "--")
        .replace("Feature Manager", "Feature  Manager")
    )
    result = Muninn().parse("nxos", "show checkpoint summary", output)
    checkpoint = result["checkpoints"]["system-fm-bfd"]
    assert (
        "size_bytes" not in checkpoint
        and "Feature  Manager" in checkpoint["description"]
    )


def test_blank_binding_cells() -> None:
    """Blank lease, interface, and EVPN cells stay separate."""
    directory = (
        "show_ip_dhcp_snooping_binding_interface_Ethernet1_15_1_vlan_1001_dynamic_evpn"
    )
    output = (
        _capture(directory).replace("1921", "    ").replace("Ethernet1/15/1", " " * 14)
    )
    output = output.replace("YES       NONE", "          Paused", 1).replace(
        "YES       NONE", "YES"
    )
    result = Muninn().parse(
        "nxos", "show ip dhcp snooping binding dynamic evpn", output
    )
    clients = result["bindings"]["1001"]
    assert clients["00:10:01:01:02:01"]["100.10.1.104"] == {
        "type": "dhcp-snoop",
        "freeze": "Paused",
    }
    assert clients["00:10:01:01:02:02"]["100.10.1.108"] == {
        "type": "dhcp-snoop",
        "anchor": "YES",
    }


def test_ipsg_columns() -> None:
    """Labels and partial installation can be missing independently."""
    output = (
        _capture("show_forwarding_route_ipsg_vrf_all")
        .replace("1001               Yes", "                   Pending")
        .replace("2000               No", "2000")
    )
    result = Muninn().parse("nxos", "show forwarding route ipsg vrf all", output)
    routes = result["slots"]["1"]["vrfs"]["vxlan-3001"]["tables"]["base"]
    assert routes["100.10.1.30/32"]["next_hops"]["100.10.1.30"] == {
        "interface": "Port-channel11",
        "partial_install": "Pending",
    }
    assert routes["100.10.1.33/32"]["next_hops"]["100.10.1.33"] == {
        "interface": "Port-channel11",
        "labels": 2000,
    }


def test_relay_columns() -> None:
    """Blank message and server counters preserve the following counts."""
    directory = "show_ip_dhcp_relay_statistics_interface_vlan_1001"
    output = _capture(directory).replace("16", "  ", 1).replace("356", "   ")
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert result["message_types"]["Discover"] == {"tx": 16, "drops": 0}
    assert result["servers"]["192.0.2.42"] == {"response": 338}
    directory = "show_ipv6_dhcp_relay_statistics_interface_vlan_1001"
    output = (
        _capture(directory)
        .replace("42               ---", "42                  ")
        .replace("---               130", "Eth1/2            130")
    )
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert result["servers"]["192:0:2::42"]["destination_interface"] == "Ethernet1/2"


def test_diagnostic_placeholders() -> None:
    """Preserve a test despite a blank interval or result."""
    directory = "show_diagnostic_content_module_2"
    output = (
        _capture(directory)
        .replace("ASICRegisterCheck", "ASICRegisterCheck\n")
        .replace("00:01:00", "")
    )
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert result["modules"]["2"]["tests"]["1"] == {
        "name": "ASICRegisterCheck",
        "attributes": "***N******A",
    }
    directory = "show_diagnostic_result_module_2_test_11_detail"
    output = _capture(directory).replace("PortLoopback: U", "PortLoopback: -")
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert "result" not in result["modules"]["2"]["tests"]["11"]


def test_blank_mac_age() -> None:
    """Keep the port when age is blank."""
    directory = "show_mac_address-table_local_vni_2001001"
    output = _capture(directory).replace("dynamic  0", "dynamic   ")
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert "age" not in result["mac_table"]["1001"]["0000.01ff.9191"]["Ethernet1/11"]


@pytest.mark.parametrize(
    ("directory", "column"),
    [
        ("show_bfd_ipv4_neighbors", "SH       N/A"),
        ("show_bfd_ipv6_neighbors", "SH"),
        ("show_bgp_l2vpn_evpn_route-type_5", "version 349"),
        ("show_bgp_l2vpn_evpn_route-type_5", "(L3VNI"),
        ("show_bgp_l2vpn_evpn_route-type_5", "99.99.99.99:10:"),
        ("show_ip_dhcp_snooping_binding_vlan_1001_static_evpn", "1)"),
        ("show_ip_dhcp_snooping_binding_vlan_1001_static", "port-channel11"),
        ("show_forwarding_route_ipsg_vrf_all", "1001               Yes"),
        ("show_forwarding_route_ipsg_vrf_all", "Ethernet1/15/1"),
        (
            "show_ipv6_dhcp_relay_statistics_interface_vlan_1001",
            "---                  ---",
        ),
        ("show_ipv6_eigrp_topology", "1 successors"),
        ("show_mac_address-table_local_vni_2001001", "Eth1/11"),
    ],
)
def test_wrapped_fields(directory: str, column: str) -> None:
    """A wrapped row with a prompt and CRLF keeps its fields."""
    output = _capture(directory).rstrip().removesuffix("P1#")
    assert column in output
    output = output.replace(column, "\n    " + column, 1)
    cmd = directory.replace("_", " ")
    result = Muninn().parse("nxos", cmd, output.replace("\n", "\r\n") + "\r\nnx#")
    assert result == Muninn().parse("nxos", cmd, _capture(directory))


def test_ipsg_missing_values() -> None:
    """A missing limit and attachment leave the prefix and next hop intact."""
    directory = "show_forwarding_route_ipsg_max-display-count_5_module_1_vrf_all"
    output = (
        _capture(directory).replace("upto 5", "upto --").replace("port-channel11", "-")
    )
    result = Muninn().parse("nxos", directory.replace("_", " "), output)
    assert "max_display_count" not in result
    routes = result["vrfs"]["vxlan-3001"]["tables"]["base"]
    assert routes["100.10.1.30/32"]["next_hops"] == {"100.10.1.30": {}}


@pytest.mark.parametrize(
    ("family", "neighbor"), [("ipv4", "10.10.12.2"), ("ipv6", "2001:db8:12::2")]
)
def test_bfd_missing_cells(family: str, neighbor: str) -> None:
    """Blank timer and state columns cannot shift the interface or VRF."""
    output = _capture(f"show_bfd_{family}_neighbors").replace("6000(3)", " " * 7, 1)
    output = output.replace("Up", "  ", 1).replace("Up", "Draining", 1)
    result = Muninn().parse("nxos", f"show bfd {family} neighbors", output)
    peer = result["neighbors"][neighbor]["Ethernet1/35"]
    assert "rh_rs" not in peer and "holddown" not in peer
    assert peer["vrf"] == "default" and peer["state"] == "Draining"
