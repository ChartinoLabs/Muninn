"""IOS-XE IPv6 multicast variations derived from the CLI captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(directory: str) -> str:
    folder = Path(__file__).parent / "iosxe" / directory
    return next(folder.glob("001_*/input.txt")).read_text().rstrip()


@pytest.mark.parametrize(
    "directory",
    [
        "show_ipv6_mfib_interface",
        "show_ipv6_mfib_count",
        "show_ipv6_mld_groups_summary",
        "show_ipv6_mld_snooping_vlan_100",
        "show_ipv6_mld_ssm-map",
        "show_ipv6_mrib_route",
        "show_ipv6_pim_mdt_send",
        "show_ipv6_pim_mdt_receive",
        "show_ipv6_pim_neighbor_detail",
    ],
)
def test_unreadable_row(runtime: Muninn, directory: str) -> None:
    """A damaged row after valid output must be identified."""
    raw = _capture(directory) + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", directory.replace("_", " "), raw)


def test_down_interface(runtime: Muninn) -> None:
    """A down interface can have only one CEF state."""
    raw = _capture("show_ipv6_mfib_interface").replace("up     [yes", "down   [N/A")
    data = runtime.parse("iosxe", "show ipv6 mfib interface", raw)
    tunnel = data["address_families"]["IPv6"]["interfaces"]["Tunnel0"]
    assert tunnel == {"status": "down", "cef_output_available": "no"}


def test_duplicate_next_hop(runtime: Muninn) -> None:
    """Only distinct LISP next hops may repeat an interface."""
    raw = _capture("show_ipv6_mrib_route").replace("100.22.22.22", "100.88.88.88")
    with pytest.raises(ParseError, match="Duplicate.*100.88.88.88"):
        runtime.parse("iosxe", "show ipv6 mrib vrf red route FF05:1:1::1", raw)


def test_source_only_counts(runtime: Muninn) -> None:
    """Keep the remaining counters when a rate or RP-tree is absent."""
    raw = _capture("show_ipv6_mfib_group_source_count")
    raw = raw.split("  RP-tree,")[0] + raw[raw.index("  Source:") :]
    command = "show ipv6 mfib FF03::1:1:1 10::1:1:200 count"
    raw = raw.replace("1.00", "not set")
    data = runtime.parse("iosxe", command, raw.replace("5/0/80", "5/N/A/80"))
    assert "average_sources_per_group" not in data["vrfs"]["Default"]
    group = data["vrfs"]["Default"]["groups"]["FF03::1:1:1"]
    assert "rp_tree" not in group
    hardware = group["sources"]["10::1:1:200"]["hardware"]
    assert "packets_per_second" not in hardware
    assert hardware["average_packet_size"] == 80
    with pytest.raises(ParseError, match="unexpected row"):
        runtime.parse("iosxe", command, raw + "\nunexpected row")


@pytest.mark.parametrize(
    "command", ["show ipv6 mfib active", "show ipv6 mfib FF03::1:1:1 active"]
)
def test_no_active_sources(runtime: Muninn, command: str) -> None:
    """The captured Active and GroupActive replies contain only headings."""
    raw = _capture("show_ipv6_mfib_group_active")
    assert runtime.parse("iosxe", command, raw)["minimum_rate_kbps"] == 4
    headings = raw.split("(", 1)[0]
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"R1# {command}\n{headings}R1#")
    if command == "show ipv6 mfib active":
        headings = command + "\n\n" + headings
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, headings)


def test_orphan_source(runtime: Muninn) -> None:
    """Source-specific ports require a preceding group in this table."""
    raw = _capture("show_ipv6_mld_snooping_address_vlan_100_group_ff33")
    raw = "\n".join(line for line in raw.splitlines() if "FF33" not in line)
    with pytest.raises(ParseError, match="/101:1:1::11"):
        runtime.parse("iosxe", "show ipv6 mld snooping address vlan 100 FF33::2:1", raw)


def test_sparse_mrib_paths(runtime: Muninn) -> None:
    """An empty direct path is distinct from next hops on the same interface."""
    raw = _capture("show_ipv6_mrib_route").replace("nbr: 2001:192:168:1::10", "nbr:")
    raw = raw.replace("100.33.33.33", "-").replace("100.22.22.22", "2001::22")
    raw = raw.replace("F\tNext-hop: -", "Next-hop: -").replace("A F", "Idle+")
    cmd = "show ipv6 mrib route"
    route = runtime.parse("iosxe", cmd, raw)["groups"]["FF05:1:1::1"][
        "2001:192:168:1::10"
    ]
    assert "rpf_neighbor" not in route
    assert route["interfaces"]["Vlan2001"]["flags"] == ["Idle+"]
    assert "2001::22" in route["interfaces"]["LISP0.1"]["next_hops"]
    with pytest.raises(ParseError, match="Duplicate.*LISP0.1"):
        runtime.parse("iosxe", cmd, raw + "\n  LISP0.1 Flags:")


def test_mfib_count_legends(runtime: Muninn) -> None:
    """Only the actual counter legends can precede the first group."""
    raw = _capture("show_ipv6_mfib_count")
    cmd = "show ipv6 mfib count"
    with pytest.raises(ParseError, match="Other counts: damaged"):
        runtime.parse(
            "iosxe", cmd, raw.replace("Other counts:", "Other counts: damaged")
        )
    empty = raw.split("Group:")[0].replace(
        "54 routes, 7 groups, 0.14", "0 routes, 0 groups, not set"
    )
    assert runtime.parse("iosxe", cmd, empty) == {
        "routes": 0,
        "group_count": 0,
        "groups": {},
    }


def test_missing_rate_threshold(runtime: Muninn) -> None:
    """Source rates survive a placeholder in the threshold."""
    raw = _capture("show_ipv6_mfib_group_active").replace("4 kbps", "N/A kbps")
    raw = raw.replace("100 kbps", "not set kbps")
    data = runtime.parse("iosxe", "show ipv6 mfib active", raw)
    assert "rate_kbps" not in data["vrfs"]["Default"]["FF03::1:1:1"]["2001:DB8::1"]
    assert "minimum_rate_kbps" not in data
    assert data["vrfs"]["Default"]["FF03::1:1:1"]["2001:DB8::2"]["rate_kbps"] == 50


@pytest.mark.parametrize("gap", ["", "\n" + " " * 27])
def test_sparse_interface_table(runtime: Muninn, gap: str) -> None:
    """Keep wrapped, full-width and down interfaces under each family."""
    raw = _capture("show_ipv6_mfib_interface")
    name = "HundredGigabitEthernet1/0/1"
    body = raw.replace("TenGigabitEthernet0/1/0    ", name + gap)
    body = body.replace("up     [yes       ,no       ]", "down", 1)
    body = body.replace(
        "up     [yes       ,no       ]", "       [yes       ,no       ]"
    )
    data = runtime.parse(
        "iosxe", "show ipv6 mfib interface", body + "\n" + raw.replace("IPv6", "IPv4")
    )
    families = data["address_families"]
    ports = families["IPv6"]["interfaces"]
    assert ports[name]["status"] == "up"
    assert ports["Tunnel0"] == {"status": "down"}
    assert ports["Tunnel2"] == {
        "cef_output_configured": "yes",
        "cef_output_available": "no",
    }
    assert families["IPv4"]["interfaces"]["Tunnel0"]["status"] == "up"


def test_snooping_source_overflow(runtime: Muninn) -> None:
    """Long sources can push the type right while the port column stays put."""
    raw = _capture("show_ipv6_mld_snooping_address_vlan_100_group_ff33")
    source = "2001:123:456:789:123:456:789:1234"
    row = ("/" + source + "M").ljust(47) + "Gi1/0/1,\n" + " " * 59 + "Gi1/0/2"
    raw = raw.split("/101:")[0] + row
    data = runtime.parse(
        "iosxe", "show ipv6 mld snooping address vlan 100 FF33::2:1", raw
    )
    entry = data["vlans"]["100"]["FF33::2:1"]["sources"][source]
    assert entry == {
        "type": "M",
        "ports": ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2"],
    }


def test_member_ports(runtime: Muninn) -> None:
    """Member lists can wrap after commas or be empty."""
    raw = _capture("show_ipv6_mld_snooping_address_vlan_11_group_summary")
    cmd = "show ipv6 mld snooping address vlan 11 FF13::1 summary"
    data = runtime.parse(
        "iosxe",
        cmd,
        raw.replace("Po92", "Po92,\n                                 Po93"),
    )
    assert data["vlans"]["11"]["FF13::1"]["member_ports"] == [
        "Port-channel92",
        "Port-channel93",
    ]
    blank = raw.split("\n", 1)[1].replace("Po92", "")
    assert runtime.parse("iosxe", cmd, blank)["vlans"]["11"]["FF13::1"] == {
        "host_type": "v1"
    }


def test_pim_neighbor_columns(runtime: Muninn) -> None:
    """An absent priority must leave all capabilities and the DR flag intact."""
    raw = _capture("show_ipv6_pim_neighbor_detail")
    raw = raw.replace("24 and", "not set and").replace("B G  DR 1", "B G  DR")
    raw = raw.replace("Port-channel1.100  ", "TwentyFiveGigE1/0/1")
    addr = "FE80:1000:1000:1000:1000:1000:1000:1000"
    raw = raw.replace(
        "FE80::21A:30FF:FE47:6EC0   Port", addr + "\n" + " " * 27 + "Port"
    )
    data = runtime.parse("iosxe", "show ipv6 pim neighbor detail", raw)
    assert data["address_list_hello_option_types"] == [65001]
    peers = data["neighbors"]
    assert peers["TwentyFiveGigE1/0/1"]["FE80::21A:30FF:FE47:6EC0"]["uptime"] == "3w3d"
    assert peers["Port-channel1.101"][addr]["additional_addresses"] == ["2001:1::1:1"]
    dr = peers["GigabitEthernet0/2/3.100"]["FE80::2D7:8FFF:FECB:8602"]
    assert dr["capabilities"] == ["B", "G"] and dr["is_dr"]
    assert "dr_priority" not in dr


def test_mdt_columns(runtime: Muninn) -> None:
    """A lone number belongs to the column where it appears."""
    raw = _capture("show_ipv6_pim_mdt_send")
    raw = raw.replace("239.192.20.41", " " * 13).replace(
        "239.192.20.40        1", "239.192.20.40"
    )
    raw = raw.replace("239.192.20.39        1", "239.192.20.39        not set")
    groups = runtime.parse("iosxe", "show ipv6 pim mdt send", raw)["vrfs"]["vrf1"]
    assert "ref_count" not in groups["FF8E::2"]["2001::2"]
    assert groups["FF8E::"]["2001::2"] == {"ref_count": 1}
    assert groups["FF8E::1"]["2001::2"] == {"mdt_group": "239.192.20.40"}
    with pytest.raises(ParseError, match="damaged"):
        runtime.parse(
            "iosxe", "show ipv6 pim mdt send", raw.replace("239.192.20.40", "damaged")
        )


def test_unset_timers_and_counts(runtime: Muninn) -> None:
    """Two-word placeholders leave the other timer and flags intact."""
    raw = _capture("show_ipv6_pim_mdt_receive").replace("00:12:56/", "not set/")
    data = runtime.parse("iosxe", "show ipv6 pim mdt receive", raw)
    assert data["vrfs"]["vrf1"]["239.192.20.32"]["2.2.2.2"] == {"expires": "00:02:05"}
    raw = _capture("show_ipv6_mroute_vrf_vrf2_summary").replace(
        "count: 1", "count: not set"
    )
    data = runtime.parse("iosxe", "show ipv6 mroute vrf vrf2 summary", raw)
    route = data["groups"]["FF08:4000::1"]["sources"]["*"]
    assert "oif_count" not in route and route["flags"] == "SCJ"
