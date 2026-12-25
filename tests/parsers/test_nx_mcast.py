"""Exercise NX-OS multicast edge cases using edits to captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_NXOS = Path(__file__).parent / "nxos"


def _capture(case: str) -> str:
    return (_NXOS / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "command"),
    [
        ("show_ip_igmp_groups_vrf_all/001_static", "show ip igmp groups"),
        ("show_ip_igmp_snooping_groups/001_ports", "show ip igmp snooping groups"),
        ("show_ip_pim_neighbor_vrf_all/001_neighbors", "show ip pim neighbor vrf all"),
        ("show_ipv6_mroute/001_bridge", "show ipv6 mroute"),
        ("show_ip_mroute_summary_vrf_all/001_multiple", "show ip mroute summary"),
        ("show_ipv6_mld_interface_vrf_all/002_errors", "show ipv6 mld interface"),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, command: str) -> None:
    """Reject a bad row even when the table already contains valid data."""
    text = _capture(case) + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("nxos", command, text)


def test_duplicate_source(runtime: Muninn) -> None:
    """A second copy of a route cannot replace the first one."""
    text = _capture("show_ip_mroute_vrf_all/003_static")
    with pytest.raises(ParseError, match="Duplicate 1.2.3.4/32"):
        runtime.parse(
            "nxos", "show ip mroute vrf all", text + "\n" + text.split("\n", 1)[1]
        )


def test_msdp_down(runtime: Muninn) -> None:
    """Keep dotted AS numbers, an unfamiliar state, and a meaningful timer."""
    text = _capture("show_ip_msdp_summary_vrf_all/002_peers")
    text = text.replace("64513", "1.101").replace("Established", "Down")
    text = text.replace("0.487184  4195", "never     -")
    data = runtime.parse("nxos", "show ip msdp summary", text)
    peer = data["vrfs"]["default"]["peers"]["10.1.2.3"]
    assert peer["peer_asn"] == "1.101"
    assert peer["connection_state"] == "Down"
    assert peer["last_message_received"] == "never"
    assert "sg_received" not in peer


def test_partial_peer(runtime: Muninn) -> None:
    """An idle peer can lack timers, policy, and traffic blocks."""
    text = _capture("show_ip_msdp_peer_vrf_all/001_sessions")
    text = text.split("Uptime(Downtime)")[0].replace("Established", "Idle")
    data = runtime.parse("nxos", "show ip msdp peer vrf all", text)
    peer = data["vrfs"]["default"]["peers"]["10.4.1.1"]
    assert peer["connection_status"] == "Idle"
    assert "statistics" not in peer


def test_down_interface(runtime: Muninn) -> None:
    """Keep the status of a PIM interface with a down link."""
    text = _capture("show_ipv6_pim_interface_vrf_all/001_policies")
    text = text.split("Ethernet2/5,")[0].replace("link-up", "link-down")
    data = runtime.parse("nxos", "show ipv6 pim interface vrf all", text)
    assert data["vrfs"]["default"]["interfaces"]["Ethernet2/1"]["link_status"] == "down"


def test_prompt_boundaries(runtime: Muninn) -> None:
    """Only remove prompts at the edges of the reply."""
    command = "show ip pim rp"
    text = _capture("show_ip_pim_rp/001_local")
    wrapped = f"leaf-1# {command}\n{text}\nleaf-1#\n".replace("\n", "\r\n")
    assert runtime.parse("nxos", command, wrapped) == runtime.parse(
        "nxos", command, text
    )
    with pytest.raises(ParseError, match="leaf-1#"):
        runtime.parse("nxos", command, text.replace("BSR disabled", "leaf-1#"))


@pytest.mark.parametrize("separator", ["", "\n                     "])
def test_pim_columns(runtime: Muninn, separator: str) -> None:
    """Keep a full or wrapped name and distinguish blank DR and border cells."""
    text = _capture("show_ip_pim_interface_brief_vrf_all/001_subinterfaces")
    name = "Ethernet101/101.12345"
    text = text.replace("Ethernet1/1.10       ", name + separator)
    text = text.replace("192.0.2.2", " " * 9).replace("0         no", "0")
    data = runtime.parse("nxos", "show ip pim interface brief vrf all", text)
    items = data["vrfs"]["default"]["interfaces"]
    assert items[name]["ip_address"] == "192.0.2.3"
    assert items["Vlan100"] == {"ip_address": "192.0.2.1", "neighbor_count": 0}


def test_blank_peer_columns(runtime: Muninn) -> None:
    """Keep values on the far side of empty timer and BFD columns."""
    text = _capture("show_ip_msdp_summary_vrf_all/002_peers").replace(
        "0.487184", " " * 8
    )
    text = text.replace("Established", "Idle (Admin)")
    data = runtime.parse("nxos", "show ip msdp summary", text)
    peer = data["vrfs"]["default"]["peers"]["10.1.2.3"]
    assert peer["connection_state"] == "Idle (Admin)"
    assert peer["uptime_downtime"] == "1w4d"
    assert "last_message_received" not in peer and peer["sg_received"] == 4195
    text = _capture("show_ip_pim_neighbor_vrf_all/001_neighbors").replace("n/a", "   ")
    data = runtime.parse("nxos", "show ip pim neighbor vrf all", text)
    neighbor = data["vrfs"]["red"]["neighbors"]["Ethernet1/1.20"]["192.0.2.3"]
    assert "bfd_state" not in neighbor and neighbor["ecmp_redirect_capable"] == "no"


def test_membership_continuations(runtime: Muninn) -> None:
    """Distinguish wrapped group addresses from source headings."""
    text = _capture("show_ipv6_mld_groups_vrf_MCAST_VRF_A/001_dynamic")
    group = "ff04:1234:1234:1234:1234:1234:abcd:1"
    text = text.replace("ff04:230:11:1::1   D", group + "\n                   D")
    text = text.replace("fe80::10:22:1:10", "")
    data = runtime.parse("nxos", "show ipv6 mld groups vrf MCAST_VRF_A", text)
    item = data["vrfs"]["MCAST_VRF_A"]["groups"][group]["interfaces"]["Vlan20"]
    assert "last_reporter" not in item and item["expires"] == "00:03:50"
    text = _capture("show_ipv6_mld_groups_vrf_all/001_static")
    text = text.replace(
        "  Uptime/Expires: 00:26:05/never, Last Reporter: 2001:db8:8404:907f::1", ""
    )
    data = runtime.parse("nxos", "show ipv6 mld groups vrf all", text)
    members = data["vrfs"]["default"]["groups"]["fffe::2"]["sources"]["*"]
    assert members["Ethernet2/1"] == {"type": "Static"}


def test_snooping_ports(runtime: Muninn) -> None:
    """A wrapped port list remains attached to its group even with a blank version."""
    text = _capture("show_ip_igmp_snooping_groups/001_ports")
    text = text.replace(
        "-    R     Eth1/29 Vlan13",
        "     R     Eth1/29\n                                    Vlan13",
    )
    data = runtime.parse("nxos", "show ip igmp snooping groups", text)
    assert data["vlans"]["13"]["groups"]["*/*"] == {
        "type": "R",
        "ports": ["Ethernet1/29", "Vlan13"],
    }
    with pytest.raises(ParseError, match="bad legend"):
        runtime.parse(
            "nxos",
            "show ip igmp snooping groups",
            text + "\nType: S - Static, bad legend",
        )


def test_version_and_error_pairs(runtime: Muninn) -> None:
    """Keep each value under the printed version or error category."""
    text = _capture("show_ipv6_mld_interface_vrf_all/002_errors")
    text = text.replace("v1: 0, v2: 0", "v1: 3, v2: 8")
    data = runtime.parse("nxos", "show ipv6 mld interface vrf all", text)
    item = data["vrfs"]["default"]["interfaces"]["Ethernet1/1.10"]
    key = "General Queries received with invalid destination address"
    assert item["statistics"]["errors"][key] == {"v1": 3, "v2": 8}
    text = _capture("show_ipv6_pim_interface_vrf_all/001_policies")
    text = text.replace("DF subtypes: 0/0", "DF subtypes: -/9")
    data = runtime.parse("nxos", "show ipv6 pim interface vrf all", text)
    item = data["vrfs"]["default"]["interfaces"]["Ethernet2/1"]
    assert item["statistics"]["errors"]["Invalid packet types/DF subtypes"] == {
        "DF subtypes": 9
    }


@pytest.mark.parametrize(
    ("case", "before", "after", "path"),
    [
        (
            "show_ip_igmp_interface_vrf_all/001_statistics",
            "Membership count: 4",
            "Membership count: -",
            "vrfs default interfaces Ethernet2/1 membership_count",
        ),
        (
            "show_ip_igmp_snooping/002_omf",
            "Number of groups: 0",
            "Number of groups: --",
            "vlans 1 group_count",
        ),
        (
            "show_ip_igmp_snooping_groups_vlan_100_detail/001_members",
            "[1 GQ",
            "[- GQ",
            "vlans 100 groups 239.1.0.1 igmpv1_v2_member_ports Ethernet1/31 gq_missed",
        ),
        (
            "show_ip_mroute_detail/001_flow",
            "3122/159222",
            "N/A/159222",
            "vrfs default routes 224.1.24.0/32 192.205.38.2/32 packets",
        ),
        (
            "show_ip_mroute_summary_vrf_all/001_multiple",
            "27.200  bps",
            "-",
            "vrfs default groups 225.0.0.1/32 sources 100.100.100.5 bit_rate_bps",
        ),
        (
            "show_ipv6_mroute/001_bridge",
            "count: 2",
            "count: --",
            "vrfs default routes ff1e:1111::1:0/128 2001::222:1:1:1234/128 "
            "outgoing_interface_count",
        ),
        (
            "show_ip_msdp_peer_vrf_all/001_sessions",
            "SAs: 0/0",
            "SAs: N/A/0",
            "vrfs default peers 10.4.1.1 statistics sas_in",
        ),
        (
            "show_ip_pim_rp/001_local",
            "(0)",
            "(-)",
            "vrfs default rps 22.22.22.22 rp_value",
        ),
    ],
)
def test_absent_counter(
    runtime: Muninn, case: str, before: str, after: str, path: str
) -> None:
    """Replacing one number removes only that field."""
    command = case.split("/")[0].replace("_", " ")
    text = _capture(case)
    data = runtime.parse("nxos", command, text)
    edited = runtime.parse("nxos", command, text.replace(before, after, 1))
    *parents, field = path.split()
    item = data
    for name in parents:
        item = item[name]
    del item[field]
    assert edited == data


def test_optional_route_fields(runtime: Muninn) -> None:
    """Do not require incoming flags or keep placeholder protocols."""
    text = _capture("show_ip_mroute_detail/001_flow").replace(", internal", "")
    text = text.replace(
        "Ethernet1/39, uptime: 13:03:24, nbm", "Ethernet1/39, uptime: 13:03:24, -"
    )
    data = runtime.parse("nxos", "show ip mroute detail", text)
    route = data["vrfs"]["default"]["routes"]["224.1.24.0/32"]["192.205.38.2/32"]
    assert "incoming_interface_flags" not in route
    assert route["outgoing_interfaces"]["Ethernet1/39"] == {"uptime": "13:03:24"}


def test_local_report_column(runtime: Muninn) -> None:
    """Preserve an interface with an empty last-reported cell."""
    text = _capture("show_ip_igmp_local-groups_vrf_all/001_sources").replace(
        "00:00:13", ""
    )
    data = runtime.parse("nxos", "show ip igmp local-groups vrf all", text)
    entries = data["vrfs"]["default"]["groups"]["239.1.1.1"]["*"]
    assert entries["Ethernet2/1"] == {"type": "Local"}


def test_counter_headings(runtime: Muninn) -> None:
    """A second vPC counter heading cannot reuse an existing section."""
    text = _capture("show_ip_igmp_interface_vrf_all/001_statistics")
    heading = "Interface vPC CFS statistics:"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "nxos",
            "show ip igmp interface vrf all",
            text.replace(heading, heading + "\n" + heading, 1),
        )


def test_snooping_sections(runtime: Muninn) -> None:
    """Keep real querier addresses and stop the active port list at the next field."""
    text = _capture("show_ip_igmp_snooping/002_omf")
    data = runtime.parse(
        "nxos", "show ip igmp snooping", text.replace("XXX.XXX.XXX.XXX", "10.1.2.3", 1)
    )
    vlan = data["vlans"]["2141"]
    assert (
        vlan["querier_address"] == "10.1.2.3" and "switch_querier_address" not in vlan
    )
    text = text.replace("  Report Flooding: Disabled\n", "")
    with pytest.raises(ParseError, match="Eth1/5"):
        runtime.parse(
            "nxos", "show ip igmp snooping", text.replace("n/a", "n/a\n    Eth1/5", 1)
        )
