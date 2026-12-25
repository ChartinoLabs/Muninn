"""Check NX-OS routing variants and reject partial table results."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    return next(
        (Path(__file__).parent / "nxos" / command).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show_bfd_neighbor_detail",
        "show_isis",
        "show_isis_adjacency",
        "show_isis_database_detail",
        "show_isis_interface",
        "show_isis_hostname_detail_vrf_all",
        "show_ip_eigrp_neighbors_detail_vrf_all",
        "show_ip_eigrp_topology",
        "show_ip_arp_detail",
        "show_ip_arp_statistics",
        "show_ip_static-route",
        "show_ipv6_static-route",
        "show_ip_route_summary",
        "show_ip_adjacency",
        "show_forwarding_adjacency",
        "show_forwarding_ipv4_route",
    ],
)
def test_bad_row(command: str) -> None:
    """Surface unreadable data even after valid entries."""
    output = _capture(command).rstrip().removesuffix("R3_nx#")
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse("nxos", command.replace("_", " "), output + "\nbad row")


def test_down_session() -> None:
    """Parse a down session with no last packet and an unavailable hold timer."""
    output = _capture("show_bfd_neighbor_detail").split("Last packet:")[0]
    output = output.replace("1271180418(3)", "N/A(3)").replace("Up", "Down")
    output = output.replace("0/2185/879", "-/2185/--").replace(
        "1090519041/1090519041", "1090519041/-"
    )
    result = Muninn().parse("nxos", "show bfd neighbor detail", output)
    peer = result["vrfs"]["default"]["neighbors"]["21.1.1.2"]["Ethernet1/17/1"]
    assert peer["rx"] == {"count": 2703, "max_ms": 2185, "last_ms": 129901}
    assert "remote_discriminator" not in peer
    assert peer["session_state"] == "Down"
    assert peer["downtime"] == "0 days 0 hrs 2 mins 11 secs"
    assert "holddown" not in peer and "last_packet" not in peer


def test_duplicate_adjacency() -> None:
    """Keep the level dimension and reject a repeated adjacency on the same circuit."""
    output = _capture("show_isis_adjacency").rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse(
            "nxos",
            "show isis adjacency vrf all",
            output + "\n" + output.splitlines()[-1],
        )


def test_dotted_as() -> None:
    """Keep dotted AS numbers and unfamiliar states."""
    output = (
        _capture("show_ip_eigrp_topology")
        .replace("AS(1)", "AS(1.101)")
        .replace("P 10.", "Q 10.")
        .replace("1 successors", "-- successors")
    )
    result = Muninn().parse("nxos", "show ip eigrp topology vrf default", output)
    routes = result["processes"]["1.101"]["vrfs"]["default"]["routes"]
    assert "successors" not in routes["10.1.1.0/24"]
    assert routes["10.1.1.0/24"]["state"] == "Q"


def test_vrf_identity() -> None:
    """Keep the same ARP address on the same interface in different VRFs."""
    output = _capture("show_ip_arp_detail").split("146.118.1.93")[0]
    output = output.replace("port-channel222", "")
    result = Muninn().parse(
        "nxos", "show ip arp detail", output + output.replace("default", "other")
    )
    for name in ("default", "other"):
        arp = result["vrfs"][name]["interfaces"]["Vlan701"]
        assert "physical_interface" not in arp["146.118.1.92"]
        assert arp["146.118.1.91"]["state"] == "INCOMPLETE"


def test_missing_isis_timers() -> None:
    """Omit unavailable timers and retain the printed state."""
    output = (
        _capture("show_isis_interface")
        .replace("00:00:05", "--")
        .replace("0.233358", "never")
    )
    result = Muninn().parse("nxos", "show isis interface vrf default", output)
    vrf = result["processes"]["1"]["vrfs"]["default"]
    level = vrf["interfaces"]["Ethernet1/1"]["levels"]["1"]
    assert "next_csnp" not in level and "since" not in level
    assert level["next_iih"] == "never"


def test_released_commands() -> None:
    """Keep existing keys and tolerance of unrelated lines on released commands."""
    output = _capture("show_bfd_neighbor").replace("1271181547", "--") + "\nnoise"
    result = Muninn().parse("nxos", "show bfd neighbors", output)
    assert result == Muninn().parse("nxos", "show bfd neighbor", output)
    peer = result["neighbors"]["22.1.1.2"]["Ethernet1/17/2.5"]
    assert peer["vrf"] == "default" and peer["marker"] == "*"
    assert "holddown" not in result["neighbors"]["21.1.1.2"]["Ethernet1/17/1"]
    arp = _capture("show_ip_arp_detail_vrf_all") + "\nnoise"
    table = Muninn().parse("nxos", "show ip arp detail vrf all", arp)
    assert table["interfaces"]["Vlan240"]["192.168.240.62"]["vrf"] == "VRFTEST"


def test_backup_only() -> None:
    """Keep a backup count in the right column when the left one is empty."""
    output = _capture("show_ip_route_summary").replace("am             : 214", " " * 20)
    output = output.replace("local          : 14", "local          : --")
    vrf = Muninn().parse("nxos", "show ip route summary", output)["vrfs"]["xxx"]
    assert vrf["backup_paths"] == {"ospf-1000": 10}
    assert vrf["best_paths"]["ospf-1000"] == 41 and "local" not in vrf["best_paths"]


def test_wrapped_adjacency() -> None:
    """Read long names, blank SNPA cells, and a compact prompt."""
    output = _capture("show_isis_adjacency").replace("R3_nx# ", "R3_nx#")
    output = output.replace("R2_xr           ", "long-system-id12", 1)
    output = output.replace(
        "R2_xr           fa16.3eff.4abd", "long-neighbor.example\n    fa16.3eff.4abd"
    )
    output = output.replace("fa16.3eff.0c11", " " * 14).replace("UP ", "Draining ")
    result = Muninn().parse(
        "nxos", "show isis adjacency", output.replace("\n", "\r\n") + "\r\nR3_nx#"
    )
    adj = result["processes"]["test"]["vrfs"]["default"]["adjacencies"]
    assert adj["long-system-id12"]["Ethernet1/1.115"]["1"]["snpa"] == "fa16.3eff.4abd"
    assert adj["long-neighbor.example"]["Ethernet1/1.115"]["2"]["state"] == "Draining"
    assert "snpa" not in adj["R1_ios"]["Ethernet1/2.115"]["1"]


def test_blank_cells() -> None:
    """Keep timers and topology fields aligned around unreported values."""
    output = (
        _capture("show_ip_eigrp_neighbors_detail_vrf_all")
        .replace("1    50", "     50")
        .replace("0   16", "0")
    )
    result = Muninn().parse("nxos", "show ip eigrp neighbors detail vrf all", output)
    peer = result["processes"]["100"]["vrfs"]["default"]["neighbors"]["10.13.90.1"][
        "Ethernet1/2.90"
    ]
    assert "sequence_number" not in peer and "srtt_ms" not in peer
    assert peer["rto"] == 50 and peer["queue_count"] == 0

    output = (
        _capture("show_isis_interface")
        .replace("yes      DN", "         DN")
        .replace("0.233358", "")
        .replace("MTU: 1500", "MTU: --")
    )
    result = Muninn().parse("nxos", "show isis interface", output)
    entry = result["processes"]["1"]["vrfs"]["default"]["interfaces"]["Ethernet1/1"]
    level = entry["levels"]["1"]
    assert "mtu" not in entry and "next_iih" not in level
    topology = level["topologies"]["0"]
    assert "ipv4_cfg" not in topology and topology["ipv6_mt"] == "DN"


@pytest.mark.parametrize(
    ("command", "line"),
    [
        ("show_isis", "Process is up and running"),
        ("show_isis", "L1 Next SPF: Inactive"),
        ("show_isis_interface", "Auth check set"),
        ("show_isis_interface", "Level-1 Designated IS: uut1"),
        ("show_isis_database_detail", "NLPID         :  0xCC 0x8E"),
    ],
)
def test_duplicate_details(command: str, line: str) -> None:
    """Detect repeated settings before a later value can overwrite them."""
    output = _capture(command).replace(line, f"{line}\n{line}", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("nxos", command.replace("_", " "), output)


@pytest.mark.parametrize(
    ("command", "old", "new", "absent"),
    [
        ("show_ip_adjacency", "50   arp", "--   arp", "preference"),
        ("show_ip_arp_statistics", "RewritePkt 0,", "RewritePkt -,", "RewritePkt"),
        ("show_ip_static-route", "Ethernet1/2", "-", "Ethernet1/2"),
        (
            "show_ipv6_static-route",
            "interface: Ethernet1/2",
            "interface:",
            "Ethernet1/2",
        ),
        ("show_forwarding_ipv4_route", "Null0", "--", "Null0"),
        ("show_isis_hostname_detail_vrf_all", "oshdci001-DCI", "", "oshdci001-DCI"),
        ("show_isis_database_detail", "1199 ", "-- ", "1199"),
        ("show_isis", "Distance : 115", "Distance : N/A", "distance"),
    ],
)
def test_missing_values(command: str, old: str, new: str, absent: str) -> None:
    """Omit unavailable data while preserving the rest of the table."""
    output = _capture(command)
    assert old in output
    result = Muninn().parse("nxos", command.replace("_", " "), output.replace(old, new))
    assert absent not in str(result) and "'--'" not in str(result)


def test_empty_adjacency_mac_with_flag() -> None:
    """Keep the source and trailing flag when the MAC is blank."""
    output = _capture("show_ip_adjacency").replace("002a.6a11.62c1", " " * 14)
    result = Muninn().parse("nxos", "show ip adjacency", output)
    peer = result["vrfs"]["default"]["adjacencies"]["10.110.100.142"]["Vlan1800"]
    assert peer == {"preference": 50, "source": "arp", "flags": "G"}


def test_missing_auth_block() -> None:
    """SPF timers still belong to their levels without authentication details."""
    output = _capture("show_isis")
    start, end = output.index("Level1"), output.index("L1 Next SPF")
    result = Muninn().parse("nxos", "show isis", output[:start] + output[end:])
    levels = result["processes"]["test"]["vrfs"]["default"]["levels"]
    assert levels["1"] == {"next_spf": "00:00:07"}


@pytest.mark.parametrize(
    ("command", "column"),
    [
        ("show_forwarding_adjacency", "Vlan10"),
        ("show_ip_eigrp_neighbors_detail_vrf_all", "01:58:11"),
        ("show_isis_database_detail", "0x000007CD"),
    ],
)
def test_wrapped_rows(command: str, column: str) -> None:
    """Joining a wrapped column must preserve the full result."""
    output = _capture(command)
    cli = command.replace("_", " ")
    wrapped = output.replace(column, f"\n    {column}", 1)
    assert wrapped != output
    assert Muninn().parse("nxos", cli, wrapped) == Muninn().parse("nxos", cli, output)


def test_duplicate_resolution() -> None:
    """An omitted real next hop must not let a second interface replace the first."""
    output = _capture("show_ipv6_static-route")
    line = "real-next-hop: 2001:10:1:3::1, interface: Ethernet1/2"
    output = output.replace(line, "real-next-hop: none, interface: Eth1/1\n" + line)
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("nxos", "show ipv6 static-route", output)
