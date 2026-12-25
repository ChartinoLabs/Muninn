"""Check IOS-XE MPLS row validation and partial operational state."""

from pathlib import Path

import pytest

from muninn import ParseError, ParserNotFoundError
from muninn.os import OS
from muninn.runtime import Muninn


def _capture(command: str, case: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return (folder / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("suffix", "case", "marker"),
    [
        ("traffic-eng tunnels 100", "001_dynamic", "path option 1,"),
        ("traffic-eng topology", "001_broadcast", "bw[0]"),
        ("traffic-eng fast-reroute database", "001_protected", "10.0.0.8/32"),
        ("ldp capabilities all", "001_versions", "ICCP"),
        ("mldp neighbors", "001_multiple_peers", "Path(s)"),
        ("mldp database", "001_local_root", "LSM ID : 1"),
    ],
)
def test_malformed_and_duplicate_rows(suffix: str, case: str, marker: str) -> None:
    """Reject unexpected rows and duplicate keys without losing preceding data."""
    command = f"show mpls {suffix}"
    output = _capture(command, case)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse(OS.CISCO_IOSXE, command, output.replace(row, "unreadable", 1))
    duplicate = output.replace(row, f"{row}\n{row}", 1)
    if suffix == "mldp database":
        duplicate = output + "\n" + row
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse(OS.CISCO_IOSXE, command, duplicate)


def test_down_peer_without_paths() -> None:
    """Keep a down peer with no session handle or forwarding details."""
    command = "show mpls mldp neighbors"
    output = _capture(command, "001_multiple_peers")
    header = output.splitlines()[0].replace("00:06:08 Up", "- Down")
    result = Muninn.parse(OS.CISCO_IOSXE, command, header)
    assert result["2.2.2.2:0"] == {"state": "Down"}


def test_repeated_prefix_with_distinct_labels() -> None:
    """One tunnel can have multiple protected labels for a prefix."""
    command = "show mpls traffic-eng fast-reroute database"
    output = _capture(command, "001_protected").replace("10.0.8.8/32", "10.0.0.8/32")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    labels = result["prefixes"]["10.0.0.8/32"]["Tunnel500"]
    assert labels["18"]["out_label"] == "Pop ta"
    assert labels["19"]["out_label"] == "Untagg"


def test_broken_route_continuation() -> None:
    """Reject an unreadable continuation even after the first valid RSVP hops."""
    command = "show mpls traffic-eng tunnels 12831"
    output = _capture(command, "001_fast_reroute").replace("10.166.0.1(0)", "broken")
    with pytest.raises(ParseError, match="broken"):
        Muninn.parse(OS.CISCO_IOSXE, command, output)


def test_echo_and_partial_label_range() -> None:
    """A prompt and a missing limit leave the other limit intact."""
    command = "show mpls label range"
    output = _capture(command, "001_downstream").replace("983039", "N/A")
    output = f"R1# {command}\r\n{output.strip()}\r\nR1#"
    assert Muninn.parse(OS.CISCO_IOSXE, command, output) == {"min_label": 16}


def test_ldp_parameters() -> None:
    """Require indented features and preserve timer values around placeholders."""
    command = "show mpls ldp parameters"
    output = _capture(command, "001_timers")
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse(OS.CISCO_IOSXE, command, output.replace("    Basic", "unreadable"))
    output = output.replace("180 sec", "-- sec").replace("LDP NSR: Disabled", "")
    output = output.replace("15/120", "-/120").replace("15 sec", "- sec")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    assert result["discovery_hello"] == {"interval_seconds": 5}
    assert result["maximum_backoff_seconds"] == 120
    assert result["keep_alive_interval_seconds"] == 60
    assert (
        not {"nsr", "session_hold_time_seconds", "initial_backoff_seconds"}
        & result.keys()
    )


def test_capability_partial_version() -> None:
    """A missing major version does not hide minor version zero."""
    command = "show mpls ldp capabilities all"
    output = _capture(command, "001_versions").replace("MajVer 1", "MajVer -")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    assert result["0x0405"] == {"description": "ICCP", "minor_version": 0}


def test_idle_peer_counters() -> None:
    """Distinguish unreported counts from explicitly empty collections."""
    command = "show mpls mldp neighbors"
    output = _capture(command, "001_multiple_peers").split("  Path(s)")[0]
    output = output.replace(" Up,", " Idle,").replace("120 Seconds", "- Seconds")
    output = output.replace("Instance: 1", "Instance: --").replace(
        "count : 0", "count : -"
    )
    output = output.replace("Path count     : 1", "Path count     : 0")
    peer = Muninn.parse(OS.CISCO_IOSXE, command, output)["2.2.2.2:0"]
    assert peer["state"] == "Idle" and peer["ldp_gr"] == {"state": "Enabled"}
    assert peer["paths"] == {} and "upstream_count" not in peer
    assert "next_hops" not in peer


def test_partial_replication() -> None:
    """Omit blank next hops and RPF IDs independently of labels and interfaces."""
    command = "show mpls mldp database"
    output = _capture(command, "001_local_root").replace("104.1.1.2", "-")
    output = output.replace("RPF-ID       : *", "RPF-ID       :")
    output = output.replace("4 bytes", "N/A bytes").replace("00:00:45", "--")
    tree = Muninn.parse(OS.CISCO_IOSXE, command, output)["1"]
    assert "opaque_length_bytes" not in tree and "uptime" not in tree
    clients = tree["replication_clients"]
    assert clients["mdt"]["vrf3001"] == {"interface": "Lspvif6", "primary": True}
    forwarding = clients["peers"]["2.2.2.2:0"]["forwarding"]
    assert "next_hop" not in forwarding and forwarding["downstream_label"] == "35"


def test_partial_protection_columns() -> None:
    """Keep each forwarding pair in its own column with or without a status."""
    command = "show mpls traffic-eng fast-reroute database"
    output = _capture(command, "001_protected").replace("Tu501:20", " " * 8, 1)
    output = output.replace("AT4/0.100:Pop ta", " " * 16).replace("ready", "", 1)
    output = output.replace("Tu501:20", "Tu501:  ", 1)
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    assert result["tunnel_head_ends"]["Tunnel500"] == {
        "in_label": "Tun hd",
        "out_interface": "ATM4/0.100",
        "out_label": "Untagg",
    }
    assert result["prefixes"]["10.0.0.8/32"]["Tunnel500"]["18"] == {
        "frr_interface": "Tunnel501",
        "status": "ready",
    }


def test_topology_pool_columns() -> None:
    """A blank global pool or final column leaves adjacent priorities intact."""
    command = "show mpls traffic-eng topology"
    output = _capture(command, "001_broadcast").replace(
        "7499999                0", " " * 23 + "7", 1
    )
    output = output.replace("7499999                0", "7499999", 1)
    output = output.replace("TE metric: 1", "TE metric: -").replace(
        "SRLGs: None", "SRLGs: 17"
    )
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    link = result["igps"]["ospf"]["1"]["0"]["nodes"]["1.1.1.1"]["links"]["0"]
    assert link["srlgs"] == ["17"] and "te_metric" not in link
    assert link["bandwidth"]["0"] == {
        "total_allocated_kbps": 0,
        "sub_pool_reservable_kbps": 7,
    }
    assert link["bandwidth"]["1"] == {
        "total_allocated_kbps": 0,
        "global_pool_reservable_kbps": 7499999,
    }


def test_link_without_optional_details() -> None:
    """A down link can omit descriptors and some admission details."""
    command = "show mpls traffic-eng link-management summary"
    output = _capture(command, "001_flooding")
    output = output[: output.index("IGP Area ID")] + output[output.index("Link ID::") :]
    output = output[: output.index("SRLGs:")] + output[output.index("Max Res Global") :]
    output = output.replace("admin-up", "admin-down").replace("MPLS 1500", "MPLS -")
    output = output.replace("750000 kbits/sec", "- kbits/sec")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    link = result["links"]["GigabitEthernet0/1/2"]
    assert "igps" not in result and "descriptors" not in link and "srlgs" not in link
    assert "mpls_mtu" not in link and link["ip_mtu"] == 1500
    assert link["max_res_global_bw"] == {
        "reserved_in_percent": 0,
        "reserved_out_percent": 0,
    }


def test_autoroute_full_name_column() -> None:
    """Read the metric delimiter even when there is no padding after the name."""
    command = "show mpls traffic-eng autoroute"
    output = _capture(command, "001_announced").replace("Tunnel100   ", "Tunnel123456")
    output = output.replace("4000000", "N/A").replace("nexthop 2.2.2.2", "nexthop -")
    result = Muninn.parse(OS.CISCO_IOSXE, command, output)
    area = result["destinations"]["2.2.2.2"]["ospf"]["1"]["0"]
    assert area["tunnels"] == {"Tunnel123456": {"flags": "Announce"}}


@pytest.mark.parametrize("gap", ["", "\r\n  "])
def test_wrapped_tunnel(gap: str) -> None:
    """Preserve a long tunnel name and partial path details."""
    command = "show mpls traffic-eng tunnels 100"
    output = _capture(command, "001_dynamic")
    name = "long-name-" * 5
    output = output.replace(output.splitlines()[0].split("(")[0], f"Name: {name}{gap}")
    output = output.replace("path weight 1", "path weight -").replace(
        "Path Weight: 1", "Path Weight: --"
    )
    output = output.replace("Node Hop Count: 1", "Node Hop Count: -").replace(
        "Bandwidth: 500", "Bandwidth: N/A"
    )
    output = output.replace("Record   Route:   NONE", "").replace("implicit-null", "")
    output = output.replace("InLabel  :  -", "InLabel  :  N/A").replace(
        "Next Hop : 192.1.1.2", "Next Hop : -"
    )
    output = "\n".join(line for line in output.split("\n") if "Fault-OAM" not in line)
    tunnel = Muninn.parse(OS.CISCO_IOSXE, command, output)["p2p_tunnels"][name][
        "2.2.2.2"
    ]
    assert tunnel["status"]["path_options"]["1"] == {
        "type": "dynamic",
        "basis_for_setup": True,
    }
    assert not {"next_hop", "node_hop_count", "in_label"} & tunnel.keys()
    assert not {"bandwidth_kbps", "fault_oam"} & tunnel["config"].keys()
    assert tunnel["out_label"] == {"interface": "Port-channel20"}
    assert "path_weight" not in tunnel["shortest_unconstrained_path"]


def test_unsupported_tunnel_selector() -> None:
    """Only register numeric tunnel selectors."""
    command = "show mpls traffic-eng tunnels 100"
    with pytest.raises(ParserNotFoundError):
        Muninn.parse(
            OS.CISCO_IOSXE,
            command.replace(" 100", " Tunnel100"),
            _capture(command, "001_dynamic"),
        )
