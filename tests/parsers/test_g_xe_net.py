"""Checks for IOS and IOS-XE switching and routing layout variants."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("ping 10.32.20.255", "ios/ping/003_directed_broadcast"),
        ("show interfaces switchport", "ios/show_interfaces_switchport/002_unassigned"),
        ("show lldp neighbors detail", "ios/show_lldp_neighbors_detail/006_untagged"),
        (
            "show spanning-tree interface tw1/0/13",
            "iosxe/show_spanning-tree_interface_tw1_0_13/001_group",
        ),
    ],
)
def test_shared_layout(runtime: Muninn, command: str, case: str) -> None:
    """The same table retains all rows on both operating systems."""
    output = _capture(case)
    assert runtime.parse("ios", command, output) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize(
    ("case", "marker"),
    [
        ("ios/ping/003_directed_broadcast", "Reply to request 1"),
        (
            "ios/show_interfaces_switchport/002_unassigned",
            "Access Mode VLAN: unassigned",
        ),
        ("ios/show_lldp_neighbors_detail/006_untagged", "Network Policy(Voice)"),
        ("iosxe/show_bgp_all_neighbors/004_multisession", "Keepalives:"),
        ("iosxe/show_bgp_all_neighbors/004_multisession", "BGP version"),
        ("ios/show_lldp_neighbors_detail/006_untagged", "System Name:"),
        ("ios/show_lldp_neighbors_detail/006_untagged", "IP: 10.20"),
        ("iosxe/show_dlep_clients/002_local_radio", "DLEP Clients for Interface"),
        ("iosxe/show_dlep_clients/002_local_radio", "Link MTU"),
        ("iosxe/show_dlep_clients/003_client_uptime", "Client UP time"),
        ("iosxe/show_l2protocol-tunnel_summary/003_grouped_thresholds", "pagp lacp"),
        ("iosxe/show_ospfv3_database_nssa-external/002_vrf", "Metric Type:"),
        ("iosxe/show_spanning-tree_interface_tw1_0_13/001_group", "G0:VLAN0200"),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, marker: str) -> None:
    """A malformed row in a new layout must appear in the error."""
    os, directory, _ = case.split("/")
    command_file = Path(__file__).parent / os / directory / "command.txt"
    command = (
        command_file.read_text().strip()
        if command_file.exists()
        else directory.replace("_", " ")
    )
    lines = _capture(case).splitlines()
    index = next(i for i, line in enumerate(lines) if marker in line)
    row = lines[index]
    lines.insert(index, row[: len(row) - len(row.lstrip())] + "unreadable row")
    output = "\n".join(lines)
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse(os, command, output)


def test_bgp_message_state(runtime: Muninn) -> None:
    """Keep the message table state separate from the session state."""
    output = _capture("iosxe/show_bgp_all_neighbors/004_multisession")
    output = output.replace(
        "statistics, state Established", "statistics, state Waiting"
    )
    peers = runtime.parse("ios", "show ip bgp neighbors", output)["neighbors"]
    assert peers["172.16.0.2"]["message_stats"]["state"] == "Waiting"
    assert peers["172.16.0.2"]["bgp_state"] == "Established"
    assert "multisession_state" not in peers["10.136.199.57"]


def test_repeated_radio(runtime: Muninn) -> None:
    """Repeated radio endpoints on one interface must not overwrite a client."""
    output = _capture("iosxe/show_dlep_clients/002_local_radio")
    radio = output[output.index("DLEP Local Radio") :]
    with pytest.raises(ParseError, match="9.9.9.12:859"):
        runtime.parse("iosxe", "show dlep clients", output + "\n" + radio)


def test_grouped_thresholds(runtime: Muninn) -> None:
    """A missing protocol name leaves the other threshold columns in place."""
    output = _capture("iosxe/show_l2protocol-tunnel_summary/003_grouped_thresholds")
    output = output.replace("   up", "   Admin Down")
    ports = runtime.parse("iosxe", "show l2protocol-tunnel summary", output)[
        "interfaces"
    ]
    port = ports["GigabitEthernet1/0/19"]
    assert port["status"] == "Admin Down"
    assert port["protocols"]["stp"] == {"shutdown_threshold": 40, "drop_threshold": 20}
    assert "lacp" not in port["protocols"]


def test_missing_radio_fields(runtime: Muninn) -> None:
    """A missing descriptor or timer must not erase neighboring values or a zero."""
    output = _capture("iosxe/show_dlep_clients/002_local_radio")
    output = output.replace("fd=1", "fd=--").replace(
        "Dead Interval=10000", "Dead Interval=N/A"
    )
    block = runtime.parse("iosxe", "show dlep clients", output)["blocks"][
        "GigabitEthernet0/0/0"
    ]
    radio = block["clients"]["9.9.9.12:859"]
    assert block["socket"] == 0 and radio["heartbeat_ms"] == 5000
    assert "tcp_socket_fd" not in radio and "dead_interval_ms" not in radio


@pytest.mark.parametrize(
    ("os", "command", "case"),
    [
        ("ios", "ping 10.32.20.255", "ios/ping/003_directed_broadcast"),
        (
            "ios",
            "show interfaces switchport",
            "ios/show_interfaces_switchport/002_unassigned",
        ),
        ("iosxe", "show dlep clients", "iosxe/show_dlep_clients/002_local_radio"),
    ],
)
def test_prompts(runtime: Muninn, os: str, command: str, case: str) -> None:
    """A command echo and a final prompt are outside the data rows."""
    raw = _capture(case)
    wrapped = f"R1#{command}\n{raw}\nR1#".replace("\n", "\r\n")
    assert runtime.parse(os, command, wrapped) == runtime.parse(os, command, raw)


def test_broadcast_missing_times(runtime: Muninn) -> None:
    """Keep the responder even if its latency is unavailable."""
    raw = _capture("ios/ping/003_directed_broadcast")
    raw = raw.replace("3 ms", "-- ms").replace("2 seconds", "N/A seconds")
    result = runtime.parse("ios", "ping", raw)
    assert "timeout_seconds" not in result
    assert result["requests"]["0"]["replies"][0] == {"address": "10.32.20.2"}


def test_switchport_vlan(runtime: Muninn) -> None:
    """Omit a missing access ID and keep the adjacent native VLAN."""
    raw = _capture("ios/show_interfaces_switchport/002_unassigned")
    command = "show interfaces switchport"
    ports = runtime.parse("ios", command, raw.replace("unassigned", "--"))["interfaces"]
    assert "access_vlan" not in ports["Port-channel2"]
    assert ports["Port-channel2"]["trunk_native_vlan"] == 0
    repeated = raw.replace("unassigned", "unassigned\nAccess Mode VLAN: 1")
    assert runtime.parse("ios", command, repeated) == runtime.parse(
        "ios", command, raw.replace("unassigned", "1")
    )


@pytest.mark.parametrize("extra", ["Operational Mode: idle", "    100 invalid data"])
def test_switchport_invalid_rows(runtime: Muninn, extra: str) -> None:
    """A repeated label or malformed continuation cannot replace a value."""
    raw = _capture("ios/show_interfaces_switchport/002_unassigned")
    raw = raw.replace("Operational Mode: trunk", f"Operational Mode: trunk\n{extra}", 1)
    with pytest.raises(ParseError, match=extra.strip()):
        runtime.parse("ios", "show interfaces switchport", raw)


def test_policy_placeholders(runtime: Muninn) -> None:
    """Unavailable policy values leave the DSCP and tagging intact."""
    raw = _capture("ios/show_lldp_neighbors_detail/006_untagged")
    raw = raw.replace("VLAN data", "VLAN --", 1).replace("priority: 5", "priority: N/A")
    phones = runtime.parse("ios", "show lldp neighbors detail", raw)["neighbors"]
    phone = phones["GigabitEthernet1/0/22"]["::"]["aabbccddeeff:P1"]
    assert phone["med"]["network_policies"]["voice"] == {
        "tagging": "untagged",
        "dscp": 46,
    }


def test_lldp_duplicates(runtime: Muninn) -> None:
    """Preserve released numeric policy handling and reject repeated data VLAN peers."""
    command = "show lldp neighbors detail"
    raw = _capture("iosxe/show_lldp_neighbors_detail/001_med_ip_phone")
    duplicate = raw.replace("Voice Signal", "Voice")
    assert runtime.parse("ios", command, duplicate) == runtime.parse(
        "ios",
        command,
        "\n".join(line for line in duplicate.splitlines() if "DSCP: 46" not in line),
    )
    phone = _capture("ios/show_lldp_neighbors_detail/006_untagged")
    with pytest.raises(ParseError, match="aabbccddeeff:P1"):
        runtime.parse("ios", command, phone + "\n" + phone)


def test_bgp_unscoped_count(runtime: Muninn) -> None:
    """A count outside the session heading used to be ignored."""
    raw = _capture("iosxe/show_bgp_all_neighbors/004_multisession")
    raw = raw.split("BGP neighbor is 172")[0].replace("Neighbor sessions:", "")
    peer = runtime.parse("iosxe", "show bgp all neighbors", raw)["vrfs"]["default"]
    assert "active_sessions" not in peer["neighbors"]["10.136.199.57"]


def test_dlep_server_layout(runtime: Muninn) -> None:
    """Older server blocks tolerate extra lines and repeated client reports."""
    raw = _capture("iosxe/show_dlep_clients/001_basic")
    extra = raw.replace("DLEP Server IP", "Extra detail\nDLEP Server IP")
    command = "show dlep clients"
    assert runtime.parse("iosxe", command, extra + "\n" + raw) == runtime.parse(
        "iosxe", command, raw
    )


def test_dlep_missing_local_address(runtime: Muninn) -> None:
    """Canonicalize the interface even without a local socket line."""
    raw = _capture("iosxe/show_dlep_clients/002_local_radio")
    raw = raw.replace("DLEP Local IP=9.9.9.11:11111 Sock=0", "").replace(
        "GigabitEthernet", "Gi"
    )
    raw = raw.replace("100000000 bps", "not set bps")
    blocks = runtime.parse("iosxe", "show dlep clients", raw)["blocks"]
    radio = blocks["GigabitEthernet0/0/0"]["clients"]["9.9.9.12:859"]
    assert "CDR RX Metric" not in radio["fields"]


@pytest.mark.parametrize(
    "name", ["GigabitEthernet1/0/1", "GigabitEthernet1/0/1\n" + " " * 20]
)
def test_sparse_tunnel_group(runtime: Muninn, name: str) -> None:
    """A full or wrapped port column and blank slots keep threshold order."""
    raw = _capture("iosxe/show_l2protocol-tunnel_summary/003_grouped_thresholds")
    raw = raw.replace("Gi1/0/17            ", name).replace("   up", "")
    raw = raw.replace("cdp lldp stp", "cdp      stp").replace("40/----", "N/A/----")
    ports = runtime.parse("iosxe", "show l2protocol-tunnel summary", raw)["interfaces"]
    port = ports["GigabitEthernet1/0/1"]
    assert "status" not in port
    assert port["protocols"]["lldp"] == {"drop_threshold": 20}
    assert "shutdown_threshold" not in port["protocols"]["cdp"]


def test_grouped_instance_columns(runtime: Muninn) -> None:
    """Missing cost and type leave the printed status and port number in place."""
    raw = _capture("iosxe/show_spanning-tree_interface_tw1_0_13/001_group")
    raw = raw.replace("FWD 4", "WAIT --").replace("128.22   P2p", "128.22")
    command = "show spanning-tree interface tw1/0/13"
    port = runtime.parse("iosxe", command, raw)["instances"]["G0:VLAN0200"]
    assert port["status"] == "WAIT" and port["port_number"] == 22
    assert "type" not in port and "cost" not in port


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_released_instance_table(runtime: Muninn, os: str) -> None:
    """Ordinary VLAN tables retain their handling of extra and repeated rows."""
    raw = _capture("ios/show_spanning-tree_interface/001_designated")
    command = "show spanning-tree interface Gi1/0/1"
    assert runtime.parse(os, command, raw + "extra detail\n" + raw) == runtime.parse(
        os, command, raw
    )


def test_unadvertised_vlan(runtime: Muninn) -> None:
    """A data policy can coexist with an unadvertised port VLAN."""
    raw = _capture("ios/show_lldp_neighbors_detail/006_untagged")
    raw = raw.replace("Vlan ID: 999", "Vlan ID: - not advertised")
    phones = runtime.parse("ios", "show lldp neighbors detail", raw)["neighbors"]
    assert "vlan_id" not in phones["GigabitEthernet1/0/22"]["::"]["aabbccddeeff:P1"]


def test_blank_tunnel_limits(runtime: Muninn) -> None:
    """Empty drop limits and a missing status must not shift shutdown values."""
    raw = _capture("iosxe/show_l2protocol-tunnel_summary/003_grouped_thresholds")
    raw = raw.replace("30/  20/  20/  20", " " * 17).replace("   up", "   ----")
    ports = runtime.parse("iosxe", "show l2protocol-tunnel summary", raw)["interfaces"]
    port = ports["GigabitEthernet1/0/17"]
    assert "status" not in port
    assert port["protocols"]["cdp"] == {"protocol": "cdp", "shutdown_threshold": 40}
