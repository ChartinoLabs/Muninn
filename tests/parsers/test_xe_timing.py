"""Exercise incomplete and malformed IOS-XE timing and Ethernet reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show network-clocks synchronization detail", "001_locked"),
        ("show network-clocks synchronization global", "001_external"),
        ("show ptp time-property", "001_gps"),
        ("show ethernet cfm maintenance-points remote detail", "002_instances"),
        ("show ptp parent", "001_grandmaster"),
        ("show ntp associations detail", "001_peers"),
        ("show ethernet cfm statistics", "001_counters"),
        ("show ethernet ring g8032 brief", "001_idle"),
        ("show ethernet ring g8032 port status", "001_ports"),
        ("show rep topology", "001_segments"),
        ("show rep topology detail", "002_priority"),
    ],
)
def test_unreadable_row(command: str, case: str) -> None:
    """Reject an unreadable row even after a complete report."""
    output = _capture(f"{command.replace(' ', '_')}/{case}")
    body = output.strip().removeprefix("Router#").removeprefix(command)
    session = f"R1#{command}\n{body}\nR1#".replace("\n", "\r\n")
    assert Muninn.parse("iosxe", command, session) == Muninn.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="broken row"):
        Muninn().parse("iosxe", command, output + "\nbroken row")


def test_down_port() -> None:
    """Retain a different state without requiring the interval lines."""
    output = _capture("show_ptp_port_TenGigabitEthernet1_0_33/001_master")
    output = output.split("Delay request interval")[0].replace("MASTER", "DOWN")
    result = Muninn().parse("iosxe", "show ptp port Te1/0/33", output)
    port = result["interfaces"]["TenGigabitEthernet1/0/33"]
    assert port["state"] == "DOWN"
    assert "sync_interval_log_mean" not in port


def test_repeated_source() -> None:
    """Two source blocks with the same canonical name cannot overwrite each other."""
    output = _capture("show_network-clocks_synchronization_detail/001_locked")
    output = output.replace(
        "Local Interface: Gi0/0/6", "Local Interface: GigabitEthernet0/0/2"
    )
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", "show network-clocks synchronization detail", output)


def test_repeated_mep_id() -> None:
    """Equal MPIDs in different maintenance associations remain distinct."""
    command = "show ethernet cfm maintenance-points remote detail"
    output = _capture(
        "show_ethernet_cfm_maintenance-points_remote_detail/002_instances"
    )
    output = output.replace("MPID: 4002", "MPID: 4001")
    points = Muninn().parse("iosxe", command, output)["domains"]["mydomain"]
    assert points["ser_0"]["4001"]["evc"] == "evc_0"
    assert points["ser_1"]["4001"]["evc"] == "evc_1"
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("iosxe", command, output.replace("ser_1", "ser_0"))


@pytest.mark.parametrize("suffix", ["", " detail"])
def test_esmc_compatibility(suffix: str) -> None:
    """Both forms retain the existing handling of unrelated lines and text values."""
    case = "_detail/001_counters" if suffix else "/001_synchronous"
    output = _capture("show_esmc_interface_GigabitEthernet0_0_2" + case)
    output = output.replace("Port status: UP", "Port status: DOWN\n    extra line")
    command = "show esmc interface Gi0/0/2" + suffix
    got = Muninn.parse("iosxe", command, f"R1#{command}\n{output}\nR1#")
    assert got == Muninn.parse("iosxe", "show esmc" + suffix, output)
    entry = got["interfaces"]["GigabitEthernet0/0/2"]
    if suffix:
        assert entry["operational_status"]["ESMC INFO pkts in"] == "1080133"
    else:
        assert entry["oper"]["ql_transmit"] == "QL-DNU"


def test_clock_columns() -> None:
    """Keep a receive-only value, omit absent priorities and selection markers."""
    output = _capture("show_network-clocks_synchronization_detail/001_locked")
    output = output.replace(
        "1     QL-SEC    -         -", "-     QL-SEC              En"
    )
    output = output.replace("Gi0/0/2".ljust(21), "GigabitEthernet0/0/12")
    output = output.replace("2     QL-SEC    -         -", "2     QL-SEC    Dis")
    ports = Muninn.parse("iosxe", "show network-clocks synchronization detail", output)[
        "interfaces"
    ]
    first, second = ports["GigabitEthernet0/0/12"], ports["GigabitEthernet0/0/6"]
    assert "prio" not in first and "esmc_tx" not in first and first["esmc_rx"] == "En"
    assert (
        "selected" not in second
        and "esmc_rx" not in second
        and second["esmc_tx"] == "Dis"
    )


@pytest.mark.parametrize("gap", ["", " ", "\n" + " " * 33])
def test_long_ring_name(gap: str) -> None:
    """An empty node type and Port0 must not shift their neighbors."""
    output = _capture("show_ethernet_ring_g8032_brief/002_fault")
    name = "a" * (36 if gap else 33)
    output = output.replace("g8032_ring".ljust(33), name + gap).replace(
        "Normal", " " * 6
    )
    rings = Muninn.parse("iosxe", "show ethernet ring g8032 brief", output)["rings"]
    assert rings[name]["1"] == {"node_state": "Protection", "port1": ["F", "B"]}


def test_rep_columns() -> None:
    """Blank roles and edges stay in their respective columns."""
    output = _capture("show_rep_topology/001_segments")
    output = output.replace("C9200_DUT".ljust(33), "x" * 33)
    output = output.replace("Pri* Open", "Pri*").replace("Sec* Alt", "     Alt")
    ports = Muninn.parse("iosxe", "show rep topology", output)["segments"]["1"][
        "x" * 33
    ]
    assert ports["GigabitEthernet1/0/1"] == {"edge": "Pri*"}
    assert ports["GigabitEthernet1/0/2"] == {"role": "Alt"}


def test_rep_priority_and_positions() -> None:
    """Retain the priority prefix and either reported neighbor position."""
    output = _capture("show_rep_topology_detail/002_priority")
    output = output.replace("040", "04A").replace("2 / [-3]", "- / [-3]")
    bridges = Muninn.parse("iosxe", "show rep topology detail", output)["segments"][
        "170"
    ]
    port = bridges["BOI-AIR-AGG-1"]["TenGigabitEthernet0/0/27"]
    assert port["port_priority"] == "04A"
    assert "neighbor_number" not in port and port["reverse_neighbor_number"] == -3


def test_partial_cfm_statistics() -> None:
    """Keep the other counter when one value is blank."""
    output = _capture("show_ethernet_cfm_statistics/001_counters").replace(
        "28029", "     "
    )
    domain = Muninn.parse("iosxe", "show ethernet cfm statistics", output)["domains"][
        "UNINET"
    ]
    assert domain["UNINET_VERLEANDROVALLE-17_5005"]["1561"]["ccms"] == {
        "rcvd_seq_errors": 0
    }


def test_partial_remote_mep() -> None:
    """Missing counts and service IDs leave the incoming interface intact."""
    command = "show ethernet cfm maintenance-points remote detail"
    output = _capture(
        "show_ethernet_cfm_maintenance-points_remote_detail/002_instances"
    )
    output = output.replace("2533125/15308", "N/A/15308").replace(
        "Total Remote MEPs: 4", "Total Remote MEPs: -"
    )
    result = Muninn.parse(
        "iosxe", command, output.replace("Service Instance 1", "Service Instance -")
    )
    point = result["domains"]["mydomain"]["ser_0"]["4001"]
    assert "total_remote_meps" not in result
    assert point["cc_packet_statistics"] == {"error": 15308}
    assert point["incoming_port"] == {"interface": "TenGigabitEthernet0/0/0"}


def test_partial_ring_counters() -> None:
    """A missing ACK leaves the request count intact."""
    command = "show ethernet ring g8032 port status interface Gi1/4"
    output = _capture(
        "show_ethernet_ring_g8032_port_status_interface_GigabitEthernet1_4/001_interface"
    )
    output = output.replace("REQ/ACK: 0/0", "REQ/ACK: 0/N/A")
    ports = Muninn.parse("iosxe", command, f"R1#{command}\n{output}\nR1#")["interfaces"]
    status = ports["GigabitEthernet1/4"]["g8032_ring"]
    assert status["req"] == 0 and "ack" not in status


def test_incomplete_ntp_peer() -> None:
    """Keep sample positions and independent CPU percentages for an idle peer."""
    output = _capture("show_ntp_associations_detail/001_peers")
    output = output.replace("1%/0%", "-%/0%").replace("0.00    1.00", "-    1.00", 1)
    output = output.replace("authenticated (' ' reject), insane, invalid, ", "")
    result = Muninn.parse("iosxe", "show ntp associations detail", output)
    peer = result["associations"]["ipv4"]["192.168.255.254"]
    assert "status" not in peer and peer["filtdelay"][:2] == [None, 1.0]
    assert "five_seconds_percent" not in result["load"]
    assert result["load"]["five_seconds_interrupt_percent"] == 0


def test_interface_command_boundary() -> None:
    """The command echo accepts an interface abbreviation and excludes pipes."""
    command = "show ptp port Te1/0/33"
    output = _capture("show_ptp_port_TenGigabitEthernet1_0_33/002_identity")
    assert Muninn.parse(
        "iosxe", command, f"R1#{command}\n{output}\nR1#"
    ) == Muninn.parse("iosxe", command, output)
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + "|count", output)
