"""Exercise NX-OS fabric variants at the public parsing boundary."""

from pathlib import Path

import pytest

from muninn import FeatureNotEnabledError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


_COMMANDS = [
    "show nve peers",
    "show nve ethernet-segment",
    "show nve ethernet-segment summary",
    "show nve interface nve1 detail",
    "show nve vni",
    "show nve vni interface nve 1 detail",
    "show l2route evpn mac all",
    "show l2route fhs all",
    "show l2route mac-ip all detail",
    "show ngoam loop-detection summary",
    "show vxlan",
    "show fex",
    "show fex 102",
    "show segment-routing mpls",
    "show vpc orphan-ports",
    "show vpc consistency-parameters global",
]


@pytest.mark.parametrize("command", _COMMANDS)
def test_prompt(command: str) -> None:
    """Command echoes, prompts, and CRLF leave all columns unchanged."""
    runtime = Muninn()
    output = _capture(command)
    wrapped = f"leaf# {command}\n{output}\nleaf#".replace("\n", "\r\n")
    assert runtime.parse("nxos", command, wrapped) == runtime.parse(
        "nxos", command, output
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_bad_row(command: str) -> None:
    """One unrecognized row must invalidate even an otherwise complete reply."""
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse("nxos", command, _capture(command) + "\nbad row\n")


def test_short_peer() -> None:
    """A down peer can lack the learning, uptime, and router MAC columns."""
    command = "show nve peers"
    lines = _capture(command).splitlines()
    lines[2] = lines[2].split("Up")[0] + "Down"
    result = Muninn().parse("nxos", command, "\n".join(lines))
    assert result["peers"]["nve1"]["192.168.111.41"] == {"state": "Down"}


def test_route_identity() -> None:
    """Preserve another next hop for one MAC and reject a duplicate path."""
    command = "show l2route evpn mac all"
    lines = _capture(command).splitlines()
    row = lines[-1]
    output = "\n".join([*lines[:7], row, row.replace("2.2.2.2", "2.2.2.3")])
    runtime = Muninn()
    result = runtime.parse("nxos", command, output)
    assert set(result["topologies"]["20"]["aabb.000b.0021"]) == {"2.2.2.2", "2.2.2.3"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", command, output + "\n" + row)


def test_topology_filter() -> None:
    """A topology selection can include several hosts with the same MAC."""
    lines = _capture("show l2route fhs all").splitlines()
    output = "\n".join([*lines[:4], lines[3].replace("100.10.1.104", "100.10.1.105")])
    result = Muninn().parse("nxos", "show l2route fhs topology 1001", output)
    hosts = result["topologies"]["1001"]["0010.0101.0201"]
    assert set(hosts) == {"100.10.1.104", "100.10.1.105"}


def test_disabled_summary() -> None:
    """Only the summary treats the captured disabled reply as a feature error."""
    # ShowNgoamLoopDetectionSummary/cli/equal/golden_output_2_output.txt
    output = "\nERROR: Loop detection is not enabled\n\n\n"
    command = "show ngoam loop-detection summary"
    for reply in (output, f"leaf# {command}\n{output}\nleaf#"):
        with pytest.raises(FeatureNotEnabledError):
            Muninn().parse("nxos", command, reply)


def test_segment_down() -> None:
    """A segment with no parent interface can still report a state."""
    command = "show nve ethernet-segment summary"
    output = _capture(command).replace("port-channel102    Up", "-    Admin Down")
    result = Muninn().parse("nxos", command, output)
    assert result["ethernet_segments"]["0300.0a00.0b00.0c00.0066"] == {
        "es_state": "Admin Down"
    }


def test_vlan_compatibility() -> None:
    """The released VLAN view still skips unknown lines and keeps the last row."""
    command = "show vlan id 1-4093 vn-segment"
    output = _capture(command) + "\nextra text\n10   5011\n"
    assert (
        Muninn().parse("nxos", command, output)["vlans"]["10"]["vn_segment_id"] == 5011
    )


def test_vxlan_mapping() -> None:
    """The new table allows an absent segment and rejects duplicate VLANs."""
    command = "show vxlan"
    output = _capture(command).replace("8100", "--")
    assert Muninn().parse("nxos", command, output)["vlans"]["100"] == {"vlan_id": "100"}
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("nxos", command, output + "\n100 8100")


def test_sparse_peer() -> None:
    """Blank columns must not pull the router MAC into uptime or learning."""
    command = "show nve peers"
    output = _capture(command).replace("192.168.111.41", "2001:db8::1   ")
    output = output.replace("Up    CP        2y11w", "Idle".ljust(21))
    peers = Muninn().parse("nxos", command, output)["peers"]["nve1"]
    assert peers["2001:db8::1"] == {"state": "Idle", "router_mac": "0200.c0a8.5422"}


def test_segment_columns() -> None:
    """The parent and the state can each be blank."""
    command = "show nve ethernet-segment summary"
    output = _capture(command).replace("port-channel102", " " * 15)
    output = output.replace("port-channel103    Up", "port-channel103")
    segments = Muninn().parse("nxos", command, output)["ethernet_segments"]
    assert list(segments.values()) == [
        {"es_state": "Up"},
        {"parent_interface": "Port-channel103"},
    ]


def test_vni_columns() -> None:
    """Keep the flags beside a wrapped VRF and omit blank multicast groups."""
    command = "show nve vni"
    output = _capture(command).replace("UnicastBGP", " " * 10)
    output = output.replace("[BLU]", "[LONG_TENANT_NAME_\n     BLU]SA")
    result = Muninn().parse("nxos", command, output)
    assert result["vrfs"]["LONG_TENANT_NAME_BLU"]["nve1"]["10301"]["flags"] == "SA"
    assert "multicast_group" not in result["vnis"]["nve1"]["1006"]


def test_partial_vni() -> None:
    """Retain zeroes independently of omitted type, SVI state, or VRF ID."""
    command = "show nve vni interface nve 1 detail"
    output = _capture(command).replace("DOWN [vrf-id: 0]", "n/a [vrf-id: --]")
    output = output.replace("VNI Type            : L2 [3008]", "")
    entry = Muninn().parse("nxos", command, output)["vnis"]["nve1"]["603008"]
    assert entry["l3_vni"] == 0
    assert {"svi_state", "type", "vrf_id"}.isdisjoint(entry)


def test_partial_interface() -> None:
    """Keep the source name without addresses and omit embedded placeholders."""
    command = "show nve interface nve1 detail"
    output = _capture(command).replace(
        " (primary: 192.168.1.1, secondary: 0.0.0.0)", ""
    )
    output = output.replace("0 seconds", "-- seconds").replace("[not-notified]", "[-]")
    output = output.replace("State: Up,", "State: --,")
    entry = Muninn().parse("nxos", command, output)["interfaces"]["nve1"]
    assert entry["source_interface"] == {"interface": "Loopback1"}
    assert {"state", "remaining_hold_down_time_seconds", "vpc_notification"}.isdisjoint(
        entry
    )


def test_route_columns() -> None:
    """Preserve sequence numbers alongside blank flags and missing labels."""
    command = "show l2route evpn mac all"
    output = (
        _capture(command)
        .replace("Rcv    ", "       ")
        .replace("Label: 200020", "Label: --")
    )
    routes = Muninn().parse("nxos", command, output)["topologies"]
    assert routes["20"]["aabb.000b.0021"]["2.2.2.2"] == {
        "producer": "BGP",
        "sequence_number": 0,
    }
    with pytest.raises(ParserNotFoundError):
        Muninn().parse("nxos", "show l2route evpn mac evi 20", output)


def test_partial_numbers() -> None:
    """A placeholder only removes its own part of a range or countdown."""
    command = "show ngoam loop-detection summary"
    output = _capture(command).replace("58 seconds", "-- seconds")
    window = Muninn().parse("nxos", command, output)["next_probe_window"]
    assert window == {"start": "Tue Jun 11 22:55:31 2024"}
    command = "show segment-routing mpls"
    output = _capture(command).replace("16000 - 40000", "- - 40000")
    assert Muninn().parse("nxos", command, output)["current_srgb"] == {"end": 40000}


def test_fex_columns() -> None:
    """A full description and sparse inventory must leave state intact."""
    command = "show fex"
    output = _capture(command).replace(
        "ATL1-AS3P                ", "A   long name with words "
    )
    output = output.replace("SSI16340AR0", "").replace("ATL1-AS5P", " " * 9)
    output = output.replace("N2K-C2248TP-E-1GE   SSI16350CPC", " " * 20 + "SSI16350CPC")
    output = output.replace("test test      Online", "test test            ")
    rows = Muninn().parse("nxos", command, output)["fexes"]
    assert rows["102"] == {
        "description": "A   long name with words",
        "state": "Online",
        "model": "N2K-C2248TP-E-1GE",
    }
    assert rows["103"] == {"state": "Online", "serial_number": "SSI16350CPC"}
    assert rows["123"]["description"] == "ATL1-AS3PR2 test test"
    assert "state" not in rows["123"]


def test_fabric_link() -> None:
    """A down link can have no traffic state."""
    command = "show fex 102"
    output = _capture(command).replace(
        "Interface Up. State: Active", "Interface Down. State: --"
    )
    links = Muninn().parse("nxos", command, output)["fexes"]["102"]["fabric_interfaces"]
    assert links["Ethernet1/31"] == {"status": "Down"}


def test_vpc_continuations() -> None:
    """Keep wrapped port lists and distinguish a blank type from a continuation."""
    command = "show vpc orphan-ports"
    output = _capture(command).replace(", Eth3/23", ",\n               Eth3/23")
    assert Muninn().parse("nxos", command, output)["vlans"]["1"] == [
        "Ethernet1/18",
        "Ethernet3/23",
    ]
    command = "show vpc consistency-parameters global"
    output = _capture(command).replace("1     Enabled", "      Enabled", 1)
    parameters = Muninn().parse("nxos", command, output)["parameters"]
    assert parameters["STP MST Simulate PVST"] == {
        "local_value": "Enabled",
        "peer_value": "Enabled",
    }
    with pytest.raises(ParseError, match="garbage"):
        Muninn().parse("nxos", command, output + "\ngarbage")
