"""IOS-XE L2FIB and EVPN edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show bgp l2vpn evpn evi 99 route-type 3",
        "show l2fib path-list detail",
        "show l2fib output-list 1225",
        "show l2fib bridge-domain 101 detail",
        "show l2fib bridge-domain 121 table unicast",
        "show l2route evpn multicast smet",
        "show l2route evpn multicast route",
        "show l2route evpn peers detail",
        "show l2vpn evpn multicast remote",
        "show l2vpn evpn default-gateway detail",
        "show l2vpn evpn vpws vc id 100 detail",
        "show l2vpn evpn esi-mlag summary",
        "show l2vpn evpn esi-mlag mac ip",
    ],
)
def test_malformed_row(runtime: Muninn, command: str) -> None:
    """An unrecognized trailing row must reach the caller."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row")


def test_down_vc(runtime: Muninn) -> None:
    """A down circuit can lack labels, forwarding details, and counters."""
    command = "show l2vpn evpn vpws vc id 100 detail"
    output = (
        _capture(command)
        .split("  Labels:")[0]
        .replace("state: up", "state: admin down")
    )
    vc = runtime.parse("iosxe", command, output)["virtual_circuits"]["100"]
    assert vc["state"] == "admin down"
    assert "dataplane" not in vc
    assert "local_label" not in vc


def test_session_state(runtime: Muninn) -> None:
    """Keep dotted AS numbers and text in the session state column."""
    command = "show l2vpn evpn esi-mlag summary"
    output = _capture(command).replace("65034", "1.101").replace("2560", "Active")
    result = runtime.parse("iosxe", command, output)
    assert result["local_as"] == "1.101"
    assert result["neighbors"]["10.0.1.13"]["state_pfxrcd"] == "Active"


def test_remote_port_duplicates(runtime: Muninn) -> None:
    """Keep separate path lists and reject a repeated ID."""
    command = "show l2fib bridge-domain 12 port"
    output = _capture(command).replace("PL:1184", "PL:1191")
    with pytest.raises(ParseError, match="PL:1191"):
        runtime.parse("iosxe", command, output)


def test_filtered_peer(runtime: Muninn) -> None:
    """An unavailable uptime leaves all printed route counters intact."""
    command = "show l2route evpn peers topology 2:0 peer-ip 2.2.2.1 detail"
    output = _capture("show l2route evpn peers detail").split("\n\n")[0]
    evis = runtime.parse("iosxe", command, output.replace("3d02h", "--"))["evis"]
    peer = evis["2"]["0"]["BD-12"]["2.2.2.1"]
    assert "uptime" not in peer
    assert peer["num_routes"]["EAD-EVI"] == 0
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " | include MAC", output)


def test_smet_sources(runtime: Muninn) -> None:
    """A second source on one port is distinct, a duplicate source is an error."""
    command = "show l2route evpn multicast smet"
    output = _capture(command).rstrip()
    row = output.splitlines()[-1]
    second = row.replace("(*)", "(192.0.2.1)")
    evis = runtime.parse("iosxe", command, output + "\n" + second)["evis"]
    sources = evis["103"]["0"]["227.1.1.1"]["Ethernet0/0:103"]
    assert set(sources) == {"*", "192.0.2.1"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + row)


@pytest.mark.parametrize(
    "command",
    [
        "show bgp l2vpn evpn evi 99 route-type 3",
        "show l2fib bridge-domain 121 table unicast",
        "show l2route evpn multicast route",
        "show l2vpn vfi name vpls detail",
    ],
)
def test_prompt_and_echo(runtime: Muninn, command: str) -> None:
    """An initial command and final prompt leave every field intact."""
    body = _capture(command)
    session = f"edge-1#{command}\n{body}\nedge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == runtime.parse(
        "iosxe", command, body
    )


def test_bgp_path_fields(runtime: Muninn) -> None:
    """Keep dotted AS paths and wrapped groups without assuming version or epoch."""
    command = "show bgp l2vpn evpn evi 99 route-type 3"
    body = (
        _capture(command)
        .replace("version 264", "version --")
        .replace("Refresh Epoch 2", "")
        .replace("Local,", "1.101 65001,")
        .replace(" (via default)", "")
        .replace("     1 ", "     1\n     2 ")
    )
    routes = runtime.parse("iosxe", command, body)["tables"]["evi_99"]
    first, _, last = routes.values()
    assert "version" not in first
    path = first["paths"][0]
    assert path["as_path"] == "1.101 65001"
    assert "refresh_epoch" not in path and "via" not in path
    assert last["advertised_to_update_groups"] == [1, 2]


@pytest.mark.parametrize(
    ("command", "original", "bad"),
    [
        ("show bgp l2vpn evpn evi 99 route-type 3", "Local,", "broken row,"),
        ("show l2fib path-list detail", "16@3.3.3.1", "16@bad"),
        ("show l2route evpn peers detail", "IMET:", "Topology ID:"),
        ("show l2route evpn peers detail", "IMET:", "MAC :"),
        ("show l2vpn evpn peers vxlan detail", "Total:", "Local VNI:"),
        ("show l2route evpn multicast smet", "(*)", "(bad)"),
        ("show l2vpn evpn default-gateway detail", "10.3.1.254", "bad"),
        ("show l2vpn evpn esi-mlag mac ip", "10.0.1.14", "bad"),
        ("show l2vpn evpn multihoming vlan", "0300.1200.1200.1200.0001", "bad"),
    ],
)
def test_invalid_values(runtime: Muninn, command: str, original: str, bad: str) -> None:
    """Reject malformed identifiers and peer attributes inside the count table."""
    with pytest.raises(ParseError, match=bad):
        runtime.parse("iosxe", command, _capture(command).replace(original, bad, 1))


def test_sparse_output_lists(runtime: Muninn) -> None:
    """Either numeric column can be empty ahead of a multiword flag."""
    command = "show l2fib output-list"
    body = (
        _capture(command)
        .replace("1055 31   3    flood list", "1055      3    --")
        .replace("1056 32   3", "1056 32    ")
    )
    lists = runtime.parse("iosxe", command, body)["output_lists"]
    assert lists["1055"] == {"port_count": 3}
    assert lists["1056"] == {"bridge_domain": 32, "flags": "flood list"}


def test_forwarding_placeholders(runtime: Muninn) -> None:
    """Absent labels and VNIs leave the printed endpoints intact."""
    command = "show l2fib path-list detail"
    body = _capture(command).replace("[IR]16@", "[IR]--@")
    paths = runtime.parse("iosxe", command, body)["path_lists"]["2"]["paths"]
    assert paths["3.3.3.1"] == {"endpoint": "3.3.3.1", "path_type": "IR"}
    command = "show l2fib bridge-domain 11 address unicast 000a.000a.000a"
    body = _capture(command).replace("L:20011:", "L:N/A:")
    mac = runtime.parse("iosxe", command, body)["mac_addresses"]["000a.000a.000a"]
    assert "local_vni" not in mac["adjacency"]
    assert mac["adjacency"]["local_address"] == "1.1.1.1"


def test_multicast_header_and_hops(runtime: Muninn) -> None:
    """Preserve independent header lines and a route with a blank hop column."""
    command = "show l2route evpn multicast route"
    load, time, header, rule, route, *_ = _capture(command).strip().splitlines()
    route = route.split("V:")[0].replace(
        "224.1.1.1       ", "ff06:1234:5678::1234\n" + " " * 33
    )
    for line, field in ((load, "cpu_load"), (time, "time_source")):
        body = "\n".join([line, header, rule, route])
        result = runtime.parse("iosxe", command, body)
        assert set(result) == {"evis", field}
        assert result["evis"]["100"]["100"]["ff06:1234:5678::1234"] == {"*": {}}


def test_wrapped_multicast(runtime: Muninn) -> None:
    """A long origin can wrap before the group or protocol version."""
    command = "show l2route evpn multicast smet"
    body = _capture(command).replace(
        "Et0/0:103            ", "GigabitEthernet1/1:103\n" + " " * 38
    )
    evis = runtime.parse("iosxe", command, body)["evis"]
    assert "GigabitEthernet1/1:103" in evis["103"]["0"]["227.1.1.1"]
    command = "show l2vpn evpn multicast local"
    body = (
        _capture(command)
        .replace("Gi1/0/1   ", "GigabitEthernet1/0/1\n" + " " * 22)
        .replace("N/A", "   ")
    )
    evis = runtime.parse("iosxe", command, body)["evis"]
    assert evis["103"]["103"]["GigabitEthernet1/0/1"]["227.1.1.1"]["*"] == {
        "version": "IGMPv2"
    }


def test_empty_switchport(runtime: Muninn) -> None:
    """Keep the printed segment when its switchport is missing."""
    command = "show l2vpn evpn multihoming vlan"
    body = _capture(command).replace("FastEthernet0/0/1", "--")
    assert (
        runtime.parse("iosxe", command, body)["vlans"]["200"][
            "0300.1200.1200.1200.0001"
        ]
        == []
    )


def test_gateway_marker(runtime: Muninn) -> None:
    """Retain the actual validity marker on the affected MAC only."""
    command = "show l2vpn evpn default-gateway detail"
    body = _capture(command).replace("(invalid)", "(pending)")
    bindings = runtime.parse("iosxe", command, body)["evis"]["103"]["2000::11"]
    assert bindings["0000.1111.2222"]["20.0.101.1"]["valid"] == "pending"
    assert "valid" not in bindings["549f.c6f4.53bf"]["Vlan103"]


def test_vpws_placeholders(runtime: Muninn) -> None:
    """An incomplete circuit can still have transition history."""
    command = "show l2vpn evpn vpws vc id 100 detail"
    body = (
        _capture(command)
        .replace("vc100", "--")
        .replace("Et1/2", "--")
        .replace("{25 16}", "{--}")
        .replace("5 VC FSM", "- VC FSM")
    )
    vc = runtime.parse("iosxe", command, body)["virtual_circuits"]["100"]
    assert not {
        "name",
        "member_interface",
        "status_interface",
        "imposed_label_stack",
        "state_transitions",
    }.intersection(vc)
    assert vc["transitions_shown"] == len(vc["history"]) == 5


@pytest.mark.parametrize(
    ("tail", "fields"),
    [
        ("         admin down", {"status": "admin down"}),
        ("vc100", {"name": "vc100"}),
        ("circuit-100\n" + " " * 49 + "up", {"name": "circuit-100", "status": "up"}),
    ],
)
def test_preferred_path_columns(
    runtime: Muninn, tail: str, fields: dict[str, str]
) -> None:
    """Keep the name and status separate after a wrapped tunnel."""
    command = "show l2vpn evpn vpws vc preferred-path"
    body = (
        _capture(command)
        .replace("Tunnel65537   ", "Tunnel123456789\n" + " " * 14)
        .replace("vc100    up", tail)
    )
    tunnels = runtime.parse("iosxe", command, body)["virtual_circuits"]["100"]
    assert tunnels["Tunnel123456789"] == {"source": 1, "target": 2, **fields}


def test_partial_summary(runtime: Muninn) -> None:
    """Distinguish missing interface data, a blank ESI, and a blank state."""
    command = "show l2vpn evpn esi-mlag summary"
    body = _capture(command).replace(", Source Interface : Loopback1", "")
    result = runtime.parse("iosxe", command, body.split("Interface")[0])
    assert "interfaces" not in result
    assert "source_interface" not in result["neighbors"]["10.0.1.13"]
    body = (
        body.replace("0150.F722.D491.0000.0600 Ready", " " * 25 + "Global Incomplete")
        .replace("Po5             ", "Port-channel12345\n" + " " * 16)
        .replace("0500 Ready", "0500")
    )
    ports = runtime.parse("iosxe", command, body)["interfaces"]
    assert ports["Port-channel6"] == {"state": "Global Incomplete"}
    assert ports["Port-channel12345"] == {"esi": "0170.1F53.9AB0.8000.0500"}


def test_binding_tail(runtime: Muninn) -> None:
    """A neighbor may be absent or wrapped below a long port name."""
    command = "show l2vpn evpn esi-mlag mac ip"
    body = (
        _capture(command)
        .replace("Po5:1400        10.0.1.14", "Fa0", 1)
        .replace("Po5:1400        ", "Port-channel123:1400\n" + " " * 67, 1)
    )
    macs = runtime.parse("iosxe", command, body)["vlans"]["1400"]
    assert macs["0020.0100.0001"]["103.10.0.97"] == {"interface": "FastEthernet0"}
    assert macs["001b.0100.0001"]["103.10.0.129"]["neighbor_ip"] == "10.0.1.14"
