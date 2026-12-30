"""Edge cases based on the IOS-XE L2 route and NVE captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import EmptyOutputError, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show l2route evpn mac",
        "show l2route evpn mac detail",
        "show l2route evpn mac ip",
        "show l2route evpn mac ip detail",
        "show l2route evpn default-gateway",
        "show l2route evpn imet",
        "show l2route evpn imet detail",
        "show l2route evpn peers",
        "show l2route evpn es",
        "show nve interface nve1 detail",
        "show nve vni 20011 detail",
    ],
)
def test_cli_boundaries(runtime: Muninn, command: str) -> None:
    """Ignore surrounding prompts, but report a malformed row after valid entries."""
    output = _capture(command)
    body = output.partition("\n")[2] if output.startswith("VTEP1#") else output
    session = f"leaf-1# {command}\n{body}\nleaf-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, output + "\nbroken row")


def test_mac_identity(runtime: Muninn) -> None:
    """Allow different Ethernet tags and reject repeated route identifiers."""
    command = "show l2route evpn mac"
    output = _capture(command)
    row = output.splitlines()[2]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + row)
    other = row.replace("0 L2VPN", "1 L2VPN")
    result = runtime.parse("iosxe", command, output + "\n" + other)
    assert set(result["evis"]["1"]) == {"0", "1"}


def test_missing_continuation(runtime: Muninn) -> None:
    """A trailing backslash must have a matching next hop."""
    command = "show l2route evpn default-gateway"
    output = _capture(command).split("\\\n")[0] + "\\"
    with pytest.raises(ParseError, match="Missing wrapped next hop"):
        runtime.parse("iosxe", command, output)


def test_filtered_routes(runtime: Muninn) -> None:
    """Resolve a full filter chain, including the detail suffix."""
    command = "show l2route evpn mac"
    query = (
        f"{command} topology 2:0 producer bgp next-hop 2.2.2.1"
        " mac-address 0012.0012.0012 esi 0000.0000.0000.0000.0000 detail"
    )
    output = _capture(command + " detail")
    assert runtime.parse("iosxe", query, output) == runtime.parse(
        "iosxe", command + " detail", output
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", query + " | include BGP", output)


def test_incomplete_interface(runtime: Muninn) -> None:
    """Keep an unfamiliar state without requiring counters or tunnel settings."""
    output = _capture("show nve interface nve1 detail").split("VNI number:")[0]
    output = output.replace("Oper Down", "Oper Pending").replace("4789", "-")
    entry = runtime.parse("iosxe", "show nve interface nve 1 detail", output)[
        "interfaces"
    ]["nve1"]
    assert entry["oper_state"] == "Pending"
    assert "vxlan_dport" not in entry
    assert "statistics" not in entry


def test_partial_vni(runtime: Muninn) -> None:
    """Allow a multiword state and no detail sections after the VNI row."""
    command = "show nve vni 20011 detail"
    output = _capture(command).split("L2CP VNI IRB")[0].replace("Up", "Admin Down")
    entry = runtime.parse("iosxe", command, output)["vnis"]["20011"]
    assert entry["vni_state"] == "Admin Down"
    assert "local_vtep_info" not in entry


def test_missing_route_count(runtime: Muninn) -> None:
    """Preserve an unfamiliar encapsulation with an unavailable route count."""
    command = "show l2route evpn peers"
    output = _capture(command).replace("MPLS          7", "Other         --")
    peer = runtime.parse("iosxe", command, output)["evis"]["2"]["0"]["BD-12"]["2.2.2.1"]
    assert peer == {"encapsulation": "Other", "uptime": "2d22h"}


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("show l2route evpn mac", "BD11:0"),
        ("show l2route evpn mac", "          0\n"),
        ("show l2route evpn mac ip", "V:20011 3.3.3.2"),
        ("show l2route evpn es", "V:0 10.0.0.12"),
        ("show l2route evpn es", "          0\n"),
        ("show l2route evpn peers", "2d22h"),
        ("show l2route evpn peers", "          7"),
        ("show nve vni 22222 detail", "BD Down/Re"),
        ("show nve vni 22222 detail", "L2CP"),
        ("show nve vni 20011 detail", "227.0.0.11"),
        ("show nve vni 20011 detail", "red"),
        ("show nve vni 20011 detail", "103572"),
        ("show nve interface nve1 detail", "4789"),
    ],
)
def test_blank_columns(runtime: Muninn, command: str, value: str) -> None:
    """Blanks and dashes omit the same field without moving neighboring values."""
    output = _capture(command)
    assert value in output
    token = value.strip()
    blank = output.replace(value, value.replace(token, " " * len(token)), 1)
    dash = output.replace(value, value.replace(token, "-"), 1)
    assert runtime.parse("iosxe", command, blank) == runtime.parse(
        "iosxe", command, dash
    )


def test_sparse_imet(runtime: Muninn) -> None:
    """Keep both proxy protocols together when the tunnel ID is blank."""
    command = "show l2route evpn imet"
    output = _capture(command).replace("2.2.2.2            IGMP", "IGMP, MLD".rjust(23))
    route = runtime.parse("iosxe", command, output)["evis"]["2"]["0"]["BGP"]["2.2.2.2"]
    assert route == {"type": 6, "label": 20012, "multicast_proxy": "IGMP, MLD"}


def test_missing_sequence(runtime: Muninn) -> None:
    """A word placeholder for the sequence number is separate from the hop."""
    command = "show l2route evpn mac"
    output = _capture(command).replace("BD11:0          0", "BD11:0    not set")
    entry = runtime.parse("iosxe", command, output)["evis"]["1"]["0"]["L2VPN"]
    assert entry["0011.0011.0011"] == {"next_hops": ["BD11:0"]}


def test_missing_hops(runtime: Muninn) -> None:
    """Omit placeholders in a list of next hops and on a wrapped row."""
    command = "show l2route evpn mac detail"
    output = _capture(command).replace("L:16 2.2.2.1,", "N/A,", 1)
    routes = runtime.parse("iosxe", command, output)["evis"]["2"]["0"]["BGP"]
    assert routes["0012.0012.0012"]["next_hops"] == ["L:17 5.5.5.1"]
    command = "show l2route evpn default-gateway"
    output = _capture(command).replace("Et0/1:11", "N/A")
    routes = runtime.parse("iosxe", command, output)["evis"]["1"]["0"]["L2VPN"]
    assert "next_hops" not in routes["aabb.0011.0011"]["FE80::A8BB:FF:FE11:11"]


def test_gateway_filter(runtime: Muninn) -> None:
    """The host and topology filter with ESI takes a bare MAC."""
    command = "show l2route evpn default-gateway"
    query = f"{command} host-ip 192.168.11.254 topology 1:0"
    args = "0011.0011.0011 esi 0000.0000.0000.0000.0000"
    assert runtime.parse("iosxe", f"{query} {args}", _capture(command))
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", f"{query} mac-address {args}", _capture(command))


def test_sparse_interface(runtime: Muninn) -> None:
    """Keep state and source name when other interface settings are missing."""
    command = "show nve interface nve1 detail"
    output = _capture(command).replace(", VxLAN dport: 4789", "")
    output = output.replace("1.1.1.2 vrf:0", " vrf:").replace("L3CP 30", "L3CP not set")
    entry = runtime.parse("iosxe", command, output)["interfaces"]["nve1"]
    assert entry["source_interface"] == {"name": "Loopback1"}
    assert entry["bgp_host_reachability"] == "Enabled"
    assert "vxlan_dport" not in entry
    assert "count" not in entry["vni_numbers"]["L3CP"]


def test_missing_states(runtime: Muninn) -> None:
    """Omit unavailable family states and down reasons."""
    command = "show nve vni 20011 detail"
    output = _capture(command).replace("IPv4 up, IPv6 up", "N/A")
    assert "irb_state" not in runtime.parse("iosxe", command, output)["vnis"]["20011"]
    command = "show nve vni 22222 detail"
    output = _capture(command).replace("VLAN/BD link down", "-")
    entry = runtime.parse("iosxe", command, output)["vnis"]["22222"]
    assert "-" not in entry["down_reasons"]


@pytest.mark.parametrize(
    ("command", "old", "new"),
    [
        ("show nve interface nve1 detail", "Tunnel0", "broken row"),
        ("show nve vni 20011 detail", "nve1       ", "broken row "),
        ("show nve vni 22222 detail", "BD Down/Re L2CP  N/A   CLI N/A", "broken row"),
        ("show nve vni 22222 detail", "\n\nL2CP VNI", "\n\nbroken row\nL2CP VNI"),
    ],
)
def test_malformed_nve(runtime: Muninn, command: str, old: str, new: str) -> None:
    """Reject invalid names, continuations, and data outside the reason block."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command).replace(old, new))


@pytest.mark.parametrize(
    "command",
    [
        "show l2route evpn mac",
        "show l2route evpn mac ip",
        "show l2route evpn default-gateway",
        "show l2route evpn imet",
        "show l2route evpn peers",
        "show l2route evpn es",
        "show l2route evpn multicast route",
        "show l2route evpn multicast smet",
    ],
)
def test_headings_only(runtime: Muninn, command: str) -> None:
    """A table without rows is empty rather than unreadable."""
    rows = _capture(command).splitlines()
    divider = next(i for i, row in enumerate(rows) if row.strip().startswith("---"))
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, "\n".join(rows[: divider + 1]))
