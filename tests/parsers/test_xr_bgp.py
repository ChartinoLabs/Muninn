"""IOS-XR BGP and MPLS variations on captured output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_INSTANCE = "show bgp instance default all all"
_ADVERTISED = _INSTANCE + " neighbors 10.10.10.107 advertised-routes"


def _capture(command: str) -> str:
    folder = (
        Path(__file__).parent
        / "cisco_iosxr"
        / command.replace(" ", "_").replace("/", "_")
    )
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("show bgp ipv4 unicast", "*>i50.1.1.5/32"),
        ("show bgp egress-engineering", "Label: 24002"),
        (_ADVERTISED, "10.8.8.8/32"),
        (_INSTANCE + " process detail", "Pool 300:"),
        ("show bgp l2vpn evpn summary", "50.1.1.4"),
        ("show bgp l2vpn evpn summary", "Speaker "),
        ("show cef ipv4 10.255.255.224/32 detail", "recursive                 drop"),
        ("show mpls forwarding prefix ipv4 unicast 10.0.0.12/32", "BE12"),
        ("show mpls label table private", "0     13"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, row: str) -> None:
    """Report broken rows even between valid entries."""
    text = _capture(command)
    line = next(line for line in text.splitlines() if row in line)
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, text.replace(line, "broken", 1))


def test_duplicate_advertisement(runtime: Muninn) -> None:
    """Keep distinct sources for one next hop and reject identical keys."""
    text = _capture(_ADVERTISED)
    row = next(line for line in text.splitlines() if "10.8.8.8/32" in line)
    duplicate = text.replace(row, row + "\n" + row)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxr", _ADVERTISED, duplicate)
    routes = runtime.parse(
        "iosxr", _ADVERTISED, duplicate.replace("Local", "10.1.1.1", 1)
    )
    table = routes["instances"]["default"]["address_families"]["IPv4 Unicast"]
    assert set(table["routes"]["10.8.8.8/32"]["10.10.10.108"]) == {"Local", "10.1.1.1"}


@pytest.mark.parametrize(
    "command",
    [
        "show bgp ipv6 all community 1234:1234 exact-match",
        "show bgp instance default vrf red ipv4 unicast",
        _INSTANCE + " neighbors detail extra",
        "show ip bgp bad",
    ],
)
def test_unsupported_forms(runtime: Muninn, command: str) -> None:
    """A different command's output cannot establish an unobserved layout."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxr", command, _capture("show bgp"))


@pytest.mark.parametrize(
    "command",
    [
        "show bgp",
        "show bgp egress-engineering",
        _INSTANCE,
        _ADVERTISED,
        _INSTANCE + " process detail",
        "show ip bgp 70.3.3.3/32",
        "show mpls label table private",
    ],
)
def test_trailing_prompt(runtime: Muninn, command: str) -> None:
    """A trailing XR prompt is outside the final table."""
    text = _capture(command)
    logged = (text.rstrip() + "\nRP/0/RP0/CPU0:r1#\n").replace("\n", "\r\n")
    assert runtime.parse("iosxr", command, logged) == runtime.parse(
        "iosxr", command, text
    )


def test_wrapped_columns(runtime: Muninn) -> None:
    """Wrapped paths can omit the metric or both optional columns."""
    text = _capture(_INSTANCE)
    row = next(line for line in text.splitlines() if line.startswith(" " * 47))
    text = text.replace(row, " " * 52 + "123      0 65107.65107 ?", 1)
    text = text.replace(row, " " * 61 + "0 65107.65107 ?", 1)
    table = runtime.parse("iosxr", _INSTANCE, text)["instances"]["default"]
    routes = table["address_families"]["IPv6 Unicast"]["routes"]
    hop = "2001:2001:2001:2001:2001::7"
    first = routes["10:10:10:7::/128"][hop][0]
    second = routes["2000:2000:2000:7777::/64"][hop][0]
    assert "metric" not in first and first["local_preference"] == 123
    assert "metric" not in second and "local_preference" not in second
    assert second["weight"] == 0 and second["as_path"] == "65107.65107"


def test_table_placeholders(runtime: Muninn) -> None:
    """Keep neighboring values when versions, totals or path weights are absent."""
    cmd = "show bgp ipv4 unicast"
    text = _capture(cmd).replace("version: 1230", "version: --")
    text = text.replace("0    100      0 ?", "N/A    100      - ?", 1).replace(
        "13 prefixes", "N/A prefixes"
    )
    table = runtime.parse("iosxr", cmd, text)["table"]
    assert "rd_version" not in table and table["main_routing_table_version"] == 1230
    assert "total_prefixes" not in table and table["total_paths"] == 18
    path = table["routes"]["10.1.16.0/21"]["50.1.1.4"][0]
    assert "metric" not in path and "weight" not in path
    assert path["local_preference"] == 100


def test_peer_set(runtime: Muninn) -> None:
    """Incomplete forwarding information belongs only to its own peer."""
    cmd = "show bgp egress-engineering"
    text = (
        _capture(cmd)
        .replace("Label: 24002", "Label: --")
        .replace("First Hop: 192.168.1.2", "First Hop: N/A")
    )
    text = text.replace("NHID: 3", "").replace("Remote ASN: 2", "Remote ASN: 1.101")
    peers = runtime.parse("iosxr", cmd, text)["peer_sets"]
    peer = peers["192.168.1.2/32"]
    assert peer["remote_as"] == "1.101" and peer["refcount"] == 3
    assert not {"label", "nhids", "first_hops"}.intersection(peer)
    assert peers["192.168.1.3/32"]["label"] == 24003


def test_advertisement_columns(runtime: Muninn) -> None:
    """A placeholder path has no origin. A malformed network is an error."""
    text = _capture(_ADVERTISED).replace("65108.65108?", "--", 1)
    instance = runtime.parse("iosxr", _ADVERTISED, text)["instances"]["default"]
    routes = instance["address_families"]["IPv4 Unicast"]["routes"]
    assert routes["10.8.8.8/32"]["10.10.10.108"]["Local"] == {}
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", _ADVERTISED, text.replace("10.8.8.8", "broken"))


def test_process_counts(runtime: Muninn) -> None:
    """Blank cells and placeholders leave the opposite column intact."""
    cmd = _INSTANCE + " process detail"
    text = _capture(cmd).replace("Restart count: 1", "").replace("2/2", "N/A/2")
    text = text.replace("215             214", "                214")
    text = text.replace("5               4", "5               -")
    text = text.replace("12.249   8", "12.249   -", 1)
    second = text.replace("0: 'default'", "1: 'blue'")
    instances = runtime.parse("iosxr", cmd, _capture(cmd) + "\n" + second)["instances"]
    assert instances["default"]["speakers"]["0"]["restart_count"] == 1
    speaker = instances["blue"]["speakers"]["0"]
    assert "restart_count" not in speaker
    assert speaker["pools"]["300"] == {"free": 214}
    assert speaker["messages"]["Updates"] == {"sent": 5}
    assert speaker["vrf_counts"]["Default VRFs"] == {
        "total": 1,
        "neighbors_configured": 2,
    }
    family = speaker["address_families"]["IPv4 Unicast"]
    event = family["threads"]["Import Thread"]["triggers"][0]
    assert "version" not in event and event["table_version"] == 8


def test_summary_continuation(runtime: Muninn) -> None:
    """Trailing headings do not extend a state or become a neighbor."""
    cmd = "show bgp l2vpn evpn summary"
    text = _capture(cmd).replace("Idle (Admin)", "Quiescing")
    table = runtime.parse("iosxr", cmd, text)["address_families"]["L2VPN EVPN"]
    assert table["neighbors"]["50.1.1.8"]["state_pfxrcd"] == "Quiescing"
    for suffix in ("Another heading", "    Another heading:", "\nAnother heading"):
        result = runtime.parse("iosxr", cmd, text.rstrip() + "\n" + suffix)
        assert result["address_families"]["L2VPN EVPN"] == table
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", cmd, text + "50.1.1.9  0  100 broken\n")
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", cmd, text.replace("63471", "broken"))


def test_full_label_columns(runtime: Muninn) -> None:
    """A long owner or state can leave just one separating space."""
    cmd = "show mpls label table private"
    owner = "LSD(A)".ljust(32)
    name = "LSD(A)" + "x" * 25
    text = _capture(cmd).replace(owner + "InUse  Yes", name + " Active Yes", 1)
    row = runtime.parse("iosxr", cmd, text)["0"]["0"]
    assert row[name] == {"state": "Active", "rewrite": "Yes"}


@pytest.mark.parametrize(
    "command",
    [
        "show cef ipv4 10.255.255.224/32 detail",
        "show mpls forwarding prefix ipv4 unicast 10.0.0.12/32",
    ],
)
def test_invalid_prompt(runtime: Muninn, command: str) -> None:
    """A hash at the end of a malformed row does not make it a prompt."""
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, _capture(command) + "\nbroken row #")


def test_prefix_unknown_lines(runtime: Muninn) -> None:
    """Keep parsing header and path data around unmodeled XR details."""
    cmd = "show ip bgp 70.3.3.3/32"
    text = _capture(cmd)
    extra = text.replace("  Path #1", "  Not advertised to any peer\n  Path #1")
    extra = extra.replace(
        "      Origin IGP", "      Connector: type: 1\n      Origin IGP"
    )
    assert runtime.parse("iosxr", cmd, extra) == runtime.parse("iosxr", cmd, text)


def test_update_groups_and_dotted_as(runtime: Muninn) -> None:
    """Group IDs belong to the advertisement. The AS path can also be dotted."""
    cmd = "show bgp vrf blue ipv4 unicast 70.3.3.3/32"
    text = _capture("show ip bgp 70.3.3.3/32").replace("0.2 ", "0.1 0.3 ")
    text = text.replace("Advertised to", "Advertised IPv4 Unicast paths to")
    result = runtime.parse("iosxr", cmd, text.replace("7000,", "1.101,"))
    path = result["paths"]["1"]
    assert result["advertised_update_groups"] == ["0.1", "0.3"]
    assert path["advertised_update_groups"] == ["0.1", "0.3"]
    assert path["as_path"] == "1.101"
