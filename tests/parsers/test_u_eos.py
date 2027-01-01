"""EOS BGP summary columns and path boundaries, using edits to captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_EOS = "arista_eos"
_IPV4 = "show ip bgp summary"
_IPV6 = "show ipv6 bgp summary"
_DETAIL = "show ip bgp detail"


def _capture(command: str, case: str = "001_basic") -> str:
    folder = Path(__file__).parent / _EOS / command.replace(" ", "_")
    return (folder / case / "input.txt").read_text()


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_description_column(runtime: Muninn, command: str) -> None:
    """Read multiword and blank descriptions independently in each VRF."""
    output = _capture(_IPV4, "004_vrf_descriptions").replace("BAZ", "   ")
    output = output.replace("FOO-BAR-PRIMARY", "uplink 2 to RTR#3")
    output = output.replace("Idle(NoIf)", "Waiting").replace("5000", "1.101")
    first, second = "10.255.255.221", "10.255.255.191"
    if command == _IPV6:
        output = output.replace(first, "2001:db8:c0de::1").replace(second, "fe80::2")
        output = output.replace("10.255.254.217", "2001:DB8::3")
        first, second = "2001:db8:c0de::1", "fe80::2"
    raw = output + output.replace("VRF default", "VRF RED")
    result = runtime.parse(_EOS, command + " vrf all", raw)
    assert result == runtime.parse(_EOS, command, raw)
    for vrf in ("default", "RED"):
        peers = result["vrfs"][vrf]["neighbors"]
        assert len(peers) == 3
        assert peers[first]["description"] == "uplink 2 to RTR#3"
        assert peers[first]["remote_as"] == ("1.101" if command == _IPV6 else 65637)
        assert peers[second]["state"] == "Waiting"
        assert "description" not in peers[second]
        assert "prefix_received" not in peers[second]
        assert "prefixes_received" not in peers[second]


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_prefix_columns(runtime: Muninn, command: str) -> None:
    """Align a lone accepted count and flag unreadable counts in described rows."""
    raw = _capture(_IPV4, "004_vrf_descriptions")
    if command == _IPV6:
        raw = raw.replace("10.255.255.", "2001:db8::").replace("10.255.254.", "fe80::")
    blank = raw.replace("121    76", "       76")
    peers = runtime.parse(_EOS, command + " vrf default", blank)["vrfs"]["default"][
        "neighbors"
    ]
    first = next(iter(peers.values()))
    key = "prefix" if command == _IPV6 else "prefixes"
    assert key + "_received" not in first
    assert first[key + "_accepted"] == 76
    with pytest.raises(ParseError, match="FOO-BAR-PRIMARY.*broken"):
        runtime.parse(_EOS, command, raw.replace("121    76", "121    broken"))


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_bad_neighbor(runtime: Muninn, command: str) -> None:
    """A malformed row or duplicate address cannot erase a peer."""
    raw = _capture(command)
    row = raw.splitlines()[-1]
    for bad in (row.replace("184", "bad"), row.split()[0], row):
        with pytest.raises(ParseError) as exc:
            runtime.parse(_EOS, command, raw + "\n" + bad)
        assert bad in str(exc.value)


@pytest.mark.parametrize(
    ("hop", "peer"),
    [("fe80::1", "2001:db8::2"), ("FE80::1", "10.10.25.2"), ("10.10.25.2", "::1")],
)
def test_ipv6_path(runtime: Muninn, hop: str, peer: str) -> None:
    """Either address can be IPv6 while the router ID stays IPv4."""
    raw = _capture(_DETAIL).replace("10.10.25.2 from 10.10.25.2", f"{hop} from {peer}")
    raw = raw.replace(
        "      Rx SAFI:", "      Large Community: 2:12800:0\n      Rx SAFI:", 1
    )
    prefix = runtime.parse(_EOS, _DETAIL, raw)["vrfs"]["default"]["prefixes"][
        "10.103.1.0/24"
    ]
    assert prefix["path_count"] == len(prefix["paths"]) == 2
    first, second = prefix["paths"]
    assert first["large_communities"] == "2:12800:0"
    assert "large_communities" not in second
    assert (second["next_hop"], second["peer"], second["router_id"]) == (
        hop,
        peer,
        "10.10.1.1",
    )
    assert second["communities"].endswith("1000:17055")


@pytest.mark.parametrize("end", [4, 9])
def test_truncated_paths(runtime: Muninn, end: int) -> None:
    """Check the count even when no path lines remain."""
    raw = "\n".join(_capture(_DETAIL).splitlines()[:end])
    with pytest.raises(ParseError, match="Paths: 2 available"):
        runtime.parse(_EOS, _DETAIL, raw)


def test_missing_as_path(runtime: Muninn) -> None:
    """A second next hop cannot overwrite the first even without a count."""
    lines = _capture(_DETAIL).splitlines()
    del lines[9], lines[3]
    with pytest.raises(ParseError, match="10.10.25.2 from"):
        runtime.parse(_EOS, _DETAIL, "\n".join(lines))


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("10.10.25.2 from", "bad::hop from"),
        ("from 10.10.25.2", "from invalid"),
        ("metric 0,", "metric bad,"),
        ("Origin INCOMPLETE, metric", "Origin INCOMPLETE, invalid"),
        ("Proto: Connected", "Proto:"),
        ("Rx SAFI: Unicast", "Rx SAFI:"),
        ("10.104.1.0/24", "broken-prefix"),
        ("10.104.1.0/24", "10.104.1.0/99"),
    ],
)
def test_bad_path_data(runtime: Muninn, before: str, after: str) -> None:
    """Reject malformed detail lines even without a path count."""
    raw = (
        _capture(_DETAIL).replace(" Paths: 2 available\n", "").replace(before, after, 1)
    )
    with pytest.raises(ParseError) as exc:
        runtime.parse(_EOS, _DETAIL, raw)
    assert after in str(exc.value)


@pytest.mark.parametrize("command", [_IPV4, _IPV6, _DETAIL])
def test_informational_lines(runtime: Muninn, command: str) -> None:
    """Keep skipping unrelated information and terminal prompts."""
    raw = _capture(command)
    extra = (
        f"192.0.2.1# {command}\n{raw}\n  Additional information\n"
        "Last update from 192.0.2.3 3 seconds ago\nNext update at 10:23:32\n192.0.2.1#"
    )
    assert runtime.parse(_EOS, command, extra) == runtime.parse(_EOS, command, raw)


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_unknown_summary_lines(runtime: Muninn, command: str) -> None:
    """Skip headings and counters without breaking a wrapped peer."""
    raw = _capture(command)
    address = raw.splitlines()[2].split()[0]
    edited = raw.replace(address, f"Statistics:\n{address}\n  Messages    5    7\n")
    assert runtime.parse(_EOS, command, edited) == runtime.parse(_EOS, command, raw)


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_full_or_wrapped_description(runtime: Muninn, command: str) -> None:
    """Keep a full description with its own peer even across a line break."""
    raw = _capture(_IPV4, "003_descriptions")
    address = "192.0.2.2" if command == _IPV4 else "::1"
    for description, gap in (
        ("Transit to regional hub 2", ""),
        ("Long-Transit-Neighbor-Description", "\nWidget count: 5\n" + " " * 27),
    ):
        edited = raw.replace(
            "RTR2                     192.0.2.2", description + gap + address
        )
        peers = runtime.parse(_EOS, command, edited)["vrfs"]["default"]["neighbors"]
        assert peers[address]["description"] == description
        assert peers[address]["msg_sent"] == 152
    wrapped = raw.replace("192.0.2.2 ", address + "\n    ")
    peers = runtime.parse(_EOS, command, wrapped)["vrfs"]["default"]["neighbors"]
    assert peers[address]["description"] == "RTR2"
    long_name = "Long-Transit-Neighbor-Description"
    shifted = raw.replace("RTR2                     ", long_name + " ")
    edited = shifted.replace("192.0.2.2 ", "192.0.2.2\nWidget count: 5\n    ")
    assert runtime.parse(_EOS, command, edited) == runtime.parse(_EOS, command, shifted)
    with pytest.raises(ParseError, match="bad"):
        runtime.parse(_EOS, command, shifted.replace("149", "bad", 1))


def test_blank_description_after_information(runtime: Muninn) -> None:
    """Keep informational text out of the next peer's blank description."""
    raw = _capture(_IPV4, "004_vrf_descriptions").replace(
        "  BAZ", "  Last update from 192.0.2.1\n     "
    )
    peers = runtime.parse(_EOS, _IPV4, raw)["vrfs"]["default"]["neighbors"]
    assert "description" not in peers["10.255.255.191"]


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_split_state_and_optional_counts(runtime: Muninn, command: str) -> None:
    """Keep state reasons and lone counts in the right columns."""
    raw = _capture(_IPV4, "004_vrf_descriptions")
    raw = raw.replace("Idle(NoIf)", "Idle (NoIf)").replace("121    76", "not set 76")
    raw = raw.replace("Estab   13     12", "WaitingForUpdates 13")
    peers = runtime.parse(_EOS, command, raw)["vrfs"]["default"]["neighbors"]
    key = "prefix" if command == _IPV6 else "prefixes"
    assert peers["10.255.255.191"]["state"] == "Idle (NoIf)"
    assert key + "_received" not in peers["10.255.255.221"]
    assert peers["10.255.255.221"][key + "_accepted"] == 76
    assert peers["10.255.254.217"][key + "_received"] == 13


@pytest.mark.parametrize("command", [_IPV4, _IPV6])
def test_unreadable_neighbor_cells(runtime: Muninn, command: str) -> None:
    """Report broken rows even when no valid address remains."""
    raw = _capture(command)
    row = raw.splitlines()[-1]
    for bad in (
        row.replace(row.split()[0], "garbage"),
        row.replace(row.split()[0], ":::"),
    ):
        with pytest.raises(ParseError) as exc:
            runtime.parse(_EOS, command, raw + "\n" + bad)
        assert bad in str(exc.value)


def test_path_placeholders(runtime: Muninn) -> None:
    """Omit placeholders without losing the rest of a path or its routes."""
    raw = _capture(_DETAIL).replace("Paths: 2 available", "Paths: - available", 1)
    raw = raw.replace("metric 0,", "metric N/A,", 1).replace(
        "Rx SAFI: Unicast", "Rx SAFI: --", 1
    )
    raw = raw.replace("4 Contributing routes:", "- Contributing routes:", 1)
    prefixes = runtime.parse(_EOS, _DETAIL, raw)["vrfs"]["default"]["prefixes"]
    prefix = prefixes["10.103.1.0/24"]
    assert "path_count" not in prefix
    first, second = prefix["paths"]
    assert "metric" not in first and "rx_safi" not in first
    assert first["igp_metric"] == 1 and second["metric"] == 0
    aggregate = prefixes["10.105.1.0/24"]["paths"][0]
    assert "contributing_route_count" not in aggregate
    assert len(aggregate["contributing_routes"]) == 4


def test_detail_as_numbers(runtime: Muninn) -> None:
    """Keep dotted local AS numbers and grouped AS path segments."""
    raw = _capture(_DETAIL).replace("number 103", "number 1.101")
    raw = raw.replace("6333 623566", "(6333 623566)", 1)
    vrf = runtime.parse(_EOS, _DETAIL, raw)["vrfs"]["default"]
    assert vrf["local_as"] == 65637 and vrf["local_as_asdot"] == "1.101"
    assert vrf["prefixes"]["10.103.1.0/24"]["paths"][0]["as_path"].startswith(
        "(6333 623566)"
    )


def test_unknown_detail_lines(runtime: Muninn) -> None:
    """Keep path and route ownership across unrelated lines at any indent."""
    raw = _capture(_DETAIL)
    edited = raw.replace(
        "    10.10.23.2 from", "  Update from peer (new)\n    10.10.23.2 from"
    )
    edited = edited.replace(
        "          Community:", "Widget count: 5\n          Community:"
    )
    assert runtime.parse(_EOS, _DETAIL, edited) == runtime.parse(_EOS, _DETAIL, raw)


def test_missing_prefix_paths(runtime: Muninn) -> None:
    """A truncated prefix without a count must still report the missing paths."""
    raw = _capture(_DETAIL).split(" Paths: 2 available", 1)[0]
    with pytest.raises(ParseError, match="10.103.1.0/24"):
        runtime.parse(_EOS, _DETAIL, raw)
