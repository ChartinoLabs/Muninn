"""Edge cases for IOS-XE NAT, NTP, and dynamic tracking reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    folder = command.replace(" ", "_").replace(":", "_").replace("/", "_")
    return next(
        (Path(__file__).parent / "iosxe" / folder).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("show nat64 statistics prefix stateful 1001::/96", "Packets dropped"),
        ("show ip nat redundancy", "20.20.120.1"),
        ("show nat66 nd", "2001:4888:AFFB:1202::/112"),
        ("show nat64 map-t", "Contiguous-ports 64"),
        ("show ip nat limits all-host", "15.0.0.5"),
        ("show ntp config", "10.16.2.2"),
        ("show track dynamic", "Route Map"),
    ],
)
def test_bad_row(command: str, value: str) -> None:
    """Report the malformed row even when the rest of the capture parses."""
    output = _capture(command).replace(value, "bad row", 1)
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, output)


@pytest.mark.parametrize(
    ("command", "address"),
    [
        ("show nat66 nd", "2001:4888:41:1011:404:1:0:1"),
        ("show nat64 map-t", "2001:DA8:B001::"),
        ("show nat64 statistics prefix stateful 1001::/96", "1001::"),
    ],
)
def test_invalid_ipv6(command: str, address: str) -> None:
    """Hex digits and a colon alone do not establish a valid IPv6 address."""
    with pytest.raises(ParseError, match="bad:bad"):
        Muninn.parse("iosxe", command, _capture(command).replace(address, "bad:bad"))


@pytest.mark.parametrize(
    ("command", "address"),
    [
        ("show ip nat redundancy", "103.150.160.2"),
        ("show ip nat limits all-host", "15.0.0.5"),
        ("show ntp config", "10.16.2.2"),
        ("show nat64 map-t", "202.1.0.128"),
    ],
)
def test_invalid_ipv4(command: str, address: str) -> None:
    """Reject a malformed address even if the rest of the row looks valid."""
    with pytest.raises(ParseError, match="999.0.0.1"):
        Muninn.parse("iosxe", command, _capture(command).replace(address, "999.0.0.1"))


def test_prefix_counters() -> None:
    """An omitted counter is different from a repeated counter with no value."""
    command = "show nat64 statistics prefix stateful 1001::/96"
    output = _capture(command).replace("Packets dropped: 0", "")
    stats = Muninn.parse("iosxe", command, output)["prefix_statistics"]["1001::/96"]
    assert stats == {
        "packets_translated_ipv4_to_ipv6": 0,
        "packets_translated_ipv6_to_ipv4": 0,
    }
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, output + "Packets translated (IPv4 -> IPv6): -")


def test_sparse_redundancy() -> None:
    """The numeric columns follow the name even when it wraps or is blank."""
    command = "show ip nat redundancy"
    name = "hsrp_lan_201" * 4
    output = (
        _capture(command)
        .replace("NONE", "    ", 1)
        .replace("NONE         0", "NONE          ")
        .replace("hsrp_lan_201", name + "\r\n")
        .replace("hsrp_lan_202         0         1", "hsrp_lan_202         1234")
    )
    entries = Muninn.parse("iosxe", command, output)["ip_address"]
    assert entries["103.150.160.2"] == {"id": 0, "use_count": 1}
    assert entries["20.20.120.1"] == {"use_count": 1}
    assert entries["201.201.1.200"] == {
        "redundancy_name": name,
        "id": 0,
        "use_count": 1,
    }
    assert entries["202.202.1.200"] == {"redundancy_name": "hsrp_lan_202", "id": 1234}


@pytest.mark.parametrize("state", ["Down", "Pending"])
def test_dynamic_state(state: str) -> None:
    """A dynamic object can have a state without counters or tracking clients."""
    command = "show track dynamic"
    output = _capture(command).split("2 changes")[0].replace("Up", state)
    assert Muninn.parse("iosxe", command, output)["tracks"]["20"] == {
        "track_type": "Service-Chain",
        "state": state,
    }


@pytest.mark.parametrize("track_type", ["", "not set"])
def test_dynamic_placeholders(track_type: str) -> None:
    """Keep state and count when the type, time, and route map are unavailable."""
    command = "show track dynamic"
    output = (
        _capture(command)
        .replace("Service-Chain", track_type)
        .replace("16:33:53", "not set")
        .replace("Route Map 0", "Route Map not set")
    )
    assert Muninn.parse("iosxe", command, output)["tracks"]["20"] == {
        "state": "Up",
        "change_count": 2,
    }


def test_duplicate_changes() -> None:
    """Never assemble one history from two incomplete change lines."""
    command = "show track dynamic"
    output = _capture(command).replace(
        "16:33:53", "-\n    - changes, last change never"
    )
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, output)


def test_ntp_wrapped_vrf() -> None:
    """A server on the continuation line stays in its VRF."""
    command = "show ntp config"
    name = "management" * 3
    output = _capture(command).replace("VRF1", name + "\r\n")
    assert "10.64.4.4" in Muninn.parse("iosxe", command, output)["vrfs"][name]
    with pytest.raises(ParseError, match="Missing NTP server VRF"):
        Muninn.parse("iosxe", command, output.replace(name, "-"))


def test_ntp_scope() -> None:
    """The same server can appear once per scope."""
    command = "show ntp config"
    output = _capture(command).replace("10.64.4.4", "10.4.1.1")
    result = Muninn.parse("iosxe", command, output)
    assert "10.4.1.1" in result["servers"]
    assert "10.4.1.1" in result["vrfs"]["VRF1"]
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, output.replace("vrf VRF1 ", ""))


def test_map_domains() -> None:
    """Keep partial domains separate and reject duplicate numbers."""
    command = "show nat64 map-t"
    output = _capture(command)
    partial = output.split("Basic-mapping-rule")[0]
    domains = Muninn.parse(
        "iosxe", command, output + partial.replace("Domain 1", "Domain 2")
    )["domains"]
    assert "basic_mapping_rule" in domains["1"]
    assert "basic_mapping_rule" not in domains["2"]
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, output + partial)


def test_limit_placeholder() -> None:
    """A missing limit must not hide the zero miss count."""
    command = "show ip nat limits all-host"
    output = _capture(command).replace("100 ", "N/A ")
    host = Muninn.parse("iosxe", command, output)["hosts"]["15.0.0.5"]
    assert host == {"use_count": 1, "miss_count": 0}


def test_sparse_limits_without_total() -> None:
    """Preserve blank middle and final columns and omit a missing footer."""
    command = "show ip nat limits all-host"
    output = _capture(command).split("Total")[0]
    row = next(line for line in output.splitlines() if "15.0.0.5" in line)
    output = output.replace("1          0", "           0")
    output += row.replace("15.0.0.5", "15.0.0.6").rstrip(" 0")
    assert Muninn.parse("iosxe", command, output) == {
        "hosts": {
            "15.0.0.5": {"max_entries": 100, "miss_count": 0},
            "15.0.0.6": {"max_entries": 100, "use_count": 1},
        }
    }
    with pytest.raises(ParseError, match="garbage"):
        Muninn.parse("iosxe", command, _capture(command) + "\ngarbage")


@pytest.mark.parametrize(
    "command",
    ["show nat64 map-t domain 1", "show nat64 statistics prefix stateful 1001::/96"],
)
def test_no_pipe(command: str) -> None:
    """A pipe cannot be part of the argument."""
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + "|count", _capture(command))
