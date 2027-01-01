"""Check IOS-XR interface selectors and OSPFv3 database boundaries."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_DATABASE = _ROOT / "show_ospfv3_database/002_two_areas/input.txt"


def test_interface_selector(runtime: Muninn) -> None:
    """A space after the interface type leaves the output unchanged."""
    raw = (
        _ROOT / "show_interfaces_GigabitEthernet0_0_0_0/001_up/input.txt"
    ).read_text()
    expected = runtime.parse("ios-xr", "show interfaces", raw)
    command = "show interfaces GigabitEthernet 0/0/0/0"
    assert runtime.parse("ios-xr", command, raw) == expected


@pytest.mark.parametrize("state", ["administratively disabled", "suspended", "not set"])
def test_rate_state(runtime: Muninn, state: str) -> None:
    """Keep the complete rate state and omit an unset value."""
    raw = (_ROOT / "show_interfaces_Loopback0/001_disabled_rates/input.txt").read_text()
    edited = raw.replace("disabled.", state + ".")
    result = runtime.parse("ios-xr", "show interfaces Loopback0", edited)
    entry = result["interfaces"]["Loopback0"]
    if state == "not set":
        assert "data_rate_state" not in entry
    else:
        assert entry["data_rate_state"] == state


@pytest.mark.parametrize("suffix", ["brief", "description", "summary", "accounting"])
def test_other_commands(runtime: Muninn, suffix: str) -> None:
    """Other interface commands still select their own parsers."""
    (base,) = runtime.registry.get_parser_candidates("ios-xr", "show interfaces")
    (other,) = runtime.registry.get_parser_candidates(
        "ios-xr", f"show interfaces {suffix}"
    )
    assert other.parser_cls is not base.parser_cls


@pytest.mark.parametrize("suffix", ["location 0/RP0/CPU0", "summary 1", "Gi0/0/0/0|i"])
def test_non_interface(runtime: Muninn, suffix: str) -> None:
    """Keywords with numeric arguments and pipes are not interface selectors."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("ios-xr", f"show interfaces {suffix}")


@pytest.mark.parametrize(
    ("marker", "replacement"),
    [
        ("6          2", "6          unreadable"),
        ("6          2", "6          -2"),
        ("1381        0x80000001 6", "broken      malformed"),
        ("10.255.0.1      1381        0x80000001 6", "1381 0x80000001 6"),
        ("1339        0x80000001", "1_2 0x80000001"),
        ("10.255.0.2      1339", "10.255.0.999 1339"),
        ("2001:db8:13::/64", "2001:db8:13::"),
        ("2001:db8:98::/48", "2001:db8:98::/129"),
        ("2001:db8:99::/48", "2001:db8:99::/48 extra"),
    ],
)
def test_invalid_lsa(runtime: Muninn, marker: str, replacement: str) -> None:
    """Identify a malformed row even when the other LSAs are readable."""
    raw = _DATABASE.read_text()
    row = next(line for line in raw.splitlines() if marker in line)
    broken = row.replace(marker, replacement)
    with pytest.raises(ParseError, match=re.escape(broken)):
        runtime.parse("ios-xr", "show ospfv3 database", raw.replace(row, broken, 1))


def test_missing_router_count(runtime: Muninn) -> None:
    """A placeholder leaves the link ID and other columns intact."""
    edited = _DATABASE.read_text().replace("6          2", "6          not set", 1)
    result = runtime.parse("ios-xr", "show ospfv3 database", edited)
    net = result["processes"]["1"]["areas"]["0"]["Net"]
    assert net["10.255.0.1"]["6"] == {"age": 1381, "sequence_number": "0x80000001"}


@pytest.mark.parametrize("destination", ["broken", "10.255.0.999"])
def test_inter_area_router_id(runtime: Muninn, destination: str) -> None:
    """An unreadable destination cannot be mistaken for a link interface."""
    raw = (_ROOT / "show_ospfv3_database/003_inter_area_router/input.txt").read_text()
    broken = f"184483843  {destination}"
    edited = raw.replace("184483843  10.255.0.3", broken, 1)
    with pytest.raises(ParseError, match=re.escape(broken)):
        runtime.parse("ios-xr", "show ospfv3 1 database", edited)


def test_external_prefix_scope(runtime: Muninn) -> None:
    """Repeated prefixes from different routers survive, exact duplicates fail."""
    raw = _DATABASE.read_text()
    row = raw.splitlines()[-1]
    second = row.replace("10.255.0.2", "10.255.0.1")
    command = "show ospfv3 1 database"
    result = runtime.parse("ios-xr", command, raw + "\n" + second)
    external = result["processes"]["1"]["external"]
    assert (
        external["10.255.0.1"]["2001:db8:98::/48"]
        == external["10.255.0.2"]["2001:db8:98::/48"]
    )
    with pytest.raises(ParseError, match=re.escape(row)):
        runtime.parse("ios-xr", command, raw + "\n" + row)


def test_unrelated_lines(runtime: Muninn) -> None:
    """Ignore informational lines and rows under other LSA headings."""
    raw = _DATABASE.read_text()
    command = "show ospfv3 database"
    edited = raw.replace("\n10.255.", "\nRevision 2 0x0023 active\n10.255.")
    edited = edited.replace(
        "Link count  Bits", "Link count  Bits\nRevision 2 0x0023 2001:db8::/32"
    )
    edited = edited.replace(
        "Rtr count", "Rtr count\n10.2.3.4 42 packets received\nNet Link States Summary"
    )
    edited += "\nOther Link States (Area 1)\n" + raw.splitlines()[-1]
    assert runtime.parse("ios-xr", command, edited) == runtime.parse(
        "ios-xr", command, raw
    )
