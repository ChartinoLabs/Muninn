"""Edge cases for IOS-XE LISP registration and subscription output."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError

_IOSXE = Path(__file__).parent / "iosxe"
_SITE = "show lisp instance-id 101 ethernet server detail"
_SERVER = "show lisp instance-id 4100 ethernet server subscription"
_REVERSE = "show lisp instance-id 1031 ethernet server reverse-address-resolution"
_AWAY = "show lisp instance-id 4100 ipv4 away"
_DB = "show lisp instance-id 5000 ipv4 database config-propagation 88.88.0.0/16"
_FWD = "show lisp instance-id 101 ipv4 forwarding eid remote"
_PEERS = "show lisp 0 instance-id 101 ethernet subscriber"
_CLIENT = "show lisp instance-id 1023 ethernet subscription"
_DETAIL = "show lisp instance-id 4100 ethernet subscription address-resolution detail"
_LOOKUP = _REVERSE.replace("lisp ", "lisp 0 ") + " aabb.cc00.ca00"


def _capture(command: str) -> str:
    return next(
        (_IOSXE / command.replace(" ", "_").replace("/", "-")).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize("command", [_SITE, _SERVER, _REVERSE, _LOOKUP])
def test_bad_row(runtime: Muninn, command: str) -> None:
    """A malformed row cannot disappear from an otherwise valid table."""
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, _capture(command) + "\nunreadable row")


def test_duplicate_prefix(runtime: Muninn) -> None:
    """A second registration for the same key cannot overwrite the first."""
    output = _capture(_SERVER).rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", _SERVER, output + "\n" + output.splitlines()[-1])


def test_down_locator(runtime: Muninn) -> None:
    """Keep a down locator and omit its unreported weight."""
    output = _capture(_SITE).replace("up ", "down ").replace("10/10", "10/-")
    result = runtime.parse("iosxe", _SITE.replace("detail", "name Shire"), output)
    prefix = result["sites"]["Shire"]["instances"]["101"]["any-mac"]
    locator = prefix["etrs"]["11.11.11.11:33079"]["locators"]["11.11.11.11"]
    assert locator["state"] == "down"
    assert locator["priority"] == 10
    assert "weight" not in locator


def test_multiple_subscribers(runtime: Muninn) -> None:
    """A subscriber can appear without an index or xTR-ID."""
    command = _SERVER + " address-resolution detail"
    output = _capture(command)
    peer = next(line for line in output.splitlines() if "Subscriber 100." in line)
    output = output.replace(peer, peer.replace("45646", "45647") + "\n" + peer)
    lookup = (
        "show lisp eid-table vlan 101 ethernet server subscription address-resolution"
    )
    result = runtime.parse("iosxe", lookup + " 192.168.1.3/32", output)
    prefixes = result["routers"]["0"]["4100"]["prefixes"]
    subscribers = prefixes["192.168.1.3/32"]["subscribers"]
    assert subscribers["100.11.11.11:45647"] == {}
    assert subscribers["100.11.11.11:45646"]["subscriber_index"] == 5


@pytest.mark.parametrize(
    "command",
    [_SERVER, _SERVER + " address-resolution detail", _CLIENT, _DETAIL, _REVERSE],
)
def test_second_instance(runtime: Muninn, command: str) -> None:
    """A repeated prefix or endpoint belongs to its own printed IID."""
    body = _capture(command)
    if body.startswith(("show ", "msmr11#", "xtr11#")):
        body = body.split("\n", 1)[1]
    iid = command.split("instance-id ")[1].split()[0]
    output = body.rstrip() + "\n" + body.replace(iid, "9999")
    tables = runtime.parse("iosxe", command, output)["routers"]["0"]
    assert tables[iid] == tables["9999"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, body.rstrip() + "\n" + body)


def test_away_vrfs(runtime: Muninn) -> None:
    """Keep a shared prefix in two VRFs, even with a missing count."""
    body = _capture(_AWAY).rstrip()
    other = body.replace("default", "blue").replace("Entries: 1", "Entries: -")
    tables = runtime.parse("iosxe", _AWAY, body + "\n" + other)["routers"]["0"]["4100"]
    assert tables["blue"] == {"prefixes": tables["default"]["prefixes"]}


@pytest.mark.parametrize(
    ("command", "token"),
    [
        (_SITE, "up"),
        (_DB, "cfg-intf"),
        (_DB, "Yes"),
        (_SERVER, "never"),
        (_CLIENT, "00:13:06"),
        (_DETAIL, "Subs Acked"),
        (_FWD, "0x00000000"),
        (_AWAY, "00:00:25"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, token: str) -> None:
    """A blank keeps adjacent values in the same columns as an explicit dash."""
    body = _capture(command)
    blank = body.replace(token, " " * len(token))
    marked = body.replace(token, "-".ljust(len(token)))
    assert runtime.parse("iosxe", command, blank) == runtime.parse(
        "iosxe", command, marked
    )


def test_missing_totals_and_wrapped_peer(runtime: Muninn) -> None:
    """Keep wrapped and untyped subscribers without deriving a count."""
    peer = "2001:db8:1234:5678:1234:5678:1234:5678.54087"
    body = _capture(_PEERS).replace("total 1", "total N/A")
    body = body.replace("66.66.66.66:54087", peer + "\n")
    body = body.rstrip().removesuffix("IID")
    assert runtime.parse("iosxe", _PEERS, body) == {
        "subscribers": {peer: {"type": "IID"}, "77.77.77.77:54123": {}}
    }


def test_subscription_placeholders(runtime: Muninn) -> None:
    """Neither count is required when the CLI leaves it blank."""
    body = (
        _capture(_SERVER).replace("1 entries", "-- entries").rstrip().removesuffix("2")
    )
    table = runtime.parse("iosxe", _SERVER, body)["routers"]["0"]["4100"]
    assert "entries" not in table
    assert "subscribers" not in table["prefixes"]["aacc.ccaa.cc00/48"]


def test_counter_separator(runtime: Muninn) -> None:
    """The slash within N/A does not separate the packet and byte counts."""
    body = _capture(_FWD).replace("0/0\n192", "3/N/A\n192")
    entry = runtime.parse("iosxe", _FWD, body)["prefixes"]["0.0.0.0/0"]
    assert entry["packets"] == 3
    assert "bytes" not in entry


@pytest.mark.parametrize("command", [_REVERSE, _REVERSE + " aabb.cc00.c900"])
def test_wrapped_hosts(runtime: Muninn, command: str) -> None:
    """Only real addresses in a continuation list should survive."""
    body = _capture(command)
    without_ipv4 = body.replace("192.168.3.2", "N/A")
    result = runtime.parse("iosxe", command, without_ipv4)
    assert "N/A" not in str(result)
    assert "2001:192:168:3::2" in str(result)
    for invalid in ("bad-host", "2001:192:168:3::2"):
        with pytest.raises(ParseError, match=invalid):
            runtime.parse("iosxe", command, body.replace("192.168.3.2", invalid))


def test_vrf_selector(runtime: Muninn) -> None:
    """The explicit locator VRF form applies to an address lookup."""
    command = (
        "show lisp instance-id 101 ethernet server address-resolution 192.168.1.72"
    )
    selector = command.replace("lisp ", "lisp locator-table vrf blue ")
    output = _capture(command)
    assert runtime.parse("iosxe", selector, output) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", selector.replace("192.168.1.72", "detail"), output)


def test_full_width_subscriber(runtime: Muninn) -> None:
    """A peer that fills its column can touch the type."""
    peer = "2001:db8:1:2:3:4:5:6.12345"
    body = _capture(_PEERS).replace("66.66.66.66:54087         ", peer)
    assert runtime.parse("iosxe", _PEERS, body)["subscribers"][peer]["type"] == "IID"


@pytest.mark.parametrize(
    ("command", "field"),
    [
        ("show lisp instance-id 7000 ipv4 database config-propagation", "10/50"),
        (_SERVER + " address-resolution", "00:00:07"),
        (_CLIENT + " address-resolution", "00:13:06"),
    ],
)
def test_shifted_columns(runtime: Muninn, command: str, field: str) -> None:
    """Keep sparse rows aligned even under a wider subscription header."""
    body = _capture(command)
    if command.endswith("address-resolution"):
        heading = next(line for line in body.splitlines() if line.startswith("Prefix "))
        label = "Registration" if "Registration" in heading else "Created"
        body = body.replace(heading, heading.replace(label, "        " + label))
    expected = runtime.parse("iosxe", command, body.replace(field, "-"))
    assert (
        runtime.parse("iosxe", command, body.replace(field, " " * len(field)))
        == expected
    )
