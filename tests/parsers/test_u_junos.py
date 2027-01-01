"""Junos BGP summary regressions using captured peer and table rows."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_OS = "juniper_junos"
_SUMMARY = "show bgp summary"
_INSTANCE = "show bgp summary instance VRF-TEST001"
_ROOT = Path(__file__).parent / _OS / "show_bgp_summary"


def _capture() -> str:
    raw = (_ROOT / "004_inline_counts/input.txt").read_text()
    return raw.partition("\n")[2]


@pytest.mark.parametrize("command", [_SUMMARY, _INSTANCE])
def test_unknown_lines(runtime: Muninn, command: str) -> None:
    """Ignore unrelated lines even inside wrapped table and peer rows."""
    output = "Threading mode: BGP I/O\n" + _capture()
    lines = output.replace("2001:20::2", "2001:20::2\n").splitlines()
    extra = (
        "\nPeer statistics enabled\nWidget count: 5\nUpdates: 10/30\n"
        "12:30:00 update completed\nRouting: 1 2 3 4 5 6\n"
    )
    edited = extra.join(["", *lines, ""])
    assert runtime.parse(_OS, command, edited) == runtime.parse(_OS, command, output)


def test_summary_boundaries(runtime: Muninn) -> None:
    """Allow surrounding notices but reject unreadable peers even after a blank."""
    output = _capture()
    expected = runtime.parse(_OS, _SUMMARY, output)
    wrapped = (
        f"BGP is running in routing-instance R1.\nNotice: new feature\n{output}"
        "\nNote: BGP convergence in progress\n\nAdditional information\nadmin@router>"
    )
    assert runtime.parse(_OS, _SUMMARY, wrapped) == expected
    row = "192.0.2.2 65000.1 broken"
    with pytest.raises(ParseError, match=re.escape(row)):
        runtime.parse(_OS, _SUMMARY, output + "\n\n" + row)


def test_global_table_without_heading(runtime: Muninn) -> None:
    """Keep the wrapped tables the global parser read without a heading."""
    output = _capture()
    shortened = re.sub(r"^Table .*\n", "", output, flags=re.M)
    assert runtime.parse(_OS, _SUMMARY, shortened) == runtime.parse(
        _OS, _SUMMARY, output
    )


@pytest.mark.parametrize("command", [_SUMMARY, _INSTANCE])
def test_peer_text(runtime: Muninn, command: str) -> None:
    """A slash in a state word does not introduce prefix counters."""
    output = (
        "Threading mode: Unknown\n"
        "Default eBGP mode: advertise - not set, receive - accept\n"
        + _capture().replace("5 Establ", "never Idle/Policy")
    )
    result = runtime.parse(_OS, command, output)
    assert result["threading_mode"] == "Unknown"
    assert result["default_ebgp_mode"] == {"receive": "accept"}
    peer = result["neighbors"]["2001:20::2"]
    assert peer["state"] == "Idle/Policy"
    assert peer["last_up_down"] == "never"


def test_global_unknown_state(runtime: Muninn) -> None:
    """Keep the global parser's required state string as printed."""
    output = _capture().replace("5 Establ", "not set Unknown")
    peer = runtime.parse(_OS, _SUMMARY, output)["neighbors"]["2001:20::2"]
    assert peer["last_up_down"] == "not set"
    assert peer["state"] == "Unknown"


@pytest.mark.parametrize("command", [_SUMMARY, _INSTANCE])
def test_asdot_peer(runtime: Muninn, command: str) -> None:
    """An asdot peer owns its RIB even when the previous peer has the same RIB."""
    output = (_ROOT / "003_all_peers/input.txt").read_text()
    output = output.replace(
        "Groups:", "Default eBGP mode: advertise - accept, receive - reject\nGroups:"
    )
    output = output.replace("10.169.14.249        65151", "192.0.2.2   65000.1")
    output = output.replace("Active\n", "Establ\n  inet.0: 5/6/6/0\n", 1)
    output = output.replace("10.189.5.240", "fe80::1%ge-0/0/0.0")
    result = runtime.parse(_OS, command, output + "\n{master:0}")
    assert result["default_ebgp_mode"] == {"advertise": "accept", "receive": "reject"}
    peers = result["neighbors"]
    assert len(peers) == 19
    assert peers["10.49.216.179"]["peer_as"] == (
        65171 if command == _SUMMARY else "65171"
    )
    assert peers["10.169.14.240"]["ribs"]["inet.0"]["active"] == 682
    assert peers["192.0.2.2"]["peer_as"] == "65000.1"
    assert peers["192.0.2.2"]["ribs"]["inet.0"]["active"] == 5
    assert peers["fe80::1%ge-0/0/0.0"]["state"] == "Connect"


@pytest.mark.parametrize("command", [_SUMMARY, _INSTANCE])
@pytest.mark.parametrize("accepted", [True, False])
def test_mixed_tables(runtime: Muninn, command: str, accepted: bool) -> None:
    """Follow the heading for both named RIBs and inline counts."""
    output = re.sub(r"inet6\.0\s+0\s+0", "bgp.l3vpn.0 2 2", _capture(), count=1)
    output = re.sub(r"9 0/0/0/0\s+0/0/0/0", "38:25 2/3/3/0", output)
    output = output.replace(
        "inet6.0: 0/0/0/0", "VPN-AB.inet.0: 1/4/3/2\n  bgp.l3vpn.0: 2/3/3/0"
    )
    if not accepted:
        output = (
            output.replace("/Accepted", "").replace("/3/0", "/0").replace("/3/2", "/2")
        )
    result = runtime.parse(_OS, command, output)
    assert result["tables"]["inet.0"]["total_paths"] == 0
    assert result["tables"]["bgp.l3vpn.0"]["active_paths"] == 2
    peers = result["neighbors"]
    assert peers["10.145.0.2"]["state"] == ("2/3/3/0" if accepted else "2/3/0")
    ribs = peers["2001:20::2"]["ribs"]
    assert ribs["bgp.l3vpn.0"]["received"] == 3
    expected = {"active": 1, "received": 4, "damped": 2}
    if accepted:
        expected["accepted"] = 3
    assert ribs["VPN-AB.inet.0"] == expected


@pytest.mark.parametrize("command", [_SUMMARY, _INSTANCE])
@pytest.mark.parametrize(
    ("old", "new", "bad"),
    [
        ("inet.0", "inet.0 16 16 x 0 0 0", "16 16 x"),
        ("inet.0", "1 2 3 4 5 6 7\ninet.0", "1 2 3 4 5 6 7"),
        ("inet6.0", "inet.0", "inet.0"),
        ("2001:20::2", "10.145.0.2", "10.145.0.2"),
        ("3          2", "65000..1 2", "65000..1"),
        ("10.145.0.2", "inet.0: 1/2/3/4\n10.145.0.2", "inet.0:"),
        ("5 Establ", "5 Establ\n192.0.2.2 broken peer", "192.0.2.2 broken peer"),
        ("1           5 Establ", "            5 Establ", "2001:20::2"),
        ("inet6.0:", "inet6.0: 1/2/3/4\n  inet6.0:", "inet6.0:"),
        ("inet6.0: 0/0/0/0", "inet6.0: 0/0/0", "inet6.0:"),
        ("9 0/0/0/0", "9 1/2/3", "9 1/2/3"),
        ("5 Establ", "5 -/-", "5 -/-"),
        ("9 0/0/0/0", "0/0/0/0", "10.145.0.2"),
        ("/Accepted", "", "10.145.0.2"),
    ],
)
def test_invalid_row(
    runtime: Muninn, command: str, old: str, new: str, bad: str
) -> None:
    """Reject malformed, orphaned, and duplicate rows at the source."""
    output = _capture().replace(old, new, 1)
    with pytest.raises(ParseError, match=re.escape(bad)):
        runtime.parse(_OS, command, output)
