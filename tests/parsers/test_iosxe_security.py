"""Check security table errors and VRF command dispatch."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"


@pytest.mark.parametrize(
    ("command", "fixture"),
    [
        ("show cts sxp connections vrf Blue", "show_cts_sxp_connections/001_speakers"),
        (
            "show cts role-based sgt-map vrf Blue all",
            "show_cts_role-based_sgt-map_all/001_ipv4",
        ),
    ],
)
def test_vrf(runtime: Muninn, command: str, fixture: str) -> None:
    """Use the same schema for a VRF query without inventing a VRF field."""
    case = _ROOT / fixture
    result = runtime.parse("ios-xe", command, (case / "input.txt").read_text())
    assert result == json.loads((case / "expected.json").read_text())


@pytest.mark.parametrize(
    ("fixture", "prefix"),
    [
        ("show_port-security/001_ports", "Te2/0/4"),
        ("show_port-security_address/002_mixed", "100"),
        ("show_cts_role-based_sgt-map_all/001_ipv4", "100.1.1.0"),
        ("show_cts_sxp_connections_brief/002_ipv4", "10.100.123.1 "),
        ("show_cts_environment-data/001_installed_list", "2-12:"),
    ],
)
def test_invalid_row(runtime: Muninn, fixture: str, prefix: str) -> None:
    """Reject repeated keys and unreadable data inside valid tables."""
    case = _ROOT / fixture
    command = case.parent.name.replace("_", " ")
    output = (case / "input.txt").read_text()
    row = next(line for line in output.splitlines() if line.strip().startswith(prefix))
    for extra, error in [(row, "Duplicate"), ("bad row", "bad row")]:
        with pytest.raises(ParseError, match=error):
            runtime.parse("ios-xe", command, output.replace(row, row + "\n" + extra, 1))


def test_pac_aid(runtime: Muninn) -> None:
    """The repeated AID inside PAC-Info must agree with the outer key."""
    output = (_ROOT / "show_cts_pacs/001_trustsec/input.txt").read_text()
    with pytest.raises(ParseError, match="Inconsistent PAC"):
        runtime.parse("ios-xe", "show cts pacs", output.replace("1100", "2200", 1))


def test_down_connection(runtime: Muninn) -> None:
    """Keep a new status when negotiation and TCP details are absent."""
    text = (_ROOT / "show_cts_sxp_connections/002_both/input.txt").read_text()
    output = (
        text.split("Conn status")[0]
        + "Conn status : Waiting for peer\n"
        + text[text.index("Total num") :]
    )
    result = runtime.parse("ios-xe", "show cts sxp connections", output)
    assert result["connections"]["10.1.1.2"]["10.1.1.1"] == {
        "status": "Waiting for peer"
    }


def test_wrapped_lists(runtime: Muninn) -> None:
    """Associate continued capabilities and descriptors with the same peer."""
    text = (_ROOT / "show_cts_sxp_connections/002_both/input.txt").read_text()
    output = text.replace("IPv4-IPv6-Subnet", "IPv4,\n IPv6,\n Subnet").replace(
        " 2(Listener)", "\n 2(Listener)"
    )
    result = runtime.parse("ios-xe", "show cts sxp connections", output)
    entry = result["connections"]["10.1.1.2"]["10.1.1.1"]
    assert entry["capability"] == "IPv4, IPv6, Subnet"
    assert entry["roles"]["Listener"]["tcp_conn_fd"] == 2


def test_incomplete_environment(runtime: Muninn) -> None:
    """Keep free-text state and omit absent tables and timers."""
    text = (
        _ROOT / "show_cts_environment-data/001_installed_list/input.txt"
    ).read_text()
    output = text.split("Last status")[0].replace("COMPLETE", "Awaiting initial data")
    assert runtime.parse("ios-xe", "show cts environment-data", output) == {
        "current_state": "Awaiting initial data"
    }
