"""Edge cases for IOS-XE tenant OMP tables."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_PEERS = "show tenant BLUE omp peers"
_ROUTES = "show tenant BLUE omp routes advertised"


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize("command", [_PEERS, _ROUTES])
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Report a malformed row even when the remaining rows are valid."""
    output = _capture(command).replace("---\n", "---\nbad row\n", 1)
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize("command", [_PEERS, _ROUTES])
def test_duplicate_row(runtime: Muninn, command: str) -> None:
    """Reject a repeated peer address or VPN and prefix pair."""
    output = _capture(command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_down_peer(runtime: Muninn) -> None:
    """Retain a down peer that has never been up."""
    output = _capture(_PEERS).replace("up       0:21:24:40", "down     never")
    peer = runtime.parse("iosxe", _PEERS, output)["peers"]["169.254.10.7"]
    assert peer["state"] == "down"
    assert peer["uptime"] == "never"


def test_prefix_in_two_vpns(runtime: Muninn) -> None:
    """A repeated prefix in a different VPN belongs to both VPNs."""
    output = _capture(_ROUTES).replace("10.204.4.0/24", "10.154.5.0/24")
    vpns = runtime.parse("iosxe", _ROUTES, output)["vpns"]
    assert vpns["4"] == vpns["5"] == ["10.154.5.0/24"]


def test_released_peers(runtime: Muninn) -> None:
    """Keep the released command tolerant of extra text, but not repeated peers."""
    command = "show sdwan omp peers"
    output = _capture(command)
    extra = output + "\nextra text\n"
    assert runtime.parse("iosxe", command, extra) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, extra + output.splitlines()[-1])


def test_placeholder_region(runtime: Muninn) -> None:
    """Omit a region printed as a placeholder."""
    command = "show sdwan omp peers"
    directory = Path(__file__).parent / "iosxe" / "show_sdwan_omp_peers"
    output = (directory / "002_tenant_format/input.txt").read_text()
    peers = runtime.parse("iosxe", command, output.replace("None", "--"))["peers"]
    assert "region_id" not in peers["10.8.1.82"]


def test_sparse_peer(runtime: Muninn) -> None:
    """Keep an idle peer with blank IDs and no uptime or counters."""
    output = _capture(_PEERS).replace(
        "1         1         26        up       0:21:24:40       114/0/114",
        "-                   26        waiting-for-peer",
    )
    peer = runtime.parse("iosxe", _PEERS, output)["peers"]["169.254.10.7"]
    assert peer == {"type": "vsmart", "site_id": 26, "state": "waiting-for-peer"}


def test_partial_counters(runtime: Muninn) -> None:
    """Keep the sent count after a blank uptime and missing installed count."""
    output = _capture(_PEERS).replace(
        "0:21:24:40       114/0/114", " " * 17 + "7/N/A/2"
    )
    peer = runtime.parse("iosxe", _PEERS, output)["peers"]["169.254.10.7"]
    assert "uptime" not in peer
    assert peer["routes"] == {"received": 7, "sent": 2}


@pytest.mark.parametrize("peer_type", ["longtype", "extendedtype\n"])
def test_peer_width(runtime: Muninn, peer_type: str) -> None:
    """Separate full or wrapped columns without losing the state or IDs."""
    output = _capture(_PEERS).replace("vsmart  ", peer_type)
    output = output.replace("26        up       ", "4294945506restoring")
    peer = runtime.parse("iosxe", _PEERS, output)["peers"]["169.254.10.7"]
    assert peer["type"] == peer_type.strip() and peer["domain_id"] == 1
    assert peer["site_id"] == 4294945506 and peer["state"] == "restoring"
    assert peer["uptime"] == "0:21:24:40"
