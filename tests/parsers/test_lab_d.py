"""Regression tests for IOS-XR row boundaries and optional fields."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_NEXTHOPS = "show bgp ipv6 unicast nexthops"
_FLAPS = "show bgp ipv6 unicast flap-statistics"
_SSH = "show ssh history details"
_ADDRESS = "2001:db8:ff::3"


def _capture(command: str, case: str = "001") -> str:
    folder = _ROOT / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


def test_color_before_plain(runtime: Muninn) -> None:
    """Colored and uncolored references survive either order."""
    text = _capture(_NEXTHOPS)
    row = next(line for line in text.splitlines() if line.startswith(":: "))
    changed = text.replace(row, "", 1) + "\n" + row
    assert runtime.parse("iosxr", _NEXTHOPS, changed) == runtime.parse(
        "iosxr", _NEXTHOPS, text
    )


@pytest.mark.parametrize(
    ("command", "marker"),
    [(_NEXTHOPS, "C:10\n"), ("show mrib ipv6 route", "(*,ff05::10)\n")],
)
def test_wrapped_row(runtime: Muninn, command: str, marker: str) -> None:
    """Informational text does not end a wrapped row or start a new one."""
    text = _capture(command)
    assert marker in text
    changed = text.replace(marker, marker + "    New field: 9\n")
    assert runtime.parse("iosxr", command, changed) == runtime.parse(
        "iosxr", command, text
    )


@pytest.mark.parametrize(
    ("command", "case", "before", "after"),
    [
        (_NEXTHOPS, "001", "C:30", "C:10"),
        (_NEXTHOPS, "001", "2001:db8:ff::3 C:10\n", "2001:db8:ff::4 C:bad\n"),
        (_NEXTHOPS, "001", "C:20                 1/3", "C:20 1/bad"),
        (
            _NEXTHOPS,
            "001",
            "3/2    00:21:33 (Non)        1/3",
            "3/x 00:21:33 (Non) 1/3",
        ),
        (_NEXTHOPS, "001", "(Non)        1/3", "(Non)        1/x"),
        (_FLAPS, "001", "5     00:", "bad   00:"),
        (_FLAPS, "001", "65003 i", "65003 i\n*d unreadable row"),
        (_SSH, "001", "16:48:05", ""),
        (_SSH, "001", "16:48:05", "invalid"),
        (_SSH, "001", "Incoming Session", "Incoming Session\nbroken row"),
        (_SSH, "001", "1     ecdh", "X     ecdh"),
        (
            "show mrib ipv6 route",
            "001",
            "(*,ff05::10)\n",
            "(*,ff05::10)\n  Gi0/0 Flags: F, Up: 1d\n",
        ),
        ("show tacacs", "003", "on-hold=false", "on-hold=maybe"),
        ("show protocols bgp", "002", "None         No", "None         maybe"),
    ],
)
def test_unreadable_rows(
    runtime: Muninn, command: str, case: str, before: str, after: str
) -> None:
    """Do not discard damaged table rows or misinterpret binary states."""
    text = _capture(command, case)
    assert before in text
    with pytest.raises(ParseError):
        runtime.parse("iosxr", command, text.replace(before, after, 1))


def test_ipv6_missing_gateway(runtime: Muninn) -> None:
    """A missing gateway label does not turn IPv6 rows into IPv4."""
    text = _capture(_NEXTHOPS).replace("Gateway Address Family: IPv6 Unicast", "")
    text = text.replace("0.000 secs", "- secs", 1).replace(
        "10   e0800000", "--   e0800000"
    )
    family = runtime.parse("iosxr", _NEXTHOPS, text)["address_families"]["IPv6 Unicast"]
    assert "time_spent_seconds" not in family["processing"]["total"]
    row = family["nexthops"][_ADDRESS]["e0800000"]["colors"]["10"]
    assert "metric" not in row and row["notifications"] == "3/2"


def test_linked_nexthop_fields(runtime: Muninn) -> None:
    """Read bracketed encapsulations and reject a damaged count."""
    text = _capture(_NEXTHOPS + "_2001_db8_ff_3").replace("[]", "[A]\n    [B]")
    command = f"{_NEXTHOPS} {_ADDRESS}"
    result = runtime.parse("iosxr", command, text)
    assert result["vrfs"]["default"][_ADDRESS]["encapsulations"] == ["A", "B"]
    with pytest.raises(ParseError):
        runtime.parse("iosxr", command, text.replace("Count: 2", "Count: bad"))


@pytest.mark.parametrize("command", [_FLAPS, "show bgp ipv6 unicast dampened-paths"])
def test_wrapped_peer(runtime: Muninn, command: str) -> None:
    """The long From column can end before the statistics."""
    peer = "2001:db8:1234:5678:9abc:def0::3"
    text = _capture(command).replace("2001:db8:13::3", peer + "\n        ")
    peers = runtime.parse("iosxr", command, text)["networks"]["2001:db8:30::/64"]
    assert peers[peer]["reuse"] == "00:36:00"


def test_blank_flap_columns(runtime: Muninn) -> None:
    """Missing statistics leave a dotted AS path intact."""
    text = _capture(_FLAPS).replace("5     00:", "      00:")
    text = text.replace("00:36:00 65003", "         1.12 65003")
    peers = runtime.parse("iosxr", _FLAPS, text)["networks"]["2001:db8:30::/64"]
    assert peers["2001:db8:13::3"] == {
        "status": "*d",
        "duration": "00:08:55",
        "as_path": "1.12 65003",
        "origin": "i",
    }


def test_sparse_ssh_columns(runtime: Muninn) -> None:
    """Blank algorithms and end times leave adjacent fields intact."""
    text = (
        _capture(_SSH)
        .replace("ssh-ed25519", " " * 11, 1)
        .replace("01-01-27 16:48:05", "")
    )
    session = runtime.parse("iosxr", _SSH, text)["incoming"]["1"]
    assert "public_key" not in session and "end_time" not in session
    assert session["start_time"] == "01-01-27 16:48:04"
    assert session["in_cipher"] == "aes128-gcm@openssh.co"


def test_wrapped_ssh_algorithm(runtime: Muninn) -> None:
    """A long algorithm can push the remaining columns to the next line."""
    algorithm = "diffie-hellman-group-exchange-sha256"
    text = _capture(_SSH).replace("ecdh-sha2-nistp256", algorithm + "\n    ", 1)
    assert (
        runtime.parse("iosxr", _SSH, text)["incoming"]["1"]["key_exchange"] == algorithm
    )


def test_sparse_bgp_sources(runtime: Muninn) -> None:
    """Keep blank extended columns and a multi-word NSR state separate."""
    cmd = "show protocols bgp"
    text = _capture(cmd, "002").replace("00:21:31", " " * 8)
    text = text.replace("None         No", "Active Ready Yes", 1)
    text = text.replace("None         No", " " * 13 + "No")
    table = runtime.parse("iosxr", cmd, text)["bgp"]["65000"]["address_families"]
    assert table["IPv4 Unicast"]["source_details"] == {
        "10.255.0.2": {"nsr_state": "Active Ready", "gr_enabled": True},
        "10.255.0.3": {"state_last_update_received": "00:21:00", "gr_enabled": False},
    }


def test_wrapped_locator(runtime: Muninn) -> None:
    """A wrapped locator can lack a DR priority."""
    cmd = "show pim ipv6 interface detail"
    name = "srv6-very-long-locator-name"
    text = _capture(cmd).replace("srv6-LOC1", name + "\n")
    text = text.replace("off  0     30     1", "idle  -     30")
    entry = runtime.parse("iosxr", cmd, text)["vrfs"]["default"][name]
    assert entry["pim_status"] == "idle" and entry["address"] == "fcbb:bb00:1::"
    assert "dr_priority" not in entry and "neighbor_count" not in entry


def test_tacacs_hold(runtime: Muninn) -> None:
    """A hold state may be the only value on its line."""
    cmd = "show tacacs"
    text = _capture(cmd, "003").replace("idle-timeout=0 ", "")
    server = runtime.parse("iosxr", cmd, text)["servers"]["192.0.2.49/49"]
    assert server["on_hold"] is False and "idle_timeout" not in server


def test_empty_neighbor_column(runtime: Muninn) -> None:
    """A blank neighbor count leaves Hello and DR in their printed columns."""
    cmd = "show pim ipv6 interface detail"
    text = _capture(cmd).replace("off  0     30", "off        30")
    locator = runtime.parse("iosxr", cmd, text)["vrfs"]["default"]["srv6-LOC1"]
    assert "neighbor_count" not in locator
    assert locator["hello_interval"] == 30 and locator["dr_priority"] == 1
