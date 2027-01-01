"""IOS-XR forwarding and LDP cases outside the captured layouts."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_CEF = "show cef 10.255.0.3/32 detail"


def _capture(command: str, case: str = "001") -> str:
    folder = command.replace(" ", "_").replace("/", "_").replace(":", "-")
    directory = Path(__file__).parent / "cisco_iosxr" / folder
    (path,) = directory.glob(f"{case}_*/input.txt")
    return path.read_text()


def test_explicit_backup_type(runtime: Muninn) -> None:
    """Keep a printed protection mechanism with the path type."""
    text = _capture(_CEF).replace("backup [flags", "backup (TI-LFA) [flags")
    paths = runtime.parse("iosxr", _CEF, text)["paths"]
    assert paths["0"]["path_type"] == "backup (TI-LFA)"


@pytest.mark.parametrize(
    ("command", "case", "before"),
    [
        ("show cef 10.255.0.2/32 detail", "002", ", receive adjacency"),
        (_CEF, "001", "    0     Y"),
        ("show mpls label table detail", "003", "  (SR Adj Segment IPv6"),
        ("show mpls label table private", "001", "0     13"),
        ("show mpls ldp neighbor detail", "002", "      2001:db8:12::2"),
        ("show mpls ldp neighbor detail", "002", "      GigabitEthernet"),
        ("show mpls ldp ipv6 bindings", "001", "No local binding"),
        ("show mpls ldp ipv6 discovery detail", "001", "          Source address"),
    ],
)
def test_unknown_detail(runtime: Muninn, command: str, case: str, before: str) -> None:
    """Unrelated lines neither end a block nor become entries."""
    text = _capture(command, case)
    assert before in text
    notes = (
        "      New counter: 5\n      Note\n"
        "      Status: Y is available\n      Version 2 is now active\n"
        "              Note:  extra info\n"
    )
    extra = text.replace(before, notes + before, 1)
    assert runtime.parse("iosxr", command, extra) == runtime.parse(
        "iosxr", command, text
    )


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("show cef ipv4 10.255.255.224/32 detail", "    0     Y"),
        ("show mpls label table private", "0     13"),
    ],
)
def test_truncated_row(runtime: Muninn, command: str, row: str) -> None:
    """A row with its identifiers but missing columns is still an error."""
    text = _capture(command)
    line = next(line for line in text.splitlines() if line.startswith(row))
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, text.replace(line, row + " broken", 1))


@pytest.mark.parametrize(
    ("command", "row"),
    [
        (_CEF, "    0     Y"),
        ("show mpls label table detail", "0     24000"),
    ],
)
def test_damaged_identifier(runtime: Muninn, command: str, row: str) -> None:
    """Other columns still identify a row with a damaged first column."""
    text = _capture(command)
    assert row in text
    with pytest.raises(ParseError, match="broken"):
        runtime.parse(
            "iosxr", command, text.replace(row, row.replace("0", "broken", 1))
        )


def test_receive_short_prefix_length(runtime: Muninn) -> None:
    """The attached entry gives the prefix length even without traffic details."""
    command = "show cef 10.255.0.2/32 detail"
    text = _capture(command, "002")
    detail = next(line for line in text.splitlines() if "traffic index" in line)
    result = runtime.parse("iosxr", command, text.replace(detail, ""))
    assert result["prefix_length"] == 32
    assert "traffic_index" not in result


@pytest.mark.parametrize("value", ["--", "not set", "unknown"])
def test_accounting_placeholder(runtime: Muninn, value: str) -> None:
    """Missing accounting status is omitted."""
    command = "show cef ipv6 2001:db8:30::/64 detail"
    text = _capture(command).replace("Accounting: Disabled", f"Accounting: {value}")
    assert "accounting" not in runtime.parse("iosxr", command, text)


def test_missing_hash_bucket(runtime: Muninn) -> None:
    """A blank bucket leaves three recognizable columns."""
    text = _capture(_CEF).replace("    0     Y", "          Y")
    with pytest.raises(ParseError, match="GigabitEthernet"):
        runtime.parse("iosxr", _CEF, text)


def test_full_continuation_columns(runtime: Muninn) -> None:
    """A full owner and state still own the following SRGB details."""
    command = "show mpls label table detail"
    owner = "BGP-VPNv4(A):bgp-default"
    name = owner.ljust(31, "x")
    text = _capture(command, "003").replace(
        owner.ljust(32) + "InUse  No", name + " Active No"
    )
    entries = runtime.parse("iosxr", command, text)["0"]["16000"]
    assert entries[name]["kind"] == "Lbl-blk SRGB"
    assert "kind" not in entries["ISIS(A):CORE"]
    with pytest.raises(ParseError, match="Active"):
        runtime.parse("iosxr", command, text.replace("Active No", "Active"))
    damaged = text.replace(
        "0     13      LSD(A)".ljust(46) + "InUse  Yes",
        f"broken     13      {name} Active Yes",
    )
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxr", command, damaged)


def test_missing_continuation_owner(runtime: Muninn) -> None:
    """A blank owner cannot pass its details to the previous owner."""
    command = "show mpls label table detail"
    owner = "BGP-VPNv4(A):bgp-default"
    text = _capture(command, "003").replace(owner, " " * len(owner), 1)
    with pytest.raises(ParseError, match="InUse"):
        runtime.parse("iosxr", command, text)


def test_neighbor_slot_path(runtime: Muninn) -> None:
    """Keep interface sources with nonnumeric slot components."""
    command = "show mpls ldp neighbor detail"
    name = "MgmtEth0/RP0/CPU0/0"
    text = _capture(command, "002").replace("GigabitEthernet0/0/0/0", name, 1)
    peer = runtime.parse("iosxr", command, text)["10.255.0.2:0"]
    assert peer["discovery_sources"]["IPv4"]["interfaces"] == [name]


def test_bound_address_placeholder(runtime: Muninn) -> None:
    """Keep the other addresses when a cell is unavailable."""
    command = "show mpls ldp neighbor detail"
    text = _capture(command, "002").replace("2001:db8:20::1", "--")
    peer = runtime.parse("iosxr", command, text)["10.255.0.2:0"]
    assert peer["bound_addresses"]["IPv6"] == [
        "2001:db8:12::2",
        "2001:db8:23::2",
        "2001:db8:ff::2",
    ]
