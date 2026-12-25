"""Boundary cases derived from IOS-XE forwarding captures."""

import re
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_IOSXE = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    folder = _IOSXE / command.replace(" ", "_").replace("/", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show ip cef 10.16.2.2 detail",
        "show ip cef internal",
        "show ipv6 cef",
        "show ipv6 cef summary",
        "show cef path sets summary",
        "show adjacency summary",
        "show ipv6 neighbors detail",
        "show ip rsvp fast-reroute",
        "show ip rsvp neighbor",
        "show cef interface GigabitEthernet0/0",
        "show cef state capabilities",
        "show ip virtual-reassembly GigabitEthernet0/0/2",
        "show ip cef exact-route 10.1.1.1 20.1.1.1",
    ],
)
def test_terminal_and_unreadable_row(runtime: Muninn, command: str) -> None:
    """A successful first entry cannot hide a broken row."""
    raw = _capture(command).rstrip().removesuffix("PE1#")
    body = re.sub(r"^(?:\S+#)?show .+\n", "", raw.strip())
    session = f"R1# {command}\n{body}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == runtime.parse(
        "iosxe", command, raw
    )
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, raw + "\n  broken row")


def test_incomplete_neighbor(runtime: Muninn) -> None:
    """Keep a down neighbor even without an age or MAC address."""
    raw = _capture("show ipv6 neighbors detail").replace(
        "0 fa16.3eff.f3dc  REACH", "- -- DOWN", 1
    )
    result = runtime.parse("iosxe", "show ipv6 neighbors detail", raw)
    ports = result["neighbors"]["FE80::F816:3EFF:FEFF:F3DC"]
    assert ports["GigabitEthernet2.90"] == {"trlv": 0, "state": "DOWN"}
    with pytest.raises(ParseError, match="Duplicate neighbor"):
        runtime.parse(
            "iosxe", "show ipv6 neighbors detail", raw.replace("Gi2.110", "Gi2.90")
        )


def test_internal_table(runtime: Muninn) -> None:
    """A VRF summary can report the default table's maximum path count."""
    raw = _capture("show ipv6 route summary")
    command = "show ipv6 route vrf demo2 summary internal"
    raw = raw.replace("default(0)", "demo2(1E000004)").replace("65001", "1.101")
    second = raw.replace("demo2", "demo3").replace("paths is 16", "paths is --")
    output = f"R1# {command}\n{raw}\n{second}\nR1#"
    tables = runtime.parse("iosxe", command, output)["tables"]
    assert tables["demo2"]["table_id"] == "1E000004"
    assert tables["demo2"]["default_maximum_paths"] == 16
    assert "default_maximum_paths" not in tables["demo3"]
    assert all("1.101" in t["processes"]["bgp"] for t in tables.values())
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, raw.replace("1512", "broken row"))


def test_rsvp_empty_and_down(runtime: Muninn) -> None:
    """A down LSP carries data even when the backup is absent."""
    command = "show ip rsvp fast-reroute"
    raw = _capture(command)
    empty = "\n".join(
        line for line in raw.splitlines() if not line.startswith("Bender")
    )
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, empty)
    raw = raw.replace("Tu232:3       Ready", "-             Down")
    result = runtime.parse("iosxe", command, raw)
    entry = result["p2p"]["Bender_08_t13"]["TenGigabitEthernet0/0/8"]
    assert entry["state"] == "Down"
    assert "backup_tunnel" not in entry and "backup_label" not in entry


@pytest.mark.parametrize("command", ["show ip cef summary", "show ipv6 route summary"])
def test_released_summary(runtime: Muninn, command: str) -> None:
    """Additional text and out-of-order counters still parse on released forms."""
    raw = _capture(command).replace("running", "running.")
    expected = runtime.parse("iosxe", command, raw)
    if "status" in expected:
        assert expected["status"].endswith("running.")
        raw = raw.replace(" Table id 0x0\n", "") + "\n Table id 0x0"
    raw = (
        "R1# " + raw + "\nAdditional information\nR1#"
        if "cef" in command
        else ("Progress report\n" + raw + "\nAdditional information\nR1#")
    )
    assert runtime.parse("iosxe", command, raw) == expected


def test_blank_neighbor_fields(runtime: Muninn) -> None:
    """Wrapped addresses and blank columns keep the state and age aligned."""
    command = "show ipv6 neighbors detail"
    raw = _capture(command).replace("F3DC ", "F3DC\n ", 1)
    raw = raw.replace("5e00.c0ff.0209  STALE", " " * 16 + "DORMANT")
    ports = runtime.parse("iosxe", command, raw)["neighbors"][
        "FE80::5C00:C0FF:FEFF:209"
    ]
    assert ports["GigabitEthernet3.115"] == {"trlv": 0, "age": 20, "state": "DORMANT"}


def test_blank_timers(runtime: Muninn) -> None:
    """One RSVP timer can be blank on either side."""
    command = "show ip rsvp neighbor"
    raw = _capture(command).replace("00:03:45", " " * 8).replace("00:03:21  \n", "\n")
    peers = runtime.parse("iosxe", command, raw)["neighbors"]
    assert peers["192.1.1.2"] == {
        "encapsulation": "Raw IP",
        "time_since_message_sent": "00:03:24",
    }
    assert peers["193.1.1.2"] == {
        "encapsulation": "Raw IP",
        "time_since_message_received": "00:03:24",
    }


def test_rsvp_columns(runtime: Muninn) -> None:
    """Keep the final type even when the backup, state, and level are blank."""
    command = "show ip rsvp fast-reroute"
    raw = _capture(command).split("P2MP")[0]
    raw = raw.replace("Bender_08_t13             ", "x" * 26)
    raw = raw.replace("Tu232:3       Ready  any-unl", " " * 28)
    raw = raw.replace("Bender_08_t14 ", "y" * 40 + "\n")
    result = runtime.parse("iosxe", command, raw)
    assert "p2mp" not in result and "y" * 40 in result["p2p"]
    assert result["p2p"]["x" * 26]["TenGigabitEthernet0/0/8"] == {
        "bandwidth_bps": "250M",
        "bandwidth_type": "G",
        "type": "Nhop",
    }


def test_cef_interface(runtime: Muninn) -> None:
    """A wrapped, down interface can omit its interface number and VC."""
    command = "show cef interface GigabitEthernet0/0"
    raw = _capture(command).replace(" is up (if_number 6)", "\n is idle (if_number -)")
    raw = raw.replace("VC -1", "VC --")
    port = runtime.parse("iosxe", command, raw)["interfaces"]["GigabitEthernet0/0"]
    assert port["status"] == "idle" and port["slot_unit"] == 0
    assert "if_number" not in port and "vc" not in port


@pytest.mark.parametrize(
    ("command", "before", "after", "key"),
    [
        (
            "show adjacency summary",
            "epoch:        2",
            "epoch:        --",
            "database_epoch",
        ),
        (
            "show ip cef exact-route 10.1.1.1 20.1.1.1",
            ", addr 172.27.0.1",
            "",
            "address",
        ),
    ],
)
def test_missing_fields(
    runtime: Muninn, command: str, before: str, after: str, key: str
) -> None:
    """Omit unavailable database epochs and unreported adjacency addresses."""
    raw = _capture(command).replace(before, after)
    assert key not in runtime.parse("iosxe", command, raw)


def test_missing_counts(runtime: Muninn) -> None:
    """Retain the set ID and sibling counters around a missing count."""
    command = "show cef path sets summary"
    raw = _capture(command).replace("Num Paths 1", "Num Paths N/A", 1)
    assert runtime.parse("iosxe", command, raw)["path_sets"]["0x00000004"] == {}
    command = "show ipv6 cef summary"
    raw = _capture(command).replace("(19/0", "(--/0").replace("0 (19", "- (19")
    table = runtime.parse("iosxe", command, raw)["vrfs"]["Default"]
    assert "forwarding" not in table and "epoch" not in table
    assert table["non_forwarding"] == 0 and table["epoch_entries"] == 19


def test_inactive_families(runtime: Muninn) -> None:
    """Treat an explicitly empty family list as empty."""
    command = "show cef state capabilities"
    raw = _capture(command).replace(
        "IPv4 IPv6 Binding-Label\n  Distributed", "none\n  Distributed"
    )
    assert runtime.parse("iosxe", command, raw)["active_address_families"] == []
    raw = re.sub(r"(?m)^  Active address families:.+\n", "", raw)
    assert "active_address_families" not in runtime.parse("iosxe", command, raw)


def test_partial_internal_prefix(runtime: Muninn) -> None:
    """Read an unfamiliar action without a source or local label count."""
    command = "show ip cef internal"
    raw = _capture(command).replace("sources: Spc", "").replace("drop", "punt")
    raw = raw.replace("1 local label", "-- local label")
    prefixes = runtime.parse("iosxe", command, raw)["vrfs"]["Default"]["prefixes"]
    assert "sources" not in prefixes["0.0.0.0/8"]
    assert prefixes["0.0.0.0/8"]["output_chain"]["action"] == "punt"
    assert "local_label_count" not in prefixes["10.36.3.3/32"]["feature_space"]


def test_missing_forwarding_values(runtime: Muninn) -> None:
    """Keep paths even when the outgoing interface is missing."""
    command = "show ip cef 10.16.2.2 detail"
    raw = (
        _capture(command)
        .replace("global/16002", "global/--")
        .replace(" GigabitEthernet2 label", " label")
    )
    entry = runtime.parse("iosxe", command, raw)["prefixes"]["10.16.2.2/32"]
    assert "label" not in entry["local_labels"]["sr"]
    assert "interface" not in entry["next_hops"][0]
    command = "show ipv6 cef"
    raw = _capture(command).replace("discard", "punt").replace(" FastEthernet1/0/0", "")
    paths = runtime.parse("iosxe", command, raw)["prefixes"]
    assert paths["::/127"] == [{"action": "punt"}]
    assert "interface" not in paths["2001:DB8:64::4:5:0/112"][0]


def test_duplicate_cached_adjacency(runtime: Muninn) -> None:
    """Reject two cache addresses in a single prefix header."""
    raw = (_IOSXE.parent / "ios/show_ip_cef_detail/001_switching/input.txt").read_text()
    raw = raw.replace(
        "cached adjacency 199", "cached adjacency 10.0.0.1, cached adjacency 199", 1
    )
    with pytest.raises(ParseError, match="Duplicate cached adjacency"):
        runtime.parse("ios", "show ip cef detail", raw)


@pytest.mark.parametrize(
    "command", ["show cef interface", "show ip virtual-reassembly"]
)
def test_piped_interface(runtime: Muninn, command: str) -> None:
    """Reject a pipe attached directly to the interface name."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe",
            f"{command} Gi0/0|count",
            _capture("show cef interface GigabitEthernet0/0"),
        )


def test_adjacent_lisp_and_forwarding_paths(runtime: Muninn) -> None:
    """A source list ends at the dedented hop even without intervening counts."""
    command = "show ip cef vrf red 128.0.0.0/2 detail"
    raw = _capture(command).replace("  2 IPL sources [no flags]\n", "")
    prefix = runtime.parse("iosxe", command, raw)["prefixes"]["128.0.0.0/2"]
    assert prefix["next_hops"] == prefix["lisp_remote_eid"]["source_paths"]
    assert len(prefix["next_hops"]) == 1


def test_legacy_optional_flow(runtime: Muninn) -> None:
    """A missing Flow row does not detach classic paths from the prefix."""
    raw = (_IOSXE.parent / "ios/show_ip_cef_detail/001_switching/input.txt").read_text()
    raw = raw.replace("  Flow: AS 0, mask 0\n", "", 1)
    prefix = runtime.parse("ios", "show ip cef detail", raw)["prefixes"]["0.0.0.0/0"]
    assert "flow_as" not in prefix and prefix["paths"][0]["recursive"]


def test_optional_load_banner(runtime: Muninn) -> None:
    """A remaining clock row is terminal metadata."""
    command = "show ip cef 10.100.5.5 internal"
    raw = _capture(command)
    edited = re.sub(r"(?m)^Load for .+\n", "", raw)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, raw
    )
