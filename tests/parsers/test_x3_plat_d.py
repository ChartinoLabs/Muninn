"""Check IOS-XE platform software variants and malformed reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_PREFIX = "show platform software "
_CPM = "cpm switch active b0 "


def _capture(command: str) -> str:
    folder = _ROOT / (_PREFIX + command).replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "line"),
    [
        ("access-list fp active summary", 3),
        ("access-list rp active statistics", 8),
        ("adj fp active", 6),
        ("audit monitor status", 5),
        ("bridge-domain fp active 1700 mac-table", 7),
        (_CPM + "control-info", 5),
        (_CPM + "ipc brief", 3),
        (_CPM + "resource", 3),
        (_CPM + "ipc detail", 6),
        (_CPM + "counters drop", 4),
        (_CPM + "counters interface isis", 12),
    ],
)
def test_bad_or_duplicate_row(runtime: Muninn, command: str, line: int) -> None:
    """Neither malformed data nor repeated keys may disappear."""
    rows = _capture(command).splitlines()
    for extra in ("unreadable row", rows[line - 1].strip()):
        output = "\n".join([*rows[:line], extra, *rows[line:]])
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", _PREFIX + command, output)
        assert extra in str(exc.value)


def test_ipc_status(runtime: Muninn) -> None:
    """Preserve a down state and omit an unavailable status."""
    output = _capture(_CPM + "ipc brief").replace("connected", "down", 1)
    result = runtime.parse(
        "iosxe",
        _PREFIX + "cpm switch standby b0 ipc brief",
        output.replace("connected", "--"),
    )
    assert result["services"] == {"cpm-cm": {"status": "down"}, "cpm-fed": {}}


@pytest.mark.parametrize(
    "command",
    [
        "bridge-domain fp active 1700 mac-table 0022.bdf8.0002",
        "cef ipv4 vrf * 11.1.6.1 255.255.255.0 feature-all",
        "cpm switch active bp active active counters drop",
        "cpm switch active bp active active counters interface isis",
        "cpm switch active bp active active counters interface lacp",
    ],
)
def test_uncaptured_form(runtime: Muninn, command: str) -> None:
    """Register only forms demonstrated by captures."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + command, _capture(_CPM + "counters drop"))


@pytest.mark.parametrize(
    "command",
    [
        "access-list fp active summary",
        "access-list switch active fp active og-lkup-ids",
    ],
)
def test_acl_columns(runtime: Muninn, command: str) -> None:
    """Read touching and wrapped names, and keep the final count or lookup ID."""
    rows = _capture(command).splitlines()
    name = "ACL-" + "x" * 33
    rows[2] = name + rows[2][37:]
    rows[3] = name + "6\n" + " " * 37 + rows[3][37:]
    rows[4] = rows[4][:50] + " " * 13 + rows[4][63:]
    acls = runtime.parse("iosxe", _PREFIX + command, "\n".join(rows))["access_lists"]
    assert acls[name]["index"] == int(rows[2][37:50])
    assert acls[name + "6"]["index"] == int(rows[3].split()[1])
    entry = acls[rows[4].split()[0]]
    assert entry.get("num_aces") == 1 or entry.get("dst_lkup_id") == "0x0"
    assert "num_ref" not in entry and "src_lkup_id" not in entry


def test_entry_delete(runtime: Muninn) -> None:
    """Keep entry deletions separate when a space precedes the colon."""
    command = "access-list rp active statistics"
    output = _capture(command).replace("Entry Add: 2032", "Entry Add : --")
    result = runtime.parse("iosxe", _PREFIX + command, output)["address_families"][
        "IPv6"
    ]
    assert result["entry_delete"] == 0
    assert result["delete"] == 916


def test_adjacency_placeholders(runtime: Muninn) -> None:
    """Allow missing counts and decimal IDs alongside hexadecimal IDs."""
    command = "adj fp active"
    output = (
        _capture(command).replace("objects: 5", "objects: --").replace("(17)", "(N/A)")
    )
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert "number_of_adjacency_objects" not in result
    assert "decimal_id" not in result["adjacencies"]["0x11"]


def test_unresolved_next_hop(runtime: Muninn) -> None:
    """Keep resolution aligned without a download count or interface."""
    command = "adjacency nexthop-ipfrr"
    output = _capture(command).replace(
        "2+   1     3    0  Fi0/0/2", "2-   1          0"
    )
    hop = runtime.parse("iosxe", _PREFIX + command, output)["protocols"]["IP"]["BE"]
    assert hop["resolution"] == 0 and hop["adjacency_flag"] == "-"
    assert "downloaded" not in hop and "interface" not in hop


def test_blank_audit_status(runtime: Muninn) -> None:
    """Retain a ruleset with an empty status."""
    command = "audit monitor status"
    output = _capture(command).replace(": disable", ":", 1)
    assert (
        runtime.parse("iosxe", _PREFIX + command, output)["rulesets"][
            "DNS_CLIENT_FILES"
        ]
        == {}
    )


def test_mac_columns(runtime: Muninn) -> None:
    """Keep multiword flags in their column when the next hop is missing."""
    command = "bridge-domain fp active 1700 mac-table"
    rows = _capture(command).splitlines()
    rows[6] = rows[6][:40] + " " * 42 + "static local"
    rows[7] = rows[7][:82]
    result = runtime.parse("iosxe", _PREFIX + command, "\n".join(rows))
    macs = result["bridge_domains"]["1700"]["mac_addresses"]
    assert macs["0022.bdf8.0002"] == {"nhop_type": "efp", "flags": "static local"}
    assert "flags" not in macs["0022.bdf8.0003"]


def test_partial_cef(runtime: Muninn) -> None:
    """Omit unreported diagnostics and distinguish two route metrics."""
    folder = _ROOT / "show_platform_software_cef_ipv4_vrf_all_11.1.6.1_24_feature-all"
    output = (
        (folder / "001_all_vrfs/input.txt").read_text().replace("metric 0", "metric --")
    )
    lines = [
        line
        for line in output.splitlines()
        if " fp active " not in line and "Invalid prefix" not in line
    ]
    vrfs = runtime.parse("iosxe", lines[0], "\n".join(lines))["vrfs"]
    assert "fp" not in vrfs["Default"] and "cef_message" not in vrfs["Default"]
    assert "metric" not in vrfs["vrf1000"]["route"]
    assert vrfs["vrf1000"]["route"]["route_metric"] == 0


def test_offline_processor(runtime: Muninn) -> None:
    """Keep partial per-core data separate from an offline processor."""
    command = "control-processor"
    rows = _capture(command).splitlines()
    del rows[13]
    result = runtime.parse(
        "iosxe", _PREFIX + command, "\n".join([*rows, "RP1: offline"])
    )
    assert result["processors"]["RP1"] == {"state": "offline"}
    assert "irq_percent" not in result["processors"]["RP0"]["cores"]["CPU0"]


def test_preferred_port(runtime: Muninn) -> None:
    """Read preferred link independently of interface type."""
    command = _PREFIX + _CPM + "control-info"
    rows = (
        (_ROOT / command.replace(" ", "_") / "003_preferred/input.txt")
        .read_text()
        .splitlines()
    )
    rows[10] = rows[10].replace("Member", " " * 6)
    rows[11] = rows[11].removesuffix("Yes")
    ports = runtime.parse("iosxe", command, "\n".join(rows))["interfaces"]
    assert ports["3"]["preferred_link"] == "Yes" and "if_type" not in ports["3"]
    assert "preferred_link" not in ports["4"]


def test_sparse_counters(runtime: Muninn) -> None:
    """Preserve the positions of right-aligned packet counters."""
    command = _CPM + "counters interface lacp"
    rows = _capture(command).splitlines()
    rows[2] = " " * 49 + "7" + " " * 24 + "3"
    ports = runtime.parse("iosxe", _PREFIX + command, "\n".join(rows))["interfaces"]
    assert ports["HundredGigabitEthernet1/0/25"] == {"rx": 7, "tx_drop": 3}


def test_missing_timestamps(runtime: Muninn) -> None:
    """Keep timing records without the current time or one sample."""
    command = _CPM + "counters interface isis"
    rows = _capture(command).splitlines()
    rows[11] = "ISIS RX Timestamp: -- [3]"
    del rows[8]
    result = runtime.parse("iosxe", _PREFIX + command, "\n".join(rows))
    assert "timestamp_now" not in result
    assert "3" not in result["interfaces"]["Port-channel241"]["rx_timing"]["timestamps"]


def test_wrapped_service(runtime: Muninn) -> None:
    """Read a long service name and an empty status on different rows."""
    command = _CPM + "ipc brief"
    name = "cpm-" + "a" * 22
    output = (
        _capture(command)
        .replace("cpm-cm", name + "\n      ")
        .replace("connected", "idle", 1)
        .replace("connected", "")
    )
    services = runtime.parse("iosxe", _PREFIX + command, output)["services"]
    assert services == {name: {"status": "idle"}, "cpm-fed": {}}
