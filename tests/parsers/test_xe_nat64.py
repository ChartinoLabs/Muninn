"""Edge cases based on IOS-XE NAT64 and NAT66 captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn


def _capture(command: str, case: str) -> str:
    root = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return (root / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        ("show nat64 pools routes", "001_static_routes", "10.0.0.4/30"),
        ("show nat64 statistics", "001_full", "address exhaustion packet count 0"),
        ("show nat64 translations", "001_bindings", "1.1.2.2:100"),
        ("show nat64 translations verbose", "001_details", "use_count: 1"),
        ("show nat64 routes", "001_global", "2001::/96"),
        ("show nat66 prefix", "001_vrfs", "Id: 2"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, case: str, value: str) -> None:
    """A bad continuation or middle row must not disappear."""
    output = _capture(command, case).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, output)


def test_repeated_binding(runtime: Muninn) -> None:
    """The protocol distinguishes bindings that otherwise share both endpoints."""
    command = "show nat64 translations"
    output = _capture(command, "001_bindings")
    changed = output.replace("udp", "sctp")
    result = runtime.parse("iosxe", command, changed)
    bindings = result["translations"]["2001:1::2"]["port_bindings"]
    assert set(bindings) == {"tcp", "sctp"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output.replace("udp", "tcp"))


def test_same_prefix_across_vrfs(runtime: Muninn) -> None:
    """An unscoped prefix and a VRF prefix may have identical addresses."""
    command = "show nat64 statistics"
    output = _capture(command, "002_vrf").replace("2002:1::", "64:FF9B::")
    stats = runtime.parse("iosxe", command, output)["global_statistics"]
    assert "64:FF9B::/96" in stats["prefixes"]
    assert "64:FF9B::/96" in stats["vrfs"]["nat64_vrf"]


def test_timeout_and_placeholder(runtime: Muninn) -> None:
    """Preserve a meaningful timeout word and omit an absent time remaining."""
    command = "show nat64 translations verbose"
    output = _capture(command, "001_details").replace("300000", "never")
    result = runtime.parse("iosxe", command, output.replace("00:00:02", "-"))
    sessions = result["translations"]["2009::2"]["sessions"]
    entry = sessions["udp"]["63"]["1.1.1.2"]["63"]
    assert entry["timeout"] == "never"
    assert "left" not in entry


def test_timestamp_filter_excludes_pipes(runtime: Muninn) -> None:
    """A timestamp may span words but must stop before a pipe."""
    command = "show nat64 translations time created 3 Jun 2022 16:23:45"
    output = _capture("show nat64 translations", "002_mixed")
    assert runtime.parse("iosxe", command, output)["total_translations"] == 3
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " | include udp", output)


def test_truncated_prefix_counters(runtime: Muninn) -> None:
    """Reject a prefix with only part of its counter block."""
    command = "show nat64 statistics global"
    output = _capture(command, "001_prefixes").rsplit("\n", 1)[0]
    with pytest.raises(ParseError, match="1001::/96"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show nat64 pools routes", "001_static_routes"),
        ("show nat64 translations verbose", "001_details"),
        ("show nat66 statistics", "001_enable_count"),
    ],
)
def test_terminal_output(runtime: Muninn, command: str, case: str) -> None:
    """Strip terminal framing without swallowing an unexpected row."""
    output = _capture(command, case)
    framed = f"edge# {command}\n{output}\nedge#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, output
    )
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse(
            "iosxe", command, framed.replace("\r\nedge#", "\r\ngarbage\r\nedge#")
        )


@pytest.mark.parametrize(
    ("command", "case", "before", "after", "path"),
    [
        (
            "show nat64 pools",
            "001_ranges",
            "IPv4     1",
            "IPv4     -",
            "pools IPv4 n64_pool hsl_id",
        ),
        (
            "show nat64 pools routes",
            "001_static_routes",
            "Range: 7",
            "Range: --",
            "pools IPv4 nat64_v4_pool address_ranges 10.0.0.2 static_route_count",
        ),
        (
            "show nat64 mappings static",
            "001_address_and_port",
            "(100)",
            "(N/A)",
            "static_mappings v6v4 2001:1::2 protocols TCP 1234 non_key_port",
        ),
        (
            "show nat64 prefix stateful static-routes",
            "001_refcount",
            "\n   1",
            "\n   --",
            "prefixes 2001:1::/96 static_route_refcount",
        ),
        (
            "show nat64 statistics",
            "001_full",
            "Packets dropped: 0",
            "Packets dropped: -",
            "global_statistics prefixes 64:FF9B::/64 packets_dropped",
        ),
        (
            "show nat64 translations verbose",
            "001_details",
            "18/27",
            "N/A/27",
            "translations 2009::2 sessions udp 63 1.1.1.2 63 parent_id_src",
        ),
        (
            "show nat66 statistics",
            "001_enable_count",
            ": 25",
            ": --",
            "global_stats packets_translated_in_to_out",
        ),
    ],
)
def test_placeholder_counter(
    runtime: Muninn, command: str, case: str, before: str, after: str, path: str
) -> None:
    """Omit just the missing value and preserve the adjacent fields."""
    output = _capture(command, case)
    expected = runtime.parse("iosxe", command, output)
    entry = expected
    *keys, field = path.split()
    for key in keys:
        entry = entry[key]
    del entry[field]
    assert runtime.parse("iosxe", command, output.replace(before, after, 1)) == expected


def test_timeout_word_and_missing_seconds(runtime: Muninn) -> None:
    """Keep never distinct from missing seconds."""
    command = "show nat64 timeouts"
    output = (
        _capture(command, "001_flows").replace("86400", "never").replace("300", "-")
    )
    flows = runtime.parse("iosxe", command, output)["timeouts"]
    assert flows["all flows"]["seconds"] == "never"
    assert flows["udp"] == {"cli_configured": False, "uses_all": True}


def test_disabled_route(runtime: Muninn) -> None:
    """Blank columns must not shift the VRF or consume another route."""
    command = "show nat64 routes"
    output = _capture(command, "001_global")
    down = (
        output.split("\n\n")[1]
        .replace("0.0.0.3", "       ")
        .replace("TRUE    0         Gi0/0/4", "idle    1")
        .replace("TRUE   2001::/96", "FALSE")
    )
    routes = runtime.parse("iosxe", command, output + down)["vrfs"]
    assert routes["1"]["27.1.1.10/32"] == {"enabled": "idle", "global_prefix": False}
    assert routes["0"]["27.1.1.10/32"]["output_interface"] == "GigabitEthernet0/0/4"


def test_idle_interface(runtime: Muninn) -> None:
    """An interface without a prefix can still have both flags."""
    command = "show nat64 prefix stateful interfaces"
    output = _capture(command, "001_enabled").replace(
        "TRUE          TRUE   2001:1::/96", "FALSE         pending", 1
    )
    interfaces = runtime.parse("iosxe", command, output)["interfaces"]
    assert interfaces["TwentyFiveGigE1/0/19"] == {
        "nat64_enabled": False,
        "global_prefix": "pending",
    }
    assert interfaces["TwentyFiveGigE2/0/9"]["prefix"] == "2001:1::/96"


def test_partial_statistics(runtime: Muninn) -> None:
    """Keep summary counters separate from a wrapped idle interface."""
    command = "show nat64 statistics"
    output = _capture(command, "001_full").replace(
        " (IPv4 not configured", "\n (IPv4 down"
    )
    output = (
        output.split("Stateful Prefix:")[0]
        + "Active sessions:"
        + output.split("Active sessions:")[1]
    )
    result = runtime.parse("iosxe", command, output)
    assert result["interfaces"]["TenGigabitEthernet5/0/12"] == {
        "ipv4_configured": "down",
        "ipv6_configured": False,
    }
    assert result["active_sessions"] == 0
    assert result["hits"] == 0 and result["packets"]["hits"] == 131486


def test_no_interface_pipe(runtime: Muninn) -> None:
    """A pipe adjacent to an interface is still a filter."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe",
            "show nat64 statistics interface Gi0/0/4|count",
            _capture("show nat64 statistics", "001_full"),
        )


@pytest.mark.parametrize("gap", ["", "\n   "])
def test_full_pool_column(runtime: Muninn, gap: str) -> None:
    """A long pool name may touch the flags or push them onto another line."""
    command = "show nat64 mappings dynamic"
    name = "pool_" + "x" * 28
    output = (
        _capture(command, "001_multiple")
        .replace("n64_pool                         ", name + gap)
        .replace("0     0", "--    0", 1)
    )
    entry = runtime.parse("iosxe", command, output)["dynamic_mappings"]["v6v4"]["10"]
    assert entry["pool"] == name and entry["flags"] == "0x00000000"
    assert "rg_id" not in entry and entry["mapping_id"] == 0


def test_wrapped_vrf(runtime: Muninn) -> None:
    """A VRF on the next line still scopes the ID."""
    command = "show nat66 prefix"
    output = (
        _capture(command, "001_vrfs")
        .replace(" vrf MPN1202", "\n vrf MPN1202")
        .replace("Id: 2", "Id: 1")
        .replace("configured: 0", "configured: N/A")
    )
    result = runtime.parse("iosxe", command, output)
    assert "ra_prefixes_configured" not in result
    assert result["vrfs"]["MPN1202"]["1"]["inside"] != result["prefixes"]["1"]["inside"]


@pytest.mark.parametrize(
    ("command", "case", "start", "table"),
    [
        ("show nat64 mappings dynamic", "001_multiple", "v6v4", "dynamic_mappings"),
        (
            "show nat64 mappings static",
            "001_address_and_port",
            "v6v4",
            "static_mappings",
        ),
        ("show nat64 pools", "001_ranges", "IPv4", "pools"),
        ("show nat66 prefix", "001_vrfs", "Id:", "prefixes"),
    ],
)
def test_zero_configured(
    runtime: Muninn, command: str, case: str, start: str, table: str
) -> None:
    """An explicit zero means the table is empty."""
    header = _capture(command, case).split(start)[0]
    output = header.replace(header.splitlines()[0], header.splitlines()[0][:-1] + "0")
    assert runtime.parse("iosxe", command, output)[table] == {}


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        (
            "show nat64 prefix stateful interfaces",
            "001_enabled",
            "TRUE          TRUE   2001:1::/96",
        ),
        ("show nat64 timeouts", "001_flows", "all flows"),
    ],
)
def test_invalid_words(runtime: Muninn, command: str, case: str, value: str) -> None:
    """Unstructured words cannot replace a flow label or prefix flags."""
    output = _capture(command, case).replace(value, "garbage row", 1)
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("iosxe", command, output)


def test_wrapped_route_interface(runtime: Muninn) -> None:
    """A wrapped interface stays on the IPv4 row."""
    command = "show nat64 routes"
    interface = "TwentyFiveGigE1/0/19.1234"
    output = _capture(command, "001_global").replace("Gi0/0/4", "\n   " + interface)
    route = runtime.parse("iosxe", command, output)["vrfs"]["0"]["27.1.1.10/32"]
    assert route["output_interface"] == interface


def test_global_status(runtime: Muninn) -> None:
    """Keep a new validity state and a wrapped VRF assignment."""
    command = "show nat64 prefix stateful global"
    output = (
        _capture(command, "002_vrf")
        .replace("not valid", "pending")
        .replace(" - vrf", "\n - vrf")
    )
    result = runtime.parse("iosxe", command, output)
    assert result["is_valid"] == "pending"
    assert len(result["vrfs"]["nat64_vrf"]["interfaces"]) == 2
