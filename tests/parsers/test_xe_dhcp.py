"""IOS-XE DHCP edge cases derived from CLI captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_FIXTURES = Path(__file__).parent / "iosxe"
_EXCLUDED = "show ip dhcp excluded-addresses"


def _capture(command: str) -> str:
    directory = _FIXTURES / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


_COMMANDS = [
    "show ipv6 dhcp",
    "show ipv6 dhcp binding",
    "show ipv6 dhcp pool",
    "show ipv6 dhcp statistics",
    "show ipv6 dhcp relay binding",
    "show ip dhcp conflict",
    "show ip dhcp database",
    f"{_EXCLUDED} all",
    "show ip dhcp import",
    "show ip dhcp snooping database detail",
    "show ip dhcp snooping statistics detail",
]


@pytest.mark.parametrize("command", _COMMANDS)
def test_cli_prompts(runtime: Muninn, command: str) -> None:
    """The terminal echo and prompt must leave every field unchanged."""
    text = _capture(command)
    body = text.removeprefix(f"Router# {command}\n").removeprefix(command + "\n")
    terminal = f"R1#{command}\n{body}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, terminal) == runtime.parse(
        "iosxe", command, text
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """A damaged row after valid data must be visible in the error."""
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("iosxe", command, _capture(command) + "\ndamaged row")


def test_excluded_ranges(runtime: Muninn) -> None:
    """Keep overlapping ranges and reject a repeated pair in the same VRF."""
    lines = _capture(f"{_EXCLUDED} all").splitlines()
    scoped = "\n".join(lines[:3] + lines[4:])
    command = f"{_EXCLUDED} vrf my-dhcp-test-vrf"
    extra = lines[-1].replace("20.0.0.15", "20.0.0.16").replace(" 6 ", " 7 ")
    result = runtime.parse("iosxe", command, scoped + "\n" + extra)
    assert len(result["vrfs"]["my-dhcp-test-vrf"]["20.0.0.10"]) == 2
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, scoped + "\n" + lines[-1])
    pool = runtime.parse("iosxe", f"{_EXCLUDED} pool pool1", "\n".join(lines[:4]))
    assert set(pool) == {"ranges"}


def test_pool_lifetimes(runtime: Muninn) -> None:
    """Parse a single pool with a symbolic lifetime."""
    text = _capture("show ipv6 dhcp pool").splitlines()[2:]
    output = "\n".join(text).replace("valid 300", "valid INFINITY")
    output = output.replace("Active clients: 1", "Active clients: N/A")
    result = runtime.parse("iosxe", "show ipv6 dhcp pool", output)
    prefixes = result["pool1"]["address_allocation_prefixes"]
    assert prefixes["2510:1::/64"]["valid_lifetime"] == "INFINITY"
    assert "active_clients" not in result["pool1"]


def test_agent_state(runtime: Muninn) -> None:
    """Preserve an unfamiliar state and separate the two sets of counters."""
    command = "show ip dhcp snooping database detail"
    text = _capture(command).replace("Running : No", "Running : Down")
    text = text.replace("Expired leases    :        0", "Expired leases : 3", 1)
    result = runtime.parse("iosxe", command, text)
    assert result["agent_running"] == "Down"
    assert result["last_ignored_bindings"]["expired_leases"] == 3
    assert result["total_ignored_bindings"]["expired_leases"] == 0


def test_basic_database_compatibility(runtime: Muninn) -> None:
    """The basic command still ignores unfamiliar fields and unstructured lines."""
    cmd = "show ip dhcp snooping database"
    text = _capture(cmd)
    extra = text.replace("Agent URL :", "Agent URL : flash:/db")
    extra += "\nAdditional counters\nNew counter : 3"
    assert runtime.parse("iosxe", cmd, extra) == runtime.parse("iosxe", cmd, text)


def test_pool_registration(runtime: Muninn) -> None:
    """Only the list form has a capture."""
    cmd = "show ipv6 dhcp pool"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", cmd + " pool1", _capture(cmd))


def test_blank_conflict_columns(runtime: Muninn) -> None:
    """A blank method or timestamp must leave the following fields in place."""
    cmd = "show ip dhcp conflict"
    for value, field in [
        ("Ping", "detection_method"),
        ("Feb 07 2025 03:26", "detection_time"),
    ]:
        text = _capture(cmd).replace(value, " " * len(value))
        entry = runtime.parse("iosxe", cmd, text)["vrfs"]["Mgmt-vrf"]["192.168.1.1"]
        assert field not in entry
        assert len(entry) == 1


def test_blank_count_before_numeric_vrf(runtime: Muninn) -> None:
    """A numeric VRF cannot become the range count."""
    cmd = f"{_EXCLUDED} all"
    text = _capture(cmd).replace("6               my-dhcp-test-vrf", " " * 16 + "42")
    ranges = runtime.parse("iosxe", cmd, text)["vrfs"]["42"]
    assert ranges["20.0.0.10"]["20.0.0.15"] == {}


def test_full_method_and_missing_vrf(runtime: Muninn) -> None:
    """Read a full detection column without consuming the month or a VRF marker."""
    cmd = "show ip dhcp conflict"
    text = _capture(cmd).replace("Ping               ", "LongDetectionMethod")
    result = runtime.parse("iosxe", cmd, text.replace("Mgmt-vrf", "not set"))
    assert result["conflicts"]["192.168.1.1"] == {
        "detection_method": "LongDetectionMethod",
        "detection_time": "Feb 07 2025 03:26",
    }
    cmd = f"{_EXCLUDED} all"
    lines = _capture(cmd).replace("my-dhcp-test-vrf", "not set").splitlines()
    result = runtime.parse("iosxe", cmd, "\n".join(lines[:3] + lines[4:]))
    assert len(result["ranges"]) == 2


def test_wrapped_database_url(runtime: Muninn) -> None:
    """Keep a URL split at the right margin, and omit a missing timer."""
    cmd = "show ip dhcp database"
    text = _capture(cmd).replace("router-dhcp", "x" * 32 + "\nrouter-dhcp")
    text = text.replace("300 seconds", "-- seconds", 1)
    agents = runtime.parse("iosxe", cmd, text)["agents"]
    url = next(iter(agents))
    assert url.endswith("x" * 32 + "router-dhcp")
    assert "delay_seconds" not in agents[url]
    assert agents[url]["timeout_seconds"] == 300


def test_snooping_blanks(runtime: Muninn) -> None:
    """Read the other half of a counter pair even if one side is blank."""
    cmd = "show ip dhcp snooping database detail"
    text = _capture(cmd).replace("300 seconds", "N/A seconds")
    text = text.replace("21   Startup", "     Startup").replace(
        "Failed Reads     :        0", "Failed Reads     :"
    )
    result = runtime.parse("iosxe", cmd, text)
    assert "abort_timer_seconds" not in result
    assert "total_attempts" not in result and result["startup_failures"] == 0
    assert "failed_reads" not in result and result["successful_reads"] == 0


def test_binding_placeholders(runtime: Muninn) -> None:
    """Preserve the timestamp when remaining seconds are unavailable."""
    cmd = "show ipv6 dhcp binding"
    text = (
        _capture(cmd)
        .replace("172672 seconds", "- seconds")
        .replace("T1 43200", "T1 not set")
    )
    clients = runtime.parse("iosxe", cmd, text)["vrfs"]["default"]["clients"]
    binding = clients["FE80::A8BB:1FF:FE03:11"]["00030001AABB01030011"]
    ia = binding["identity_associations"]["NA"]["0x00150001"]
    assert "t1" not in ia
    lease = ia["addresses"]["2001:103::FDAF:5C5C:AB4D:180"]
    assert (
        "expires_in_seconds" not in lease
        and lease["expires_at"] == "Apr 06 2022 01:59 AM"
    )


def test_relay_without_interface(runtime: Muninn) -> None:
    """A repeated prefix in a different VRF can lack an interface."""
    cmd = "show ipv6 dhcp relay binding"
    text = _capture(cmd).split("Summary:")[0]
    second = text.replace("default", "blue").replace(" (TwentyFiveGigE1/0/1)", "")
    vrfs = runtime.parse("iosxe", cmd, text + second)["vrfs"]
    prefix = "2001:DB8:1201::/48"
    assert "interface" not in vrfs["blue"]["prefixes"][prefix]
    assert vrfs["default"]["prefixes"][prefix]["interface"] == "TwentyFiveGigE1/0/1"


@pytest.mark.parametrize(
    ("cmd", "old", "new"),
    [
        ("show ipv6 dhcp binding", "2001:103::FDAF:5C5C:AB4D:180", "broken"),
        ("show ipv6 dhcp relay binding", "2001:DB8:1201::/48", "broken/48"),
        ("show ipv6 dhcp pool", "2510:1::/64", "broken/64"),
    ],
)
def test_invalid_address(runtime: Muninn, cmd: str, old: str, new: str) -> None:
    """A damaged address row cannot start a new lease."""
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", cmd, _capture(cmd).replace(old, new))


def test_missing_class_and_pool_values(runtime: Muninn) -> None:
    """Blank class names and unavailable fields must not become values."""
    cmd = "show ip dhcp import"
    text = _capture(cmd).replace("TEST-CPE-1", "")
    assert runtime.parse("iosxe", cmd, text)["pools"]["test1"] == []
    cmd = "show ipv6 dhcp pool"
    text = (
        _capture(cmd)
        .replace("1 in use", "not set in use")
        .replace("Active clients: 1", "Active clients:")
    )
    pool = runtime.parse("iosxe", cmd, text)["pool1"]
    assert "active_clients" not in pool
    assert "in_use" not in pool["address_allocation_prefixes"]["2510:1::/64"]


def test_statistics_placeholders(runtime: Muninn) -> None:
    """Validate the heading before omitting unavailable counters."""
    cmd = "show ipv6 dhcp statistics"
    text = _capture(cmd).replace("16", "not set")
    assert "messages_received" not in runtime.parse("iosxe", cmd, text)["counters"]
    cmd = "show ip dhcp snooping statistics detail"
    text = _capture(cmd).replace("= 0", "= not set", 1)
    assert "packets_processed_by_dhcp_snooping" not in runtime.parse("iosxe", cmd, text)
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", cmd, "bad row = -\n" + text)
