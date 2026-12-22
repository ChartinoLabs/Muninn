"""Check unreported collections separately from explicitly empty tables."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError
from muninn.parsers.cisco_iosxr.show_ssh_history import ShowSshHistoryParser


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "cisco_iosxr" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "heading", "field"),
    [
        ("show processes cpu", "PID", "processes"),
        ("show pim rpf summary", "PIM RPFs registered", "tables"),
        ("show ssh session details", "Outgoing connection", "outgoing"),
    ],
)
def test_optional_table(
    runtime: Muninn, command: str, heading: str, field: str
) -> None:
    """A heading without rows reports an empty table."""
    before, marker, rest = _capture(command).partition(heading)
    assert marker
    assert field not in runtime.parse("ios-xr", command, before)
    with_heading = before + marker + rest.splitlines()[0]
    assert runtime.parse("ios-xr", command, with_heading)[field] == {}


def test_reference_counts_only(runtime: Muninn) -> None:
    """Positive counts alone do not report an empty policy listing."""
    text = _capture("show rpl route-policy references").split("Usage      Status")[0]
    result = runtime.parse("ios-xr", "show rpl route-policy SET-LP references", text)
    assert "references" not in result


def test_ssh_history_direction(runtime: Muninn) -> None:
    """Outgoing history alone does not imply an incoming table."""
    command = "show ssh history"
    text = _capture(command).replace("Incoming sessions", "Outgoing sessions")
    result = runtime.parse("ios-xr", command, text)
    assert result["outgoing"]
    assert "incoming" not in result


def test_boot_options_only(runtime: Muninn) -> None:
    """Kernel options can appear without standalone flags."""
    command = "show variables boot"
    text = _capture(command).replace(" quiet virtvm ", " ")
    assert "flags" not in runtime.parse("ios-xr", command, text)


def test_candidate_origin_only(runtime: Muninn) -> None:
    """The candidate origin is independent of optional flags."""
    command = "show segment-routing traffic-eng policy"
    text = _capture(command).replace(" (active) (reoptimizing)", "")
    result = runtime.parse("ios-xr", command, text)
    assert "flags" not in result["30"]["10.0.0.14"]["candidates"]["100"]


def test_connected_route_without_interface(runtime: Muninn) -> None:
    """Keep the prefix when the interface column is absent."""
    command = "show route vrf default ipv4 connected"
    text = _capture(command).split(", GigabitEthernet")[0]
    assert runtime.parse("ios-xr", command, text)["10.0.0.0/30"] == {}


def test_static_table_metadata(runtime: Muninn) -> None:
    """A table ID alone does not report a prefix listing."""
    command = "show static topology detail"
    text = _capture(command).split("Prefix/Len")[0]
    table = runtime.parse("ios-xr", command, text)["vrfs"]["default"]["IPv4"]["Unicast"]
    assert "prefixes" not in table


def test_vrf_target_directions(runtime: Muninn) -> None:
    """Only explicit negative statements produce empty target lists."""
    command = "show vrf all detail"
    text = _capture(command).split("  No export VPN")[0]
    family = runtime.parse("ios-xr", command, text)["red"]["address_families"]
    assert family["IPV4 Unicast"] == {"import_route_targets": []}


@pytest.mark.parametrize("timestamp", ["", "Mon Dec 14 13:19:28.014 UTC\n"])
def test_empty_ssh_history(runtime: Muninn, timestamp: str) -> None:
    """Column labels alone give neither a direction nor a session count."""
    command = "show ssh history"
    text = _capture(command).partition("Incoming sessions")[0]
    for header in (text.splitlines()[0], text):
        with pytest.raises(EmptyOutputError):
            runtime.parse("ios-xr", command, timestamp + header)


def test_ssh_history_missing_direction() -> None:
    """An unrecognized heading cannot establish an empty incoming table."""
    command = "show ssh history"
    header = _capture(command).partition("Incoming sessions")[0]
    text = header + "Other sessions"
    with pytest.raises(
        ParseError, match="Missing SSH history direction heading"
    ) as exc:
        ShowSshHistoryParser.parse(text)
    assert isinstance(exc.value.__cause__, ValueError)


@pytest.mark.parametrize("direction", ["incoming", "outgoing"])
def test_empty_ssh_history_direction(runtime: Muninn, direction: str) -> None:
    """A direction heading identifies the empty table."""
    command = "show ssh history"
    header = _capture(command).partition("Incoming sessions")[0]
    text = header + f"{direction.capitalize()} sessions"
    assert runtime.parse("ios-xr", command, text) == {direction: {}}
