"""Check collection boundaries using sections of IOS-XR captures."""

from pathlib import Path

import pytest

from muninn import Muninn


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Share the parser registry."""
    return Muninn()


def _capture(command: str) -> str:
    directory = (
        Path(__file__).parent / "parsers/cisco_iosxr" / command.replace(" ", "_")
    )
    (capture,) = directory.glob("001_*/input.txt")
    return capture.read_text()


def test_forwarding_groups(runtime: Muninn) -> None:
    """A prefix row does not announce aggregate or tunnel tables."""
    command = "show mpls forwarding"
    text = _capture(command).partition("24001")[0]
    assert set(runtime.parse("ios-xr", command, text)) == {"prefixes"}


def test_discovery_interfaces(runtime: Muninn) -> None:
    """An interface heading distinguishes an empty table from an absent one."""
    command = "show mpls ldp discovery"
    text, heading, _ = _capture(command).partition("Interfaces:")
    assert "vrfs" not in runtime.parse("ios-xr", command, text)
    assert runtime.parse("ios-xr", command, text + heading)["vrfs"] == {}


def test_restart_neighbors(runtime: Muninn) -> None:
    """A hold timer alone says nothing about graceful restart neighbors."""
    command = "show mpls ldp graceful-restart"
    text = _capture(command).partition("GR Neighbors")[0]
    assert "neighbors" not in runtime.parse("ios-xr", command, text)
    assert (
        runtime.parse("ios-xr", command, text + "GR Neighbors : 0")["neighbors"] == {}
    )


def test_neighbor_sections(runtime: Muninn) -> None:
    """Ignore unknown source formats and preserve disabled session protection."""
    command = "show mpls ldp neighbor detail"
    text = _capture(command).partition("Bundle-Ether")[0]
    text += "Unrecognized source\nSession Protection:\n  Disabled"
    peer = runtime.parse("ios-xr", command, text)["192.168.70.6:0"]
    assert "discovery_sources" not in peer
    assert peer["session_protection"] == {"enabled": False}


def test_msdp_peers(runtime: Muninn) -> None:
    """Keep the peer table only when announced."""
    command = "show msdp summary"
    text, heading, _ = _capture(command).partition("MSDP Peer Status Summary")
    assert "peers" not in runtime.parse("ios-xr", command, text)
    assert runtime.parse("ios-xr", command, text + heading)["peers"] == {}


def test_database_areas(runtime: Muninn) -> None:
    """Keep the process identity even without area tables."""
    command = "show ospfv3 database"
    text = _capture(command).partition("Router Link States")[0]
    process = runtime.parse("ios-xr", command, text)["processes"]["mpls1"]
    assert process == {"router_id": "10.94.1.1"}
