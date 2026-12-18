"""Check optional values using variations of IOS-XE multicast captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "iosxe"


def test_igmp_group_accounted(runtime: Muninn) -> None:
    """The optional sixth column belongs to the membership after its reporter."""
    raw = (_FIXTURES / "show_ip_igmp_groups/001_loopback/input.txt").read_text()
    command = "show ip igmp groups"
    original = runtime.parse("iosxe", command, raw)
    populated = raw.rstrip() + "      Yes"
    expected = original["groups"]["224.0.1.40"]["Loopback100"]
    result = runtime.parse("iosxe", command, populated)
    assert result["groups"]["224.0.1.40"]["Loopback100"] == {
        **expected,
        "group_accounted": "Yes",
    }
    assert runtime.parse("iosxe", command, raw.rstrip() + "      -") == original
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, populated + " extra")


def test_msdp_no_connection_source(runtime: Muninn) -> None:
    """An unconfigured source leaves the rest of the peer intact."""
    raw = (_FIXTURES / "show_ip_msdp_peer/001_mesh_group/input.txt").read_text()
    command = "show ip msdp peer"
    expected = runtime.parse("iosxe", command, raw)
    peer = expected["peers"]["10.4.1.2"]
    del peer["connection_source"], peer["source_address"]
    source = "Loopback0 (10.4.1.1)"
    assert (
        runtime.parse("iosxe", command, raw.replace(source, "none configured"))
        == expected
    )
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, raw.replace(source, "Loopback0"))
