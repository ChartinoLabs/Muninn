"""Ensure parsers reject empty output."""

from __future__ import annotations

import pytest

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.runtime import Muninn


@pytest.fixture(scope="session")
def runtime() -> Muninn:
    """Shared runtime instance with built-in parsers loaded."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


def _all_parsers() -> list[tuple[OS, str]]:
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime.registry.list_parsers()


PARSERS = _all_parsers()


@pytest.mark.parametrize(
    ("os_name", "command"),
    PARSERS,
    ids=[f"{os_name.value.name}/{command}" for os_name, command in PARSERS],
)
@pytest.mark.parametrize("output", ["", "   \n"])
def test_empty_output_raises(
    os_name: OS,
    command: str,
    output: str,
    runtime: Muninn,
) -> None:
    """Raise EmptyOutputError when output is empty or whitespace."""
    with pytest.raises(EmptyOutputError):
        runtime.parse(os_name, command, output)


@pytest.mark.parametrize(
    ("command", "output"),
    [
        (
            "show spanning-tree interface Gi0/3",
            "no spanning tree info available for GigabitEthernet0/3 ",
        ),
        (
            "show spanning-tree interface Po1",
            "Vlan  Role Sts Cost  Prio.Nbr Type\n---- ---- --- ---- -------- ----",
        ),
        (
            "show port-security interface Gi0/0",
            "port-security feature is not supported on this interface Gi0/0",
        ),
        ("show vtp interface", "Interface   VTP Status\n---------------------"),
        ("show vtp counters", "% VTP is not running"),
        ("show spanning-tree", "Spanning tree not active"),
        ("show spanning-tree", "No spanning tree instance exists."),
        ("show interface Gi0/3 switchport", "Name: Gi0/3"),
        ("show vtp status", "Not running"),
        ("show vtp interface", "Not active"),
        (
            "show etherchannel summary",
            "Number of channel-groups in use: 0\nNumber of aggregators: 0\n"
            "Group  Port-channel  Protocol    Ports\n------+-------------+-----",
        ),
    ],
)
def test_ios_switching_empty(runtime: Muninn, command: str, output: str) -> None:
    """Treat inactive features and bare headings as absent."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios", command, output)
