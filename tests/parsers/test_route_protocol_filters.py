"""Protocol filters print the plain route table with fewer rows."""

from pathlib import Path

import pytest

from muninn.runtime import MuninnRuntime

CASES = Path(__file__).parent
PROTOCOLS = (
    "bgp connected eigrp isis lisp local mobile nhrp odr ospf rip static".split()
)
# These two IOS-XE commands have their own parsers and fixtures.
SEPARATE = {("iosxe", "show ip route", "isis"), ("iosxe", "show ip route", "ospf")}


@pytest.fixture(scope="module")
def runtime() -> MuninnRuntime:
    """Share one runtime with the built-in parsers."""
    return MuninnRuntime()


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("command", ["show ip route", "show ipv6 route"])
@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_filter_returns_the_plain_table(
    runtime: MuninnRuntime, os: str, command: str, protocol: str
) -> None:
    """Every filter resolves to one parser with the same result as the base command."""
    case = sorted((CASES / os / command.replace(" ", "_")).iterdir())[0]
    output = (case / "input.txt").read_text()
    expected = runtime.parse(os, command, output)

    assert runtime.parse(os, f"{command} vrf blue {protocol}", output) == expected
    if (os, command, protocol) not in SEPARATE:
        assert runtime.parse(os, f"{command} {protocol}", output) == expected


def test_filtered_rows(runtime: MuninnRuntime) -> None:
    """A table with only one protocol needs none of the other rows."""
    case = CASES / "iosxe/show_ip_route/002_multi_protocol_ecmp/input.txt"
    lines = case.read_text().splitlines()
    head = next(i for i, line in enumerate(lines) if line.startswith("Gateway"))
    first = next(i for i, line in enumerate(lines) if line.startswith("D "))
    result = runtime.parse(
        "iosxe", "show ip route eigrp", "\n".join([*lines[: head + 1], lines[first]])
    )

    assert [route["protocol"] for route in result["routes"].values()] == ["eigrp"]
