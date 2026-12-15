"""Check that parallel link identities survive the IOS-XR output formats."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers" / "cisco_iosxr"


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Load the registered parsers once."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


@pytest.mark.parametrize("detail", [False, True])
def test_cdp_shared_segment(runtime: Muninn, detail: bool) -> None:
    """Keep each device/port on one segment, and reject an exact duplicate."""
    command = "show cdp neighbors detail" if detail else "show cdp neighbors"
    directory = FIXTURES / command.replace(" ", "_")
    capture = next(directory.glob("00[12]_xrd/input.txt")).read_text()
    # Place both remote ports on the same local port.
    local = "Interface: GigabitEthernet" if detail else "Gi"
    shared = capture.replace(local + "0/0/0/1", local + "0/0/0/0", 1)
    neighbors = runtime.parse("ios-xr", command, shared)["neighbors"]
    ports = neighbors["GigabitEthernet0/0/0/0"]["XRMISC-2"]
    assert set(ports) == {"GigabitEthernet0/0/0/0", "GigabitEthernet0/0/0/1"}
    with pytest.raises(ParseError, match="Duplicate CDP neighbor"):
        runtime.parse("ios-xr", command, shared.replace("0/0/0/1", "0/0/0/0"))


def test_adjacency_detail_filters(runtime: Muninn) -> None:
    """Both neighbor and instance selectors return the same row format."""
    capture = (FIXTURES / "show_isis_adjacency_detail/001_xrd/input.txt").read_text()
    instance = runtime.parse(
        "ios-xr", "show isis instance CORE adjacency detail", capture
    )
    assert (
        runtime.parse("ios-xr", "show isis adjacency XRMISC-2 detail", capture)
        == instance
    )
    assert runtime.parse("ios-xr", "show isis adjacency detail", capture) == instance
