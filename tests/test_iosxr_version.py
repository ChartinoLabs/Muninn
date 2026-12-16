"""Check IOS-XR version parsing with partial platform information."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURE = Path(__file__).parent / "parsers/cisco_iosxr/show_version/005_xrd/input.txt"
CAPTURE = FIXTURE.read_text()


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Load the built-in parsers once."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


@pytest.mark.parametrize("command", ["show version", "show version brief"])
def test_no_hardware(runtime: Muninn, command: str) -> None:
    """A release and build alone suffice even when no platform is printed."""
    output = CAPTURE.split("cisco XRd Control Plane")[0]
    result = runtime.parse("ios-xr", command, output)
    assert result["software_version"] == "26.1.1 LNT"
    assert result["build_info"]["label"] == "26.1.1"
    assert {"chassis", "processor", "memory", "chassis_detail"}.isdisjoint(result)


@pytest.mark.parametrize("command", ["show version", "show version brief"])
def test_no_banner(runtime: Muninn, command: str) -> None:
    """The build version alone cannot replace the software version banner."""
    output = CAPTURE.split("Build Information:")[1]
    with pytest.raises(ParseError, match="software_version"):
        runtime.parse("ios-xr", command, output)
