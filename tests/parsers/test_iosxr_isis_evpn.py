"""Check IOS-XR instance headings and MAC bindings using edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_XR = Path(__file__).parent / "cisco_iosxr"


@pytest.mark.parametrize(
    ("command", "case", "error"),
    [
        ("show isis database", "001_xrd", "LSP before IS-IS database heading"),
        ("show isis database detail", "001_basic", "LSP before IS-IS database heading"),
        ("show isis interface", "001_basic", "Interface before IS-IS instance heading"),
        ("show isis neighbors", "001_basic", "Neighbor before IS-IS instance heading"),
        (
            "show isis neighbors detail",
            "001_basic",
            "Neighbor before IS-IS instance heading",
        ),
    ],
)
def test_missing_heading(runtime: Muninn, command: str, case: str, error: str) -> None:
    """Reject rows even when a valid heading follows later."""
    raw = (_XR / command.replace(" ", "_") / case / "input.txt").read_text()
    heading = next(line for line in raw.splitlines() if line.startswith("IS-IS "))
    with pytest.raises(ParseError, match=error):
        runtime.parse("ios-xr", command, raw.replace(heading, "", 1))


def test_missing_count_heading(runtime: Muninn) -> None:
    """A footer supplies the level but cannot identify the instance."""
    raw = (_XR / "show_isis_database_detail/002_two_instances/input.txt").read_text()
    with pytest.raises(ParseError, match="LSP count before IS-IS database heading"):
        runtime.parse(
            "ios-xr", "show isis database detail", raw[raw.index("Total Level-1") :]
        )


@pytest.mark.parametrize("case", ["001_basic", "002_single_line"])
def test_multiple_bindings(runtime: Muninn, case: str) -> None:
    """Keep both IPs and the original MAC spelling in both terminal widths."""
    raw = (_XR / "show_evpn_evi_mac" / case / "input.txt").read_text()
    mac = "0009.0Fff.0916"
    raw = raw.replace("0001.0001.0001", mac).replace(
        "0001.0001.0003 ::", f"{mac} 10.169.19.4", 1
    )
    bindings = runtime.parse("ios-xr", "show evpn evi mac", raw)["56"][mac]
    assert bindings["::"]["label"] == 24004
    assert bindings["10.169.19.4"]["label"] == 24006


def test_duplicate_binding(runtime: Muninn) -> None:
    """Do not silently overwrite an identical binding key."""
    raw = (_XR / "show_evpn_evi_mac/001_basic/input.txt").read_text()
    with pytest.raises(ParseError, match="Repeated MAC binding"):
        runtime.parse(
            "ios-xr",
            "show evpn evi mac",
            raw.replace("0001.0001.0002", "0001.0001.0001"),
        )
