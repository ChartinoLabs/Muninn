"""Source markers in IOS-XE 'show network-clocks synchronization'."""

from pathlib import Path

import pytest

from muninn import Muninn

OUTPUT = (
    Path(__file__).parent
    / "parsers/iosxe/show_network_clocks_synchronization/001_basic/input.txt"
).read_text()


@pytest.mark.parametrize(
    ("marker", "field"), [("#", "force_selected"), ("&", "manually_switched")]
)
def test_source_marker(marker: str, field: str) -> None:
    """A marker from the legend is a field and not part of the name."""
    output = OUTPUT.replace("*Gi0/0/2", f"{marker}Gi0/0/2")
    result = Muninn().parse("iosxe", "show network-clocks synchronization", output)
    source = result["interfaces"]["GigabitEthernet0/0/2"]
    assert source["selected"] is True
    assert source[field] is True
    assert field not in result["interfaces"]["GigabitEthernet0/0/6"]
