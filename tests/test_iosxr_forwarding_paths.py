"""Verify label-independent forwarding identities."""

from pathlib import Path

from muninn import Muninn


def test_equal_label_paths() -> None:
    """A blank local label continues the previous forwarding entry."""
    directory = (
        Path(__file__).parent
        / "parsers/cisco_iosxr/show_mpls_forwarding_interface_detail_xrd"
    )
    text = (directory / "001_xrd/input.txt").read_text()
    rows = text[text.index("24000 ") : text.index("24001 ")]
    output = text + rows.replace("24000 ", "      ").replace("10.10.0.2", "10.10.0.3")
    result = Muninn().parse(
        "ios-xr", (directory / "command.txt").read_text().strip(), output
    )
    assert set(result["192.0.2.2/32"]["prefix_paths"]) == {"10.10.0.2", "10.10.0.3"}
