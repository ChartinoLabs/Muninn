"""Repeated mappings in 'show ip nat statistics'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

CAPTURE = (
    Path(__file__).parent
    / "parsers/ios/show_ip_nat_statistics/004_interface_mapping/input.txt"
)


def test_repeated_policy_is_an_error() -> None:
    """A second mapping with the same access list doesn't replace the first."""
    output = CAPTURE.read_text()
    row = next(line for line in output.splitlines() if line.startswith("[Id: 1]"))
    repeated = output.replace(row, f"{row}\n{row.replace('Id: 1', 'Id: 2')}")
    with pytest.raises(ParseError, match="Repeated NAT mapping"):
        Muninn().parse("ios", "show ip nat statistics", repeated)
