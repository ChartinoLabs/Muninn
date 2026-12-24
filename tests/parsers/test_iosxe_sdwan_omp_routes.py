"""Rows of `show sdwan omp routes` that a fixture can't cover."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

CAPTURE = (
    Path(__file__).parent
    / "iosxe/show_sdwan_omp_routes_10.114.254.3_32/001_genie/input.txt"
)


def test_unreadable_path_row_raises() -> None:
    """A path row the parser can't read must not disappear."""
    output = CAPTURE.read_text().replace("78     1002", "78     unknown", 1)

    with pytest.raises(ParseError, match="Invalid OMP route row"):
        Muninn().parse("iosxe", "show sdwan omp routes", output)
