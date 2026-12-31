"""Check malformed IOS-XR ENVMON continuations."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


@pytest.mark.parametrize(
    ("replacement", "bad_row"),
    [
        ("    19x", "19x"),
        ("    256", "256"),
        ("195", "195"),
        ("    195\n    42", "42"),
    ],
)
def test_invalid_envmon_continuation(
    runtime: Muninn, replacement: str, bad_row: str
) -> None:
    """Only one indented byte can finish a wrapped ENVMON record."""
    cases = Path(__file__).parent / "cisco_iosxr" / "show_diag_details"
    raw = (cases / "009_repeated_records" / "input.txt").read_text()
    tail = next(line for line in raw.splitlines() if line.strip() == "195")
    with pytest.raises(ParseError, match=bad_row):
        runtime.parse("iosxr", "show diag details", raw.replace(tail, replacement, 1))
