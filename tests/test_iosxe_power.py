"""IOS-XE power supply rows in a form no capture has shown."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

CAPTURE = Path(__file__).parent / "parsers/iosxe/show_power/003_no_supplies/input.txt"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("-------  -----\n", "-------  -----\n1A  unfamiliar supply row\n"),
        ("0          660        0", "0          660         "),
    ],
)
def test_unreadable_rows_are_errors(old: str, new: str) -> None:
    """A supply or summary row isn't left out."""
    output = CAPTURE.read_text()
    assert old in output
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", "show power", output.replace(old, new, 1))


def test_unreadable_module_lines_are_errors() -> None:
    """A power module line isn't left out."""
    output = (CAPTURE.parents[1] / "005_router_modules/input.txt").read_text()
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", "show power", output.replace("0 Watts", "unfamiliar"))


@pytest.mark.parametrize(
    ("fixture", "headings"),
    [("001_basic", slice(0, 3)), ("002_with_oper_priority", slice(2, 5))],
)
def test_inline_priority_headings_without_rows(fixture: str, headings: slice) -> None:
    """A switch without PoE ports prints only the headings."""
    capture = CAPTURE.parents[2] / "show_power_inline_priority" / fixture / "input.txt"
    lines = capture.read_text().splitlines()[headings]
    assert set(lines[-1]) == {"-", " "}
    parse = Muninn().parse
    with pytest.raises(EmptyOutputError):
        parse("iosxe", "show power inline priority", "\n".join(lines))
    with pytest.raises(ParseError):
        parse("iosxe", "show power inline priority", "\n".join([*lines, "unfamiliar"]))
