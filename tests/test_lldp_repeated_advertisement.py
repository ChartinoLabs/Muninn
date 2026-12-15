"""A neighbor repeating its advertisement doesn't fail the parse."""

from pathlib import Path

import pytest

from muninn import Muninn

FIXTURES = Path(__file__).parent / "parsers"


def _first(folder: str) -> str:
    return sorted((FIXTURES / folder).glob("*/input.txt"))[0].read_text()


def test_repeated_summary_row_is_ignored() -> None:
    """The same row twice parses like the row once."""
    text = _first("nxos/show_lldp_neighbors")
    lines = text.splitlines()
    row = next(i for i, line in enumerate(lines) if line.startswith("Device ID")) + 1
    while not lines[row].strip():
        row += 1
    repeated = "\n".join([*lines[: row + 1], lines[row], *lines[row + 1 :]])
    once = Muninn().parse("nxos", "show lldp neighbors", text)
    assert Muninn().parse("nxos", "show lldp neighbors", repeated) == once


@pytest.mark.parametrize("os", ["nxos", "aci"])
def test_repeated_detail_block_is_ignored(os: str) -> None:
    """The same neighbor block twice parses like the block once."""
    text = _first(f"{os}/show_lldp_neighbors_detail")
    start = text.index("Chassis id:")
    end = text.find("Chassis id:", start + 1)
    block = text[start:end] if end != -1 else text[start:]
    repeated = text[:start] + block + "\n" + text[start:]
    once = Muninn().parse(os, "show lldp neighbors detail", text)
    assert Muninn().parse(os, "show lldp neighbors detail", repeated) == once
