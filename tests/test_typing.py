"""Type information must reach users who import a parser directly."""

import subprocess
import sys
from importlib.resources import files
from pathlib import Path

_SNIPPET = """\
from typing import assert_type

from muninn.nulls.iosxe.show_ip_interface import ShowIpInterfaceResultWithNulls
from muninn.parsers.iosxe.show_ip_interface import (
    ShowIpInterfaceParser,
    ShowIpInterfaceResult,
)

assert_type(ShowIpInterfaceParser.parse(""), ShowIpInterfaceResult)
assert_type(ShowIpInterfaceParser.parse_without_nulls(""), ShowIpInterfaceResult)
assert_type(
    ShowIpInterfaceParser.parse_with_nulls(""), ShowIpInterfaceResultWithNulls
)
"""


def test_package_ships_py_typed_marker() -> None:
    """Type checkers ignore an installed package's hints without the marker."""
    assert files("muninn").joinpath("py.typed").is_file()


def test_register_preserves_parser_return_type(tmp_path: Path) -> None:
    """A registered parser keeps its own class type, not ``BaseParser[object]``."""
    snippet = tmp_path / "snippet.py"
    snippet.write_text(_SNIPPET)
    result = subprocess.run(
        [sys.executable, "-m", "ty", "check", "--python", sys.prefix, str(snippet)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
