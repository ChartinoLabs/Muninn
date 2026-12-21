"""Direct parser calls use configured local parsers, as ``Muninn`` does."""

import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from muninn import Muninn, runtime as muninn_runtime
from muninn.parsers.iosxe.show_clock import ShowClockParser

_OUTPUT = "*04:25:14.130 UTC Thu Mar 19 2026"
_LOCAL = """
from typing import NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register


class LocalClock(TypedDict):
    source: str
    zone: NotRequired[str]


@register(OS.CISCO_IOSXE, "show clock")
class LocalClockParser(BaseParser[LocalClock]):
    @classmethod
    def parse(cls, output: str) -> LocalClock:
        {body}
"""


def _clear() -> None:
    for cached in (
        muninn_runtime._direct_runtime,
        muninn_runtime._local_route,
        muninn_runtime._fallback_on_invalid,
    ):
        cached.cache_clear()


@pytest.fixture(autouse=True)
def _fresh_cache() -> Iterator[None]:
    _clear()
    yield
    _clear()


def _configure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, body: str) -> None:
    # A new module name each time, since Python caches imported modules.
    tmp_path.mkdir(exist_ok=True)
    module = tmp_path / f"local_clock_{uuid.uuid4().hex}.py"
    module.write_text(_LOCAL.format(body=body))
    monkeypatch.setenv("MUNINN_PARSER_PATHS", f"{tmp_path}{os.pathsep}{tmp_path}")


def test_local_parser_overrides_direct_call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A direct call and Muninn both return the local parser's result."""
    _configure(monkeypatch, tmp_path, 'return {"source": "local"}')
    assert ShowClockParser.parse(_OUTPUT) == {"source": "local"}
    assert ShowClockParser.parse_with_nulls(_OUTPUT) == {
        "source": "local",
        "zone": None,
    }
    assert Muninn().parse("iosxe", "show clock", _OUTPUT) == {"source": "local"}
    # Only IOS-XE is overridden; NX-OS still gets the built-in parser.
    assert Muninn().parse("nxos", "show clock", _OUTPUT) != {"source": "local"}


def test_failing_local_parser_falls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With the default execution mode, the built-in parser answers instead."""
    _configure(monkeypatch, tmp_path, 'raise ValueError("unsupported")')
    builtin = muninn_runtime.run_parser(ShowClockParser, _OUTPUT)
    assert ShowClockParser.parse(_OUTPUT) == builtin


def test_pyproject_paths_need_explicit_load(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Paths only in pyproject.toml are not imported until load_local_parsers()."""
    _configure(monkeypatch, tmp_path / "parsers", 'return {"source": "local"}')
    monkeypatch.delenv("MUNINN_PARSER_PATHS")
    (tmp_path / "pyproject.toml").write_text(
        f'[tool.muninn]\nparser_paths = ["{tmp_path / "parsers"}"]\n'
    )
    monkeypatch.chdir(tmp_path)
    assert ShowClockParser.parse(_OUTPUT) != {"source": "local"}
    mn = Muninn()
    assert mn.parse("iosxe", "show clock", _OUTPUT) != {"source": "local"}
    mn.load_local_parsers()
    assert mn.parse("iosxe", "show clock", _OUTPUT) == {"source": "local"}


def test_no_parser_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without parser_paths, a direct call runs only the parser it names."""
    monkeypatch.delenv("MUNINN_PARSER_PATHS", raising=False)
    ShowClockParser.parse(_OUTPUT)
    assert muninn_runtime._direct_runtime() is None
