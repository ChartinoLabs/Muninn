"""Tests for local parser overlay loading."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from uuid import uuid4

from muninn.config import ExecutionMode
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.runtime import Muninn
from muninn.tags import ParserTag


def test_load_local_parsers_from_path(tmp_path: Path) -> None:
    """Local parser modules can be loaded from an external path."""
    runtime = Muninn(autoload_builtins=False)
    runtime.configuration.set_execution_mode(ExecutionMode.LOCAL_FIRST_FALLBACK)

    @register("nxos", "show version")
    class BuiltInParser(BaseParser):
        tags = frozenset({ParserTag.SYSTEM})

        @classmethod
        def parse(cls, output: str) -> dict[str, str]:
            return {"source": "built_in"}

    runtime.registry.register_parser("nxos", "show version", BuiltInParser, "built_in")

    package_name = f"local_parsers_{uuid4().hex}"
    package_dir = tmp_path / package_name
    package_dir.mkdir()
    (package_dir / "__init__.py").write_text("", encoding="utf-8")
    (package_dir / "show_version.py").write_text(
        "from muninn.registry import register\n"
        "from muninn.parser import BaseParser\n"
        "\n"
        "@register('nxos', 'show version')\n"
        "class LocalShowVersionParser(BaseParser):\n"
        "    @classmethod\n"
        "    def parse(cls, output: str) -> dict[str, str]:\n"
        "        return {'source': 'local'}\n",
        encoding="utf-8",
    )

    imported_modules = runtime.load_local_parsers([tmp_path])
    assert any(module.endswith("show_version") for module in imported_modules)

    result = runtime.parse("nxos", "show version", "show version output")
    assert result == {"source": "local"}

    candidates = runtime.registry.get_parser_candidates("nxos", "show version")
    assert candidates[0].source == "local"


_LOCAL_PARSER = """\
from muninn.registry import register
from muninn.parser import BaseParser

@register("nxos", "show version")
class LocalVersion(BaseParser):
    @classmethod
    def parse(cls, output):
        return {"source": SOURCE}
"""


def test_same_package_name_in_different_roots(tmp_path: Path) -> None:
    """A parser and its relative imports belong to their own overlay root."""
    original_path = sys.path.copy()
    runtimes = []
    for source in ("first", "second"):
        root = tmp_path / source
        package = root / "overlay_pkg"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "data.py").write_text(f"SOURCE = {source!r}", encoding="utf-8")
        (package / "version.py").write_text(
            "from .data import SOURCE\n" + _LOCAL_PARSER, encoding="utf-8"
        )
        runtime = Muninn(autoload_builtins=False)
        imported = runtime.load_local_parsers([root])
        assert set(imported) == {
            "overlay_pkg",
            "overlay_pkg.data",
            "overlay_pkg.version",
        }
        runtimes.append(runtime)

    first, second = runtimes
    assert first.parse("nxos", "show version", "x") == {"source": "first"}
    assert second.parse("nxos", "show version", "x") == {"source": "second"}
    assert sys.path == original_path


def test_local_module_can_share_an_imported_name(tmp_path: Path) -> None:
    """A top-level parser file must not reuse or replace the standard library."""
    (tmp_path / "json.py").write_text(
        "SOURCE = 'local'\n" + _LOCAL_PARSER, encoding="utf-8"
    )
    runtime = Muninn(autoload_builtins=False)
    assert runtime.load_local_parsers([tmp_path]) == ["json"]
    assert runtime.parse("nxos", "show version", "x") == {"source": "local"}
    assert sys.modules["json"] is json
