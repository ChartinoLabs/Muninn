"""Generate Pydantic models from the TypedDicts that parsers declare.

Run ``uv run python scripts/generate_models.py`` after changing the schema of a
parser listed in ``PARSER_MODULES``. With ``--check``, nothing is written and the
exit status is 1 if the committed models are out of date.
"""

import argparse
import importlib
import inspect
import subprocess
import sys
import typing
from pathlib import Path
from types import ModuleType, UnionType
from typing import Any, Literal, NotRequired, Required, Union

from muninn.parser import BaseParser

MODELS_DIR = Path(__file__).resolve().parent.parent / "src" / "muninn" / "models"

PARSER_MODULES = (
    "cisco_iosxr.show_bgp_neighbors",
    "ios.show_version",
    "iosxe.show_ip_interface",
    "juniper_junos.show_chassis_hardware",
    "nxos.show_track",
)


class _ModuleWriter:
    """Build the source of one models module, nested models first."""

    def __init__(self, parser_module: ModuleType) -> None:
        self.parser_module = parser_module
        self.classes: list[str] = []
        self.started: dict[str, object] = {}
        self.finished: set[str] = set()
        self.typing_imports = {"Self"}
        self.pydantic_imports: set[str] = set()

    def _type_name(self, hint: Any) -> str:  # noqa: ANN401
        origin, args = typing.get_origin(hint), typing.get_args(hint)
        if typing.is_typeddict(hint):
            self._add_model(hint)
            return f"{hint.__name__}Model"
        if hint is Any:
            self.typing_imports.add("Any")
            return "Any"
        if hint is type(None):
            return "None"
        if origin in (Union, UnionType):
            return " | ".join(self._type_name(arg) for arg in args)
        if origin is Literal:
            self.typing_imports.add("Literal")
            return f"Literal[{', '.join(map(repr, args))}]"
        if origin in (dict, list):
            return f"{origin.__name__}[{', '.join(map(self._type_name, args))}]"
        if hint in (str, int, float, bool, object, dict, list):
            return hint.__name__
        raise TypeError(f"{self.parser_module.__name__}: cannot convert {hint}")

    def _field(self, schema: Any, name: str, hint: Any) -> str:  # noqa: ANN401
        # ``__required_keys__`` ignores NotRequired in modules that use
        # ``from __future__ import annotations``.
        required = name in schema.__required_keys__
        if typing.get_origin(hint) in (NotRequired, Required):
            required = typing.get_origin(hint) is Required
            (hint,) = typing.get_args(hint)
        type_name = self._type_name(hint if required else hint | None)
        if (self.started.keys() - self.finished) & _typeddict_names(hint):
            type_name = f'"{type_name}"'  # recursive, so not defined yet
        return f"    {name}: {type_name}" + ("" if required else " = None")

    def _add_model(self, schema: Any, name: str = "", extra: str = "") -> None:  # noqa: ANN401
        name = name or f"{schema.__name__}Model"
        if name in self.started:
            if self.started[name] is not schema:
                raise TypeError(
                    f"{self.parser_module.__name__}: two types named {name}"
                )
            return
        self.started[name] = schema
        hints = typing.get_type_hints(schema, include_extras=True)
        fields = [self._field(schema, field, hint) for field, hint in hints.items()]
        self.classes.append(
            f'class {name}(MuninnModel):\n    """{schema.__doc__}"""\n\n'
            + "\n".join(fields)
            + extra
        )
        self.finished.add(name)

    def _add_result(self, parser: type[BaseParser[Any]]) -> None:
        """Add the model a user calls, named after the parser."""
        name = parser.__name__.removesuffix("Parser") + "Model"
        parse_method = (
            "\n\n    @classmethod\n    def parse(cls, output: str) -> Self:\n"
            f'        """Parse CLI output with ``{parser.__name__}``."""\n'
            f"        return cls.model_validate({parser.__name__}.parse(output))"
        )
        result = typing.get_type_hints(parser.parse)["return"]
        if typing.is_typeddict(result):
            self._add_model(result, name, parse_method)
            return
        root = self._type_name(result)
        self.pydantic_imports |= {"ConfigDict", "RootModel"}
        self.classes.append(
            f'class {name}(RootModel[{root}]):\n    """{parser.__doc__}"""\n\n'
            "    model_config = ConfigDict(strict=True)" + parse_method
        )

    def source(self) -> str:
        """Return the formatted module."""
        parsers = [
            value
            for value in vars(self.parser_module).values()
            if inspect.isclass(value)
            and issubclass(value, BaseParser)
            and value.__module__ == self.parser_module.__name__
            and not inspect.isabstract(value)
        ]
        for parser in parsers:
            self._add_result(parser)
        module = self.parser_module.__name__
        body = "\n\n\n".join(self.classes)
        imports = [f"from typing import {', '.join(sorted(self.typing_imports))}\n"]
        if self.pydantic_imports:
            names = ", ".join(sorted(self.pydantic_imports))
            imports.append(f"from pydantic import {names}\n")
        local = f"from {module} import {', '.join(sorted(p.__name__ for p in parsers))}"
        if "(MuninnModel)" in body:
            local = f"from muninn.models import MuninnModel\n{local}"
        return _format(
            f'"""Pydantic models for ``{module}``.\n\n'
            "Generated by scripts/generate_models.py. Do not edit.\n"
            '"""\n\n' + "\n".join([*imports, local]) + f"\n\n\n{body}\n"
        )


def _typeddict_names(hint: Any) -> set[str]:  # noqa: ANN401
    if typing.is_typeddict(hint):
        return {f"{hint.__name__}Model"}
    if typing.get_origin(hint) is Literal:
        return set()
    return set().union(*map(_typeddict_names, typing.get_args(hint)))


def _format(source: str) -> str:
    return subprocess.run(
        [sys.executable, "-m", "ruff", "format", "-"],
        input=source,
        capture_output=True,
        text=True,
        check=True,
        cwd=MODELS_DIR,
    ).stdout


def generate(parser_modules: tuple[str, ...]) -> dict[Path, str]:
    """Map each models file to the source it should contain."""
    return {
        MODELS_DIR.joinpath(*name.split(".")).with_suffix(".py"): _ModuleWriter(
            importlib.import_module(f"muninn.parsers.{name}")
        ).source()
        for name in parser_modules
    }


def main() -> int:
    """Write the models, or with ``--check`` report the ones that differ."""
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--check", action="store_true", help="report drift, do not write")
    check = cli.parse_args().check
    expected = generate(PARSER_MODULES)
    existing = {path: path.read_text() for path in MODELS_DIR.glob("*/*.py")}
    stale = [
        path
        for path in sorted(expected.keys() | existing.keys())
        if expected.get(path) != existing.get(path)
    ]
    for path in stale:
        print(path.relative_to(MODELS_DIR))  # noqa: T201
        if check:
            continue
        if path in expected:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(expected[path])
        else:
            path.unlink()
    if check and stale:
        print("Out of date. Run: uv run python scripts/generate_models.py")  # noqa: T201
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
