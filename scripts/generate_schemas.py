"""Generate the other result types from the TypedDicts that parsers declare.

The TypedDict in the parser's module is the primary schema. From it, this writes:

- ``muninn.models``: Pydantic models
- ``muninn.nulls``: TypedDicts with every field present, ``None`` if not reported

Run ``uv run python scripts/generate_schemas.py`` after changing a parser's schema.
With ``--check``, nothing is written and the exit status is 1 if a generated file
is missing, out of date or left over.
"""

import argparse
import importlib
import inspect
import pkgutil
import subprocess
import sys
import tempfile
import typing
from pathlib import Path
from types import ModuleType, UnionType
from typing import Annotated, Any, Literal, NotRequired, Required, Union

from muninn.nulls import required_fields
from muninn.parser import BaseParser
from muninn.schema import SchemaDoc

PACKAGE_DIR = Path(__file__).resolve().parent.parent / "src" / "muninn"
PYPROJECT = str(PACKAGE_DIR.parent.parent / "pyproject.toml")

PARSER_MODULES = tuple(
    info.name.removeprefix("muninn.parsers.")
    for info in pkgutil.walk_packages([str(PACKAGE_DIR / "parsers")], "muninn.parsers.")
    if not info.ispkg and not info.name.rpartition(".")[2].startswith("_")
)

_SCHEMA_DOC_IMPORT = "from muninn.schema import SchemaDoc"


class ModelsWriter:
    """Build the source of one Pydantic models module, nested models first."""

    package = "models"
    title = "Pydantic models"
    base = "MuninnModel"
    suffix = "Model"
    default = " = None"

    def __init__(self, parser_module: ModuleType) -> None:
        """Prepare to read the parsers of one module."""
        self.parser_module = parser_module
        self.classes: list[str] = []
        self.started: dict[str, object] = {}
        self.finished: set[str] = set()
        self.typing_imports: set[str] = set()
        self.pydantic_imports: set[str] = set()

    def _type_name(self, hint: Any) -> str:  # noqa: ANN401
        origin, args = typing.get_origin(hint), typing.get_args(hint)
        if typing.is_typeddict(hint):
            self._add_model(hint)
            return f"{hint.__name__}{self.suffix}"
        if origin is Annotated:
            self.typing_imports.add("Annotated")
            docs = [repr(item) for item in args[1:] if isinstance(item, SchemaDoc)]
            return f"Annotated[{', '.join([self._type_name(args[0]), *docs])}]"
        if hint is Any:
            self.typing_imports.add("Any")
            return "Any"
        if hint is type(None):
            return "None"
        if origin in (Union, UnionType):
            # Python caches `int | str` and `str | int` as one type, so the order
            # of args depends on which parser module was imported first.
            names = sorted(self._type_name(arg) for arg in args)
            return " | ".join(sorted(names, key="None".__eq__))
        if origin is Literal:
            self.typing_imports.add("Literal")
            return f"Literal[{', '.join(map(repr, args))}]"
        if origin in (dict, list):
            return f"{origin.__name__}[{', '.join(map(self._type_name, args))}]"
        if hint in (str, int, float, bool, object, dict, list):
            return hint.__name__
        raise TypeError(f"{self.parser_module.__name__}: cannot convert {hint}")

    def _field(self, name: str, hint: Any, required: bool) -> str:  # noqa: ANN401
        if typing.get_origin(hint) in (NotRequired, Required):
            (hint,) = typing.get_args(hint)
        if not required and typing.get_origin(hint) is Annotated:
            hint = Annotated[hint.__origin__ | None, *hint.__metadata__]
        elif not required:
            hint |= None
        type_name = self._type_name(hint)
        if (self.started.keys() - self.finished) & self._typeddict_names(hint):
            type_name = repr(type_name)  # recursive, so not defined yet
        return f"    {name}: {type_name}" + ("" if required else self.default)

    def _typeddict_names(self, hint: Any) -> set[str]:  # noqa: ANN401
        if typing.is_typeddict(hint):
            return {f"{hint.__name__}{self.suffix}"}
        if typing.get_origin(hint) is Literal:
            return set()
        return set().union(*map(self._typeddict_names, typing.get_args(hint)))

    def _add_model(self, schema: Any, name: str = "", extra: str = "") -> None:  # noqa: ANN401
        name = name or f"{schema.__name__}{self.suffix}"
        if name in self.started:
            if self.started[name] is not schema:
                raise TypeError(
                    f"{self.parser_module.__name__}: two types named {name}"
                )
            return
        self.started[name] = schema
        required = required_fields(schema)
        fields = [
            self._field(field, hint, field in required)
            for field, hint in typing.get_type_hints(
                schema, include_extras=True
            ).items()
        ]
        self.classes.append(
            f'class {name}({self.base}):\n    """{schema.__doc__}"""\n\n'
            + "\n".join(fields)
            + extra
        )
        self.finished.add(name)

    def _add_result(self, parser: type[BaseParser[Any]]) -> None:
        """Add the model a user calls, named after the parser."""
        name = parser.__name__.removesuffix("Parser") + "Model"
        self.typing_imports.add("Self")
        parse_method = (
            "\n\n    @classmethod\n    def parse(cls, output: str) -> Self:\n"
            f'        """Parse CLI output with ``{parser.__name__}``."""\n'
            f"        return cls.model_validate({parser.__name__}.parse(output))"
        )
        result = _result_type(parser)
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
        body = "\n\n\n".join(self.classes)
        return (
            f'"""{self.title} for ``{self.parser_module.__name__}``.\n\n'
            "Generated by scripts/generate_schemas.py. Do not edit.\n"
            f'"""\n\n{self._imports(parsers, body)}\n\n\n{body}\n'
        )

    def _imports(self, parsers: list[type[BaseParser[Any]]], body: str) -> str:
        imports = [_typing_import(self.typing_imports) + "\n"]
        if self.pydantic_imports:
            names = ", ".join(sorted(self.pydantic_imports))
            imports.append(f"from pydantic import {names}\n")
        if "(MuninnModel)" in body:
            imports.append("from muninn.models import MuninnModel")
        if "SchemaDoc(" in body:
            imports.append(_SCHEMA_DOC_IMPORT)
        names = ", ".join(sorted(parser.__name__ for parser in parsers))
        imports.append(f"from {self.parser_module.__name__} import {names}")
        return "\n".join(imports)


class NullsWriter(ModelsWriter):
    """Build the source of one module of TypedDicts with every field present."""

    package = "nulls"
    title = "Results with nulls"
    base = "TypedDict"
    suffix = "WithNulls"
    default = ""

    def _add_result(self, parser: type[BaseParser[Any]]) -> None:
        """Add the type the parser names as its second type argument."""
        result = _result_type(parser)
        if typing.is_typeddict(result):
            self._add_model(result)
            return
        name = parser.__name__.removesuffix("Parser") + "ResultWithNulls"
        if name in self.started:
            raise TypeError(f"{self.parser_module.__name__}: two types named {name}")
        self.classes.append(f"{name} = {self._type_name(result)}")

    def _imports(self, parsers: list[type[BaseParser[Any]]], body: str) -> str:
        del parsers  # the parser module imports this one
        if "(TypedDict)" in body:
            self.typing_imports.add("TypedDict")
        imports = _typing_import(self.typing_imports)
        return f"{imports}\n\n{_SCHEMA_DOC_IMPORT}" if "SchemaDoc(" in body else imports


def _result_type(parser: type[BaseParser[Any]]) -> Any:  # noqa: ANN401
    """Return the type ``parse`` declares, with its descriptions."""
    return typing.get_type_hints(parser.parse, include_extras=True)["return"]


def _typing_import(names: set[str]) -> str:
    return f"from typing import {', '.join(sorted(names))}" if names else ""


def _format(sources: dict[Path, str]) -> dict[Path, str]:
    """Format every source with one ruff run, which is much faster than one each."""
    with tempfile.TemporaryDirectory() as tmp:
        files = {path: Path(tmp, f"{i}.py") for i, path in enumerate(sources)}
        for path, file in files.items():
            file.write_text(sources[path])
        subprocess.run(
            [sys.executable, "-m", "ruff", "check", "-q", "--config", PYPROJECT]
            + ["--select", "I", "--fix-only", tmp],
            check=True,
        )
        subprocess.run(
            [sys.executable, "-m", "ruff", "format", "-q", "--config", PYPROJECT, tmp],
            check=True,
        )
        return {path: file.read_text() for path, file in files.items()}


def generate(parser_modules: tuple[str, ...]) -> dict[Path, str]:
    """Map each generated file to the source it should contain."""
    return _format(
        {
            PACKAGE_DIR.joinpath(writer.package, *name.split(".")).with_suffix(
                ".py"
            ): writer(importlib.import_module(f"muninn.parsers.{name}")).source()
            for name in parser_modules
            for writer in (ModelsWriter, NullsWriter)
        }
    )


def main() -> int:
    """Write the files, or with ``--check`` report the ones that differ."""
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--check", action="store_true", help="report drift, do not write")
    check = cli.parse_args().check
    expected = generate(PARSER_MODULES)
    existing = {
        path: path.read_text()
        for writer in (ModelsWriter, NullsWriter)
        for path in (PACKAGE_DIR / writer.package).glob("*/*.py")
    }
    stale = [
        path
        for path in sorted(expected.keys() | existing.keys())
        if expected.get(path) != existing.get(path)
    ]
    for path in stale:
        print(path.relative_to(PACKAGE_DIR))  # noqa: T201
        if check:
            continue
        if path in expected:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(expected[path])
        else:
            path.unlink()
    if check and stale:
        print("Out of date. Run: uv run python scripts/generate_schemas.py")  # noqa: T201
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
