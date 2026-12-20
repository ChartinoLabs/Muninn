"""Generated schemas must match the parsers they come from."""

import importlib
import json
import subprocess
import sys
from pathlib import Path
from typing import (
    Any,
    ForwardRef,
    Literal,
    NotRequired,
    TypedDict,
    get_args,
    get_origin,
)

import pytest

from muninn import Muninn
from muninn.models.iosxe.show_ip_interface import ShowIpInterfaceModel
from muninn.nulls import fill_nulls
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser

_TESTS = Path(__file__).parent
_SCRIPT = _TESTS.parent / "scripts" / "generate_schemas.py"
_CASES = sorted(
    path.parent for path in (_TESTS / "parsers").glob("*/*/*/expected.json")
)
_RUNTIME = Muninn()


def _command(case: Path) -> str:
    override = case.parent / "command.txt"
    if override.exists():
        return override.read_text().strip()
    return case.parent.name.replace("_", " ")


def test_generated_schemas_are_up_to_date() -> None:
    """A parser's schema must be committed together with what is generated from it."""
    result = subprocess.run(
        [sys.executable, str(_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "case", _CASES, ids=[str(case.relative_to(_TESTS / "parsers")) for case in _CASES]
)
def test_strategies_agree(case: Path) -> None:
    """Both generated forms keep the parser's data and add the same nulls."""
    output = (case / "input.txt").read_text()
    parser, _ = _RUNTIME._select(case.parent.parent.name, _command(case), output)
    module = parser.__module__.replace(".parsers.", ".models.", 1)
    model = getattr(
        importlib.import_module(module),
        parser.__name__.removesuffix("Parser") + "Model",
    )
    result = model.parse(output)
    expected = json.loads((case / "expected.json").read_text())
    assert result.model_dump(exclude_unset=True) == expected
    assert result.model_dump() == parser.parse_with_nulls(output)


@pytest.mark.parametrize(
    "module",
    [
        str(path.relative_to(_TESTS.parent / "src" / "muninn" / "models"))[:-3].replace(
            "/", "."
        )
        for path in sorted((_TESTS.parent / "src/muninn/models").glob("*/*.py"))
    ],
)
def test_parser_names_its_generated_type(module: str) -> None:
    """Without it, ``parse_with_nulls`` is typed as ``dict[str, Any]``."""
    nulls = importlib.import_module(f"muninn.nulls.{module}")
    parsers = [
        value
        for value in vars(importlib.import_module(f"muninn.parsers.{module}")).values()
        if isinstance(value, type)
        and issubclass(value, BaseParser)
        and value.__module__ == f"muninn.parsers.{module}"
    ]
    assert parsers
    for parser in parsers:
        base = next(b for b in parser.__orig_bases__ if get_origin(b) is BaseParser)
        linked = get_args(base)[1]
        assert isinstance(linked, ForwardRef), parser
        assert hasattr(nulls, linked.__forward_arg__)


_DISABLED_INTERFACE = (
    "GigabitEthernet4 is administratively down, line protocol is down\n"
    "  Internet protocol processing disabled\n"
)


def test_unreported_field_is_none() -> None:
    """An interface without an MTU line still has the field."""
    result = ShowIpInterfaceModel.parse(_DISABLED_INTERFACE)
    assert result.interfaces["GigabitEthernet4"].mtu is None

    entry = ShowIpInterfaceParser.parse_with_nulls(_DISABLED_INTERFACE)["interfaces"]
    assert entry["GigabitEthernet4"]["mtu"] is None

    entry = ShowIpInterfaceParser.parse(_DISABLED_INTERFACE)["interfaces"]
    assert "mtu" not in entry["GigabitEthernet4"]


def test_runtime_parse_with_nulls() -> None:
    """The instance and class forms fill nulls; ``parse`` does not."""
    args = ("iosxe", "show ip interface", _DISABLED_INTERFACE)
    expected = ShowIpInterfaceParser.parse_with_nulls(_DISABLED_INTERFACE)
    assert Muninn().parse_with_nulls(*args) == expected
    assert Muninn.parse_with_nulls(*args) == expected
    without_nulls = ShowIpInterfaceParser.parse(_DISABLED_INTERFACE)
    assert Muninn().parse(*args) == without_nulls
    assert Muninn().parse_without_nulls(*args) == without_nulls
    assert Muninn.parse_without_nulls(*args) == without_nulls
    assert (
        ShowIpInterfaceParser.parse_without_nulls(_DISABLED_INTERFACE) == without_nulls
    )


def test_parser_without_schema_is_returned_as_is() -> None:
    """Local parsers need not declare a TypedDict."""

    class LocalParser(BaseParser[dict[str, Any]]):
        @classmethod
        def parse(cls, output: str) -> dict[str, Any]:
            return {"text": output}

    assert LocalParser.parse_with_nulls("x") == {"text": "x"}


class _Counters(TypedDict):
    errors: NotRequired[int]


class _Port(TypedDict):
    kind: Literal["port"]
    counters: NotRequired[_Counters]
    members: NotRequired[list["_Port"]]


class _Tunnel(TypedDict):
    kind: Literal["tunnel"]
    source: NotRequired[str]


@pytest.mark.parametrize(
    ("value", "schema", "expected"),
    [
        ({}, dict[str, _Counters], {}),
        ({"Gi1": {}}, dict[str, _Counters], {"Gi1": {"errors": None}}),
        ({"kind": "port"}, _Port, {"kind": "port", "counters": None, "members": None}),
        (
            {"kind": "port", "counters": {}, "members": [{"kind": "port"}]},
            _Port,
            {
                "kind": "port",
                "counters": {"errors": None},
                "members": [{"kind": "port", "counters": None, "members": None}],
            },
        ),
        ({"kind": "tunnel"}, _Port | _Tunnel, {"kind": "tunnel", "source": None}),
        ({"a": {}}, _Counters | dict[str, _Counters], {"a": {"errors": None}}),
        ("n/a", str | _Counters, "n/a"),
    ],
)
def test_fill_nulls(value: Any, schema: Any, expected: Any) -> None:  # noqa: ANN401
    """Schema fields are added; device keys and sections are not invented."""
    assert fill_nulls(value, schema) == expected
