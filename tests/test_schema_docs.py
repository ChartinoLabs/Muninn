"""Dictionary keys must say what they are (rule 4 of the output conventions).

``undocumented_keys.json`` lists the parser modules that existed before this check and
still have a plain ``str`` key. Remove a module once all its keys have a ``SchemaDoc``.
Don't add new ones.
"""

import json
import runpy
import typing
from pathlib import Path
from typing import Annotated, Any, NotRequired, TypedDict

import pytest
from pydantic import BaseModel

from muninn import Muninn, SchemaDoc
from muninn.nulls import fill_nulls

_KNOWN = Path(__file__).with_name("undocumented_keys.json")
_SCRIPTS = Path(__file__).parent.parent / "scripts"


def _has_plain_key(hint: Any, seen: set[Any]) -> bool:  # noqa: ANN401
    if typing.is_typeddict(hint):
        if hint in seen:
            return False
        seen.add(hint)
        fields = typing.get_type_hints(hint, include_extras=True).values()
        return any(_has_plain_key(field, seen) for field in fields)
    args = typing.get_args(hint)
    if typing.get_origin(hint) is dict:
        metadata = getattr(args[0], "__metadata__", ())
        if not any(isinstance(item, SchemaDoc) for item in metadata):
            return True
    return any(_has_plain_key(arg, seen) for arg in args)


def test_dictionary_keys_are_documented() -> None:
    """Only the listed modules may have a key without a description."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    parsers = {spec.parser_cls for spec in runtime.registry.list_command_specs()}
    actual = {
        parser.__module__.removeprefix("muninn.parsers.")
        for parser in parsers
        if _has_plain_key(
            typing.get_type_hints(parser.parse, include_extras=True)["return"], set()
        )
    }
    known = set(json.loads(_KNOWN.read_text()))
    assert not actual - known, "describe these parsers' keys with SchemaDoc"
    assert not known - actual, f"documented now, remove from {_KNOWN.name}"


_Key = Annotated[str, SchemaDoc("Neighbor's ID.")]


class _Entry(TypedDict):
    cost: NotRequired[Annotated[int, SchemaDoc("Cost of the link.")]]


class _Result(TypedDict):
    neighbors: dict[_Key, _Entry]


@pytest.mark.parametrize(
    ("hint", "expected"),
    [
        (_Result, False),
        (dict[_Key, _Result], False),
        (dict[str, _Result], True),
        (dict[_Key, list[dict[str, int]]], True),
        (_Entry | dict[Annotated[str, "not a description"], int], True),
    ],
)
def test_plain_keys_are_found(hint: Any, expected: bool) -> None:  # noqa: ANN401
    """Keys count at every level; only a ``SchemaDoc`` describes one."""
    assert _has_plain_key(hint, set()) is expected


def test_descriptions_reach_json_schema() -> None:
    """Pydantic shows them for the fields of a model."""

    class Entry(BaseModel):
        cost: Annotated[int | None, SchemaDoc("Cost of the link.")] = None

    cost = Entry.model_json_schema()["properties"]["cost"]
    assert cost["description"] == "Cost of the link."


def test_descriptions_reach_the_parser_library() -> None:
    """The catalog also covers parsers that return a dictionary of entries."""

    class Parser:
        @classmethod
        def parse(cls, output: str) -> dict[_Key, _Entry]:
            raise NotImplementedError

    extract_schema = runpy.run_path(str(_SCRIPTS / "generate_catalog.py"))[
        "extract_schema"
    ]
    assert extract_schema(Parser, {}) == {
        "type": "dict",
        "key": "str",
        "key_description": "Neighbor's ID.",
        "value": {
            "name": "_Entry",
            "fields": {
                "cost": {
                    "type": "int",
                    "required": False,
                    "description": "Cost of the link.",
                }
            },
        },
    }


def test_descriptions_do_not_affect_nulls() -> None:
    """``fill_nulls`` treats a described type like the plain one."""
    assert fill_nulls({"neighbors": {"R1": {}}}, _Result) == {
        "neighbors": {"R1": {"cost": None}}
    }


def test_generated_types_keep_descriptions() -> None:
    """Including optional and recursive fields, whose types are written differently."""
    writer = runpy.run_path(str(_SCRIPTS / "generate_schemas.py"))["ModelsWriter"]
    models = writer(typing)
    field = typing.get_type_hints(_Entry, include_extras=True)["cost"]
    assert models._field("cost", field, required=False) == (
        "    cost: Annotated[int | None, SchemaDoc(text='Cost of the link.')] = None"
    )
    assert models._field("neighbors", dict[_Key, int], required=True) == (
        '    neighbors: dict[Annotated[str, SchemaDoc(text="Neighbor\'s ID.")], int]'
    )
