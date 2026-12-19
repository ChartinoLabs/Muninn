"""Parsed output must match the TypedDict each parser declares."""

from __future__ import annotations

from functools import cache
from types import UnionType
from typing import (
    TYPE_CHECKING,
    Any,
    Literal,
    NotRequired,
    Required,
    TypedDict,
    Union,
    get_args,
    get_origin,
    get_type_hints,
    is_typeddict,
)

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator

    from muninn.runtime import Muninn
    from tests.parsers.conftest import ParserTestCase


@cache
def _fields(schema: Any) -> dict[str, tuple[Any, bool]]:  # noqa: ANN401
    """Map each field of a TypedDict to its type and whether it is required.

    ``__required_keys__`` alone is not enough: it ignores ``NotRequired`` in
    modules that use ``from __future__ import annotations``.
    """
    fields = {}
    for name, hint in get_type_hints(schema, include_extras=True).items():
        required = name in schema.__required_keys__
        if get_origin(hint) in (NotRequired, Required):
            required = get_origin(hint) is Required
            (hint,) = get_args(hint)
        fields[name] = (hint, required)
    return fields


def _typeddict_problems(value: object, schema: Any, path: str) -> Iterator[str]:  # noqa: ANN401
    if not isinstance(value, dict):
        yield f"{path}: expected {schema.__name__}, got {value!r}"
        return
    fields = _fields(schema)
    for name, (_, required) in fields.items():
        if required and name not in value:
            yield f"{path}.{name}: required by {schema.__name__} but missing"
    for name, item in value.items():
        if name not in fields:
            yield f"{path}.{name}: not a field of {schema.__name__}"
        else:
            yield from schema_problems(item, fields[name][0], f"{path}.{name}")


def _container_problems(
    value: object,
    container: type,
    args: tuple[Any, ...],
    path: str,
) -> Iterator[str]:
    if not isinstance(value, container):
        yield f"{path}: expected {container.__name__}, got {value!r}"
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from schema_problems(item, args[1], f"{path}[{key!r}]")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from schema_problems(item, args[0], f"{path}[{index}]")


def _matches_scalar(value: object, expected: type) -> bool:
    if expected is float:
        return type(value) in (int, float)
    # bool is a subclass of int, but a flag is not a number.
    return type(value) is expected


def schema_problems(value: object, expected: Any, path: str = "") -> Iterator[str]:  # noqa: ANN401
    """Yield every place where JSON-like data differs from its declared type."""
    origin = get_origin(expected)
    if expected in (Any, object):
        return
    if is_typeddict(expected):
        yield from _typeddict_problems(value, expected, path)
    elif origin in (Union, UnionType):
        if all(any(schema_problems(value, arg, path)) for arg in get_args(expected)):
            yield f"{path}: {value!r} matches no member of {expected}"
    elif origin is Literal:
        if value not in get_args(expected):
            yield f"{path}: {value!r} is not one of {get_args(expected)}"
    elif origin in (dict, list):
        yield from _container_problems(value, origin, get_args(expected), path)
    elif expected in (str, int, float, bool, dict, list, type(None)):
        if not _matches_scalar(value, expected):
            yield f"{path}: expected {expected.__name__}, got {value!r}"
    else:
        raise TypeError(f"{path}: cannot check values of type {expected}")


class _Entry(TypedDict):
    """Schema whose annotations are strings, like many parser modules."""

    name: str
    count: NotRequired[int]


def test_expected_output_matches_schema(
    parser_test_case: ParserTestCase,
    runtime: Muninn,
) -> None:
    """Type checkers miss these mismatches when a parser casts its result."""
    (candidate,) = runtime.registry.get_parser_candidates(
        parser_test_case["os"],
        parser_test_case["command"],
    )
    schema = get_type_hints(candidate.parser_cls.parse)["return"]
    assert not list(schema_problems(parser_test_case["expected"], schema))


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        ({"name": "a"}, None),
        ({"name": "a", "count": 1}, None),
        ({"count": 1}, ".name: required by _Entry but missing"),
        ({"name": "a", "extra": 1}, ".extra: not a field of _Entry"),
        ({"name": "a", "count": True}, ".count: expected int, got True"),
    ],
)
def test_schema_problems(value: dict[str, object], problem: str | None) -> None:
    """Missing, unknown and mistyped fields are reported; optional ones are not."""
    assert list(schema_problems(value, _Entry)) == ([problem] if problem else [])
