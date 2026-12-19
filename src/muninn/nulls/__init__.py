"""Parser results with every schema field present.

``fill_nulls`` adds the fields a parser left out, as ``None``. Each module here
mirrors one in ``muninn.parsers`` and holds the matching types, generated from the
parser's TypedDict.
"""

import typing
from collections.abc import Callable
from functools import cache
from types import UnionType
from typing import Any, Literal, NotRequired, Required, Union

_Filler = Callable[[Any], Any]


def required_fields(schema: Any) -> set[str]:  # noqa: ANN401
    """Return the fields of a TypedDict that are always present.

    ``__required_keys__`` ignores NotRequired in modules that use
    ``from __future__ import annotations``.
    """
    hints = typing.get_type_hints(schema, include_extras=True)
    return {
        name
        for name, hint in hints.items()
        if typing.get_origin(hint) is Required
        or (
            typing.get_origin(hint) is not NotRequired
            and name in schema.__required_keys__
        )
    }


def fill_nulls(result: Any, schema: Any) -> Any:  # noqa: ANN401
    """Copy a parser result, adding each missing field of ``schema`` as ``None``.

    Only names fixed by the schema are added. Keys that come from the device, such
    as interfaces or neighbors, are not, and a missing nested section is ``None``
    rather than a section full of ``None``.
    """
    fill = _filler(schema)
    return fill(result) if fill else result


@cache
def _filler(hint: Any) -> _Filler | None:  # noqa: ANN401
    """Return a function that fills values of this type, None if nothing to fill."""
    if typing.is_typeddict(hint):
        return _typeddict_filler(hint)
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if origin in (Union, UnionType):
        return _union_filler(args)
    if origin in (dict, list) and (fill := _filler(args[-1])):
        return _container_filler(origin, fill)
    return None


def _container_filler(container: type, fill: _Filler) -> _Filler:
    if container is dict:
        return lambda value: {key: fill(item) for key, item in value.items()}
    return lambda value: [fill(item) for item in value]


def _typeddict_filler(schema: Any) -> _Filler:  # noqa: ANN401
    hints = typing.get_type_hints(schema)
    nulls = dict.fromkeys(hints)
    nested: list[tuple[str, _Filler]] | None = None

    def fill(value: dict[str, Any]) -> dict[str, Any]:
        nonlocal nested
        if nested is None:  # looked up on first use because schemas can be recursive
            nested = [(name, f) for name, hint in hints.items() if (f := _filler(hint))]
        filled = {**nulls, **value}
        for name, fill_field in nested:
            if filled[name] is not None:
                filled[name] = fill_field(filled[name])
        return filled

    return fill


def _union_filler(args: tuple[Any, ...]) -> _Filler | None:
    fillers = [(arg, fill) for arg in args if (fill := _filler(arg))]
    if not fillers:
        return None

    def fill(value: Any) -> Any:  # noqa: ANN401
        for arg, fill_arg in fillers:
            if _matches(value, arg):
                return fill_arg(value)
        return value

    return fill


def _matches(value: Any, hint: Any) -> bool:  # noqa: ANN401
    """Tell which member of a union a value belongs to."""
    if typing.is_typeddict(hint):
        hints = typing.get_type_hints(hint)
        return (
            isinstance(value, dict)
            and required_fields(hint) <= value.keys() <= hints.keys()
            and all(_matches(item, hints[name]) for name, item in value.items())
        )
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if origin in (Union, UnionType):
        return any(_matches(value, arg) for arg in args)
    if origin is Literal:
        return value in args
    if origin is dict:
        return isinstance(value, dict) and all(
            _matches(item, args[1]) for item in value.values()
        )
    if origin is list:
        return isinstance(value, list) and all(
            _matches(item, args[0]) for item in value
        )
    if hint is float:
        return type(value) in (int, float)
    return hint in (Any, object) or type(value) is hint
