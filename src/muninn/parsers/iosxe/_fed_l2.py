"""Shared IOS-XE FED Layer 2 table fields and command prefixes."""

import re
from functools import cache
from typing import Annotated, TypeVar, cast, get_type_hints

from muninn.schema import SchemaDoc

from ._fed_ifm import scalar
from ._fed_punt import HEX
from ._fields import CELL, is_placeholder, sparse_row

SWITCH = r"show platform software fed switch (?P<switch>[^\s|]+) "
MODE = r"show platform software fed (?P<mode>active|standby) "
SWITCH_DOC = "show platform software fed switch <switch> "
MODE_DOC = "show platform software fed <mode> "

MacAddress = Annotated[str, SchemaDoc("MAC address in the MATM table.")]
AdjacencyId = Annotated[str, SchemaDoc("FED adjacency ID.")]
_T = TypeVar("_T")
_types = cache(get_type_hints)


def adjacency_cells(header: str, line: str) -> list[str]:
    """Restore blank left-aligned fields without splitting the IP headings."""
    columns = list(re.finditer(r"(?:Source|Dest) IP|\S+", header))
    cells = re.findall(CELL, line)
    if 2 < len(cells) < len(columns):
        gaps = tuple(column.start() - 1 for column in columns[1:])
        cells = re.findall(CELL, sparse_row(line, gaps))
    return cells


def entry(schema: type[_T], names: str, cells: list[str], line: str) -> _T:
    """Validate FED columns, including strict Yes/No fields."""
    keys = names.split()
    if len(cells) != len(keys):
        raise ValueError(f"Invalid FED row: {line}")
    fields: dict[str, object] = {}
    for key, value in zip(keys, cells, strict=True):
        if is_placeholder(value):
            continue
        if (key.endswith("_handle") or key == "adj_key") and not re.fullmatch(
            HEX, value
        ):
            raise ValueError(f"Invalid {key}: {line}")
        if _types(schema)[key] is bool:
            if value.lower() not in {"yes", "no"}:
                raise ValueError(f"Invalid {key}: {line}")
            fields[key] = value.lower() == "yes"
        elif (parsed := scalar(schema, key, value, line)) is not None:
            fields[key] = parsed
    return cast(_T, fields)
