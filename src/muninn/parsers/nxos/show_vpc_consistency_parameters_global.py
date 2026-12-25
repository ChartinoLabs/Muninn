"""Parse 'show vpc consistency-parameters global' on NX-OS."""

from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fabric import insert, reported, table

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vpc_consistency_parameters_global import (
        ShowVpcConsistencyParametersGlobalResultWithNulls,
    )


ParameterName = Annotated[str, SchemaDoc("Global vPC consistency parameter name.")]


class Parameter(TypedDict, total=False):
    """Consistency type and the two independently wrapped values."""

    type: int
    local_value: str
    peer_value: str


class ShowVpcConsistencyParametersGlobalResult(TypedDict):
    """Global consistency checks by parameter name."""

    parameters: dict[ParameterName, Parameter]


def _rows(output: str) -> Iterator[tuple[str, str, str, str]]:
    """Use the heading offsets because any of the last three columns can be blank."""
    header, lines = table(output, "Name Type Local Value Peer Value")
    kind, local, peer = (
        header.index(label) for label in ("Type", "Local Value", "Peer Value")
    )
    row: list[str] = []
    for line in lines:
        cells = [
            line[:kind].strip(),
            line[kind:local].strip(),
            line[local:peer].strip(),
            line[peer:].strip(),
        ]
        # A blank type still starts a parameter if values begin on this line.
        continuing = any(
            value.endswith(",") or value.count("(") > value.count(")")
            for value in row[2:]
        )
        if cells[1] or (cells[0] and any(cells[2:]) and not continuing):
            if not cells[0] or (reported(cells[1]) and not cells[1].isdecimal()):
                raise ValueError(f"Invalid consistency parameter: {line}")
            if row:
                yield row[0], row[1], row[2], row[3]
            row = cells
        else:
            _continue_row(row, cells, line, kind)
    if row:
        yield row[0], row[1], row[2], row[3]


def _continue_row(row: list[str], cells: list[str], line: str, width: int) -> None:
    """Join only incomplete names or values across physical lines."""
    for column in (0, 2, 3):
        if not cells[column]:
            continue
        previous = row[column] if row else ""
        # Names wrap at a word boundary, leaving two spaces before Type.
        wrapped_name = (
            column == 0
            and bool(row)
            and reported(row[1])
            and len(previous) + 1 + len(cells[0].split()[0]) > width - 2
        )
        if not previous or not (
            wrapped_name
            or previous.endswith(",")
            or previous.count("(") > previous.count(")")
        ):
            raise ValueError(f"Unexpected continuation: {line}")
        row[column] += " " + cells[column]


@register(OS.CISCO_NXOS, "show vpc consistency-parameters global")
class ShowVpcConsistencyParametersGlobalParser(
    BaseParser[
        ShowVpcConsistencyParametersGlobalResult,
        "ShowVpcConsistencyParametersGlobalResultWithNulls",
    ]
):
    """Parse 'show vpc consistency-parameters global' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPC})

    @classmethod
    def parse(cls, output: str) -> ShowVpcConsistencyParametersGlobalResult:
        """Retain checks even when both values are blank."""
        parameters: dict[str, Parameter] = {}
        for name, kind, local, peer in _rows(output):
            entry = Parameter()
            if reported(kind):
                entry["type"] = int(kind)
            if reported(local) and local != '""':
                entry["local_value"] = local
            if reported(peer) and peer != '""':
                entry["peer_value"] = peer
            insert(parameters, name, entry, name)
        if not parameters:
            raise ValueError("No consistency parameters")
        return ShowVpcConsistencyParametersGlobalResult(parameters=parameters)
