"""Parse Extreme EXOS 'show lldp neighbors' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    fields,
    heading,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_lldp_neighbors import (
        ShowLldpNeighborsResultWithNulls,
    )

ChassisId = Annotated[str, SchemaDoc("Advertised chassis ID.")]


class Neighbor(TypedDict):
    """Neighbor lifetime, age, and advertised name."""

    ttl: NotRequired[int]
    age: NotRequired[int]
    system_name: NotRequired[str]


class ShowLldpNeighborsResult(TypedDict):
    """Neighbors by local port, chassis ID, and remote port."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Neighbor]]]


def _rows(data: list[str]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for row in data:
        if rows and row.startswith(" " * 27) and not rows[-1][1]:
            rows[-1] = (rows[-1][0], row[27:])
        elif len(row.split()) == 2:
            rows.append((row, ""))
        else:
            rows.append((row[:27], row[27:]))
    return rows


def _neighbor(prefix: str, rest: str) -> tuple[str, str, str, Neighbor]:
    # Chassis and port IDs can contain spaces or fill the entire column.
    local = prefix[:8].strip()
    chassis = prefix[8:].strip()
    remote = rest[:19].strip()
    row = prefix.ljust(27) + rest
    if not re.fullmatch(PORT, local) or not chassis or not remote or len(rest) < 19:
        raise ValueError(f"Invalid LLDP row: {row}")
    ttl, age, name = rest[19:27].strip(), rest[27:35].strip(), rest[35:].strip()
    if ttl and (len(ttl.split()) > 1 or len(age.split()) > 1):
        parts = rest[19:].split(maxsplit=2)
        ttl, age = parts[:2]
        name = parts[2] if len(parts) > 2 else ""
    entry = cast(
        Neighbor, fields(row, {"ttl": ttl, "age": age}, numbers=("ttl", "age"))
    )
    if populated(name) and name != "Not-Advertised":
        entry["system_name"] = name
    return local, chassis, remote, entry


@register(OS.EXTREME_EXOS, "show lldp neighbors")
class ShowLldpNeighborsParser(
    BaseParser[ShowLldpNeighborsResult, "ShowLldpNeighborsResultWithNulls"]
):
    """Parse 'show lldp neighbors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsResult:
        """Parse the output of 'show lldp neighbors'."""
        rows = heading(
            lines(output),
            "Neighbor Neighbor Neighbor",
            "Port Chassis ID Port ID TTL Age System Name",
        )
        data, tail = table(rows, "=+")
        if tail and tail != [
            "NOTE: The Chassis ID and/or Port ID might be truncated to fit the screen."
        ]:
            raise ValueError(f"Unexpected LLDP footer: {tail}")
        result = ShowLldpNeighborsResult(neighbors={})
        for prefix, rest in _rows(data):
            local, chassis, remote, entry = _neighbor(prefix, rest)
            neighbors = (
                result["neighbors"].setdefault(port(local), {}).setdefault(chassis, {})
            )
            insert(neighbors, port(remote), entry, prefix + rest)
        return result
