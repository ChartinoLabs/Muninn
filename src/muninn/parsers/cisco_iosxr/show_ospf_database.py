"""IOS-XR OSPF link state database."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AreaId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_database import (
        ShowOspfDatabaseResultWithNulls,
    )

ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]
LsaType = Annotated[
    str, SchemaDoc("LSA type from the area heading, such as `Summary Net`.")
]
LinkStateId = Annotated[str, SchemaDoc("Link state ID from the Link ID column.")]
AdvertisingRouter = Annotated[str, SchemaDoc("Advertising router's OSPF router ID.")]


class Lsa(TypedDict):
    """Link state advertisement counters and identifiers."""

    age: int
    sequence_number: str
    checksum: str
    link_count: NotRequired[int]
    opaque_id: NotRequired[int]
    tag: NotRequired[int]


LsaTable = dict[LinkStateId, dict[AdvertisingRouter, Lsa]]


class Database(TypedDict):
    """Area tables by LSA type and process-wide external LSAs."""

    router_id: str
    areas: NotRequired[dict[AreaId, dict[LsaType, LsaTable]]]
    external: NotRequired[LsaTable]


class ShowOspfDatabaseResult(TypedDict):
    """Database by OSPF process ID."""

    processes: dict[ProcessId, Database]


_PROCESS = re.compile(rf"OSPF Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+)\)")
_AREA = re.compile(
    r"(Router|Net|Summary Net|Summary ASB|Type-10 Opaque Link Area)"
    r" Link States \(Area (\S+)\)"
)
_EXTERNAL = "Type-5 AS External Link States"
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+(\d+)\s+(0x[\da-fA-F]+)"
    r"\s+(0x[\da-fA-F]+)(?:\s+(\d+))?"
)


def _add_lsa(table: LsaTable, kind: str, line: str) -> None:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid LSA: {line}")
    link, router, age, sequence, checksum, extra = match.groups()
    entry = Lsa(age=int(age), sequence_number=sequence, checksum=checksum)
    if kind == "Router":
        entry["link_count"] = int(extra or "")
    elif kind == "Type-10 Opaque Link Area":
        entry["opaque_id"] = int(extra or "")
    elif kind == _EXTERNAL:
        entry["tag"] = int(extra or "")
    elif extra:
        raise ValueError(f"Unexpected LSA column: {line}")
    advertisers = table.setdefault(link, {})
    if router in advertisers:
        raise ValueError(f"Duplicate LSA: {line}")
    advertisers[router] = entry


@register(
    OS.CISCO_IOSXR,
    r"show ospf(?: (?P<process_id>\S+))? database",
    doc_template="show ospf [<process-id>] database",
)
class ShowOspfDatabaseParser(
    BaseParser[ShowOspfDatabaseResult, "ShowOspfDatabaseResultWithNulls"]
):
    """Parse OSPF database summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfDatabaseResult:
        """Preserve empty processes and repeated link IDs across advertisers."""
        processes: dict[str, Database] = {}
        database = None
        table = None
        kind = ""
        for line in map(str.strip, output.splitlines()):
            if not re.match(
                rf"(?:OSPF Router with ID|[\w -]+ Link States(?: \(Area |$)"
                rf"|{IPV4_ADDRESS}\s+{IPV4_ADDRESS}\s)",
                line,
            ):
                continue
            if header := _PROCESS.fullmatch(line):
                if header[2] in processes:
                    raise ValueError(f"Duplicate OSPF process: {line}")
                database = Database(router_id=header[1])
                processes[header[2]] = database
                table = None
            elif database is None:
                raise ValueError(f"Missing OSPF process before {line}")
            elif area := _AREA.fullmatch(line):
                kind = area[1]
                types = database.setdefault("areas", {}).setdefault(area[2], {})
                table = types.setdefault(kind, {})
            elif line == _EXTERNAL:
                kind = line
                table = database.setdefault("external", {})
            elif table is not None and re.match(rf"{IPV4_ADDRESS}\s", line):
                _add_lsa(table, kind, line)
            else:
                raise ValueError(f"Malformed OSPF database record: {line}")
        if not processes:
            raise ValueError("No OSPF processes")
        return ShowOspfDatabaseResult(processes=processes)
